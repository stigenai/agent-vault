package cmd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/Infisical/agent-vault/internal/auth"
	"github.com/Infisical/agent-vault/internal/ca"
	runtimeconfig "github.com/Infisical/agent-vault/internal/config"
	vaultcrypto "github.com/Infisical/agent-vault/internal/crypto"
	"github.com/Infisical/agent-vault/internal/keywrap"
	"github.com/Infisical/agent-vault/internal/store"
	"golang.org/x/term"
)

// firstKeySetupLock serializes the first key setup between replicas.
const firstKeySetupLock = "first-key-setup"

// providerKeyStore writes the first key record and wrapping in one step.
type providerKeyStore interface {
	CreateProviderKey(ctx context.Context, record *store.MasterKeyRecord, wrapping *store.DEKWrappingRecord, actor string) error
}

// isTerminal is a variable so that a test can act as a terminal.
var isTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

// firstKeyWithoutPassword makes the first key with the provider if the start
// has no password and can ask for none. It returns the password inputs that the
// password path must use.
//
// An empty password is no password. An empty variable often comes from a secret
// that is absent, so it must not make a plaintext key.
func firstKeyWithoutPassword(ctx context.Context, db store.Store, persistence store.KeyWrappingStore,
	wrappers map[string]keywrap.KeyWrapper, passwordStdin bool, encryption runtimeconfig.Encryption,
	binding keywrap.Binding) (bool, runtimeconfig.Encryption, error) {
	password := encryption.LegacyMasterPassword.Bytes()
	// empty is true if an input gave a password with no characters.
	empty := encryption.LegacyMasterPassword.IsSet() && len(password) == 0
	if len(password) == 0 {
		encryption.LegacyMasterPassword = runtimeconfig.SecretValue{}
	}
	vaultcrypto.WipeBytes(password)
	// Read the stdin line of a new database here, to know if it is empty.
	if passwordStdin && !encryption.LegacyMasterPassword.IsSet() {
		record, err := db.GetMasterKeyRecord(ctx)
		if err != nil {
			return false, encryption, err
		}
		if record == nil {
			line, err := readPasswordFromStdin()
			if err != nil {
				return false, encryption, err
			}
			passwordStdin, empty = false, len(line) == 0
			if !empty {
				encryption.LegacyMasterPassword = runtimeconfig.NewSecretValue(line)
			}
			vaultcrypto.WipeBytes(line)
		}
	}
	// --password-stdin and a password are explicit requests for the password
	// path. A terminal can ask for one.
	if passwordStdin || encryption.LegacyMasterPassword.IsSet() || !empty && isTerminal() {
		return passwordStdin, encryption, nil
	}
	if err := setupKeyWithProvider(ctx, db, persistence, wrappers, encryption.PrimaryWrapper, binding); err != nil {
		return false, encryption, fmt.Errorf("first key setup with the configured wrapper: %w", err)
	}
	return false, encryption, nil
}

// setupKeyWithProvider makes the first data key of an empty database, for a
// start with a provider primary, no master password and no terminal. The
// database gets only the provider wrapping: no plaintext or password copy.
// The caller then unlocks with the primary wrapping.
//
// It writes nothing before the provider wraps and unwraps the new key. It
// makes no key if the database or the CA directory holds encrypted data.
func setupKeyWithProvider(ctx context.Context, db store.Store, persistence store.KeyWrappingStore,
	wrappers map[string]keywrap.KeyWrapper, primary string, binding keywrap.Binding) error {
	unlock, err := db.LockVault(ctx, firstKeySetupLock)
	if err != nil {
		return fmt.Errorf("lock first key setup: %w", err)
	}
	defer unlock()

	if _, err := persistence.GetPrimaryDEKWrapping(ctx); !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	record, err := db.GetMasterKeyRecord(ctx)
	if err != nil {
		return err
	}
	if record != nil {
		if record.DEKPlaintext != nil || record.DEKCiphertext != nil {
			return nil
		}
		return recoverPrimary(ctx, record, persistence, wrappers, primary, binding)
	}
	// A PostgreSQL server keeps the CA key in the database.
	if db.DialectName() != "postgres" {
		path, err := ca.RootKeyFile()
		if err != nil {
			return fmt.Errorf("look for the CA key file %s: %w", path, err)
		}
		if path != "" {
			return fmt.Errorf("the file %s holds a CA key that an earlier data key encrypted: "+
				"if this is a new instance, move the CA directory away and start again; "+
				"else restore the rows of master_key and dek_wrappings from a backup", path)
		}
	}
	creator, ok := db.(providerKeyStore)
	if !ok {
		return errors.New("the store cannot write a first provider key")
	}

	dataKey, verification, err := auth.SetupPasswordless()
	if err != nil {
		return err
	}
	defer dataKey.Wipe()
	vaultcrypto.WipeBytes(verification.DEKPlaintext)
	verification.DEKPlaintext = nil
	wrapper := wrappers[primary]
	wrapped, err := keywrap.WrapAndVerify(ctx, wrapper, dataKey.Key(), binding)
	if err != nil {
		return err
	}
	err = creator.CreateProviderKey(ctx, verificationToStoreRecord(verification), &store.DEKWrappingRecord{
		Provider: wrapper.Identity().Provider, KeyID: wrapper.Identity().KeyID,
		KeyVersion: wrapped.KeyVersion, WrappedDEK: wrapped.Ciphertext, VerifiedAt: time.Now().UTC(),
	}, serverStartActor)
	if errors.Is(err, store.ErrKeyExists) {
		// A second process made the key. The caller unlocks that one.
		return nil
	}
	if err != nil {
		return err
	}
	return ensureAdditionalWrappers(ctx, persistence, wrappers, primary, dataKey.Key(), binding)
}

// recoverPrimary promotes a wrapping of a record with no key copy and no
// primary. With no wrapping at all, the key is lost.
func recoverPrimary(ctx context.Context, record *store.MasterKeyRecord, persistence store.KeyWrappingStore,
	wrappers map[string]keywrap.KeyWrapper, primary string, binding keywrap.Binding) error {
	wrappings, err := persistence.ListDEKWrappings(ctx, true)
	if err != nil {
		return err
	}
	if len(wrappings) == 0 {
		return store.ErrKeyRowsLost
	}
	dataKey, err := unwrapAny(ctx, record, wrappings, wrappers, binding)
	if err != nil {
		return err
	}
	defer dataKey.Wipe()
	if _, err := keywrap.EnsurePrimary(ctx, persistence, wrappers[primary], dataKey.Key(), binding, serverStartActor); err != nil {
		return fmt.Errorf("wrap the DEK: %w", err)
	}
	return ensureAdditionalWrappers(ctx, persistence, wrappers, primary, dataKey.Key(), binding)
}

func unwrapAny(ctx context.Context, record *store.MasterKeyRecord, wrappings []store.DEKWrappingRecord,
	wrappers map[string]keywrap.KeyWrapper, binding keywrap.Binding) (*auth.MasterKey, error) {
	lastErr := errors.New("the database has a data key that no configured wrapper can unwrap")
	for i := range wrappings {
		wrapper := wrapperForIdentity(wrappers, wrappings[i].Provider, wrappings[i].KeyID)
		if wrapper == nil || wrappings[i].Status == store.DEKWrappingRetired {
			continue
		}
		dek, err := keywrap.UnwrapRecord(ctx, &wrappings[i], wrapper, binding)
		if err != nil {
			lastErr = fmt.Errorf("unwrap DEK: %w", err)
			continue
		}
		defer vaultcrypto.WipeBytes(dek)
		return auth.UnlockWithDEK(dek, buildVerificationRecord(record))
	}
	return nil, lastErr
}

func ensureAdditionalWrappers(ctx context.Context, persistence store.KeyWrappingStore,
	wrappers map[string]keywrap.KeyWrapper, primary string, dek []byte, binding keywrap.Binding) error {
	for name, wrapper := range wrappers {
		if name == primary {
			continue
		}
		if _, err := keywrap.EnsureAdditional(ctx, persistence, wrapper, dek, binding, serverStartActor); err != nil {
			return fmt.Errorf("add DEK wrapping %q: %w", name, err)
		}
	}
	return nil
}

// reportUnstoredWrappers warns about each configured wrapper with no stored row.
// Without the row, that wrapper cannot unlock the database.
func reportUnstoredWrappers(out io.Writer, rows []store.DEKWrappingRecord, wrappers map[string]keywrap.KeyWrapper) {
	for name, wrapper := range wrappers {
		identity := wrapper.Identity()
		if !slices.ContainsFunc(rows, func(row store.DEKWrappingRecord) bool {
			return row.Provider == identity.Provider && row.KeyID == identity.KeyID && row.Status != store.DEKWrappingRetired
		}) {
			fmt.Fprintf(out, "warning: encryption wrapper %q has no stored key, so it cannot unlock this instance\n", name)
		}
	}
}
