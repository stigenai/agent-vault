package cmd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Infisical/agent-vault/internal/auth"
	"github.com/Infisical/agent-vault/internal/ca"
	vaultcrypto "github.com/Infisical/agent-vault/internal/crypto"
	"github.com/Infisical/agent-vault/internal/keywrap"
	"github.com/Infisical/agent-vault/internal/store"
)

// firstKeySetupLock serializes the first key setup between replicas.
const firstKeySetupLock = "first-key-setup"

// providerKeyStore writes the first key record and wrapping in one step.
type providerKeyStore interface {
	CreateProviderKey(ctx context.Context, record *store.MasterKeyRecord, wrapping *store.DEKWrappingRecord) error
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
		found, err := ca.HasRootKeyFile()
		if err != nil {
			return fmt.Errorf("look for the CA key: %w", err)
		}
		if found {
			return fmt.Errorf("the CA directory holds an encrypted key: %w", store.ErrKeyRowsLost)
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
	})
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
	if _, err := keywrap.EnsurePrimary(ctx, persistence, wrappers[primary], dataKey.Key(), binding); err != nil {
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
		if _, err := keywrap.EnsureAdditional(ctx, persistence, wrapper, dek, binding); err != nil {
			return fmt.Errorf("add DEK wrapping %q: %w", name, err)
		}
	}
	return nil
}
