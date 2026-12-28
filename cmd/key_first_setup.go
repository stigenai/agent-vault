package cmd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Infisical/agent-vault/internal/auth"
	vaultcrypto "github.com/Infisical/agent-vault/internal/crypto"
	"github.com/Infisical/agent-vault/internal/keywrap"
	"github.com/Infisical/agent-vault/internal/store"
)

// firstKeySetupLock serializes the first key setup between replicas.
const firstKeySetupLock = "first-key-setup"

// setupKeyWithProvider makes the first data key of an empty database, for a
// start with a provider primary, no master password and no terminal. The
// database gets only the provider wrapping: no plaintext or password copy.
// The caller then unlocks with the primary wrapping.
//
// It writes nothing before the provider wraps and unwraps the new key.
//
// The record and the wrapping are two writes. A start can end between them.
// The next start then completes the setup.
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
	if record != nil && (record.DEKPlaintext != nil || record.DEKCiphertext != nil) {
		return nil
	}
	var wrappings []store.DEKWrappingRecord
	if record != nil {
		if wrappings, err = persistence.ListDEKWrappings(ctx, true); err != nil {
			return err
		}
	}

	var masterKey *auth.MasterKey
	if len(wrappings) > 0 {
		// The provider wrapped this key before the earlier start ended.
		if masterKey, err = unwrapAny(ctx, record, wrappings, wrappers, binding); err != nil {
			return err
		}
		defer masterKey.Wipe()
	} else {
		// No copy of an earlier key exists, so no stored value uses it.
		var verification *auth.VerificationRecord
		if masterKey, verification, err = auth.SetupPasswordless(); err != nil {
			return err
		}
		defer masterKey.Wipe()
		vaultcrypto.WipeBytes(verification.DEKPlaintext)
		verification.DEKPlaintext = nil
		if _, err := keywrap.WrapAndVerify(ctx, wrappers[primary], masterKey.Key(), binding); err != nil {
			return err
		}
		write := db.SetMasterKeyRecord
		if record != nil {
			write = db.UpdateMasterKeyRecord
		}
		if err := write(ctx, verificationToStoreRecord(verification)); err != nil {
			return err
		}
	}
	if _, err := keywrap.EnsurePrimary(ctx, persistence, wrappers[primary], masterKey.Key(), binding); err != nil {
		return fmt.Errorf("wrap the new DEK: %w", err)
	}
	return ensureAdditionalWrappers(ctx, persistence, wrappers, primary, masterKey.Key(), binding)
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
