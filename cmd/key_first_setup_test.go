package cmd

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Infisical/agent-vault/internal/auth"
	runtimeconfig "github.com/Infisical/agent-vault/internal/config"
	"github.com/Infisical/agent-vault/internal/keywrap"
	"github.com/Infisical/agent-vault/internal/store"
	"github.com/spf13/cobra"
)

// failingUnwrap works for the first calls of Unwrap and then fails: a provider
// that stops during the first key setup.
type failingUnwrap struct {
	*encryptedFaultWrapper
	calls int
}

func (w *failingUnwrap) Unwrap(ctx context.Context, wrapped keywrap.WrappedDEK, binding keywrap.Binding) ([]byte, error) {
	if w.calls == 0 {
		return nil, errors.New("provider unavailable")
	}
	w.calls--
	return w.encryptedFaultWrapper.Unwrap(ctx, wrapped, binding)
}

// The tests run with no terminal on standard input.
func TestFirstKeySetupWithProvider(t *testing.T) {
	encryption := runtimeconfig.Encryption{PrimaryWrapper: "primary"}
	start := func(db store.Store, wrapper keywrap.KeyWrapper) (*auth.MasterKey, error) {
		return unlockOrSetupWithWrapperSet(&cobra.Command{}, db, false, encryption,
			map[string]keywrap.KeyWrapper{"primary": wrapper})
	}
	checkNoKeyCopy := func(t *testing.T, db store.Store) {
		t.Helper()
		record, err := db.GetMasterKeyRecord(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if record != nil && (record.DEKPlaintext != nil || record.DEKCiphertext != nil) {
			t.Fatal("the database holds a copy of the data key")
		}
	}
	open := func(t *testing.T) *store.SQLStore {
		t.Helper()
		db, err := store.Open(filepath.Join(t.TempDir(), "first.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}

	// The provider stops after 0, 1 or 2 unwraps. The next start must pass.
	for calls := range 3 {
		t.Run("provider stops", func(t *testing.T) {
			db := open(t)
			wrapper := newEncryptedFaultWrapper("test-kms", "key", 1)
			if _, err := start(db, &failingUnwrap{encryptedFaultWrapper: wrapper, calls: calls}); err == nil {
				t.Fatal("start passed with a failed provider")
			}
			checkNoKeyCopy(t, db)
			key, err := start(db, wrapper)
			if err != nil {
				t.Fatalf("next start: %v", err)
			}
			key.Wipe()
			checkNoKeyCopy(t, db)
		})
	}

	// A start that ended between the two writes left a record and no wrapping.
	t.Run("record with no wrapping", func(t *testing.T) {
		db := open(t)
		lost, verification, err := auth.SetupPasswordless()
		if err != nil {
			t.Fatal(err)
		}
		lost.Wipe()
		verification.DEKPlaintext = nil
		if err := db.SetMasterKeyRecord(context.Background(), verificationToStoreRecord(verification)); err != nil {
			t.Fatal(err)
		}
		key, err := start(db, newEncryptedFaultWrapper("test-kms", "key", 1))
		if err != nil {
			t.Fatal(err)
		}
		key.Wipe()
		checkNoKeyCopy(t, db)
	})

	// A master password on an empty database keeps its password copy.
	t.Run("password set", func(t *testing.T) {
		db := open(t)
		withPassword := encryption
		withPassword.LegacyMasterPassword = runtimeconfig.NewSecretValue([]byte("a-master-password"))
		key, err := unlockOrSetupWithWrapperSet(&cobra.Command{}, db, false, withPassword,
			map[string]keywrap.KeyWrapper{"primary": newEncryptedFaultWrapper("test-kms", "key", 1)})
		if err != nil {
			t.Fatal(err)
		}
		key.Wipe()
		record, err := db.GetMasterKeyRecord(context.Background())
		if err != nil || record.DEKCiphertext == nil || record.DEKPlaintext != nil {
			t.Fatalf("password copy: %v, %v", record != nil && record.DEKCiphertext != nil, err)
		}
	})
}
