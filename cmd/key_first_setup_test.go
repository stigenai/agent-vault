package cmd

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Infisical/agent-vault/internal/auth"
	"github.com/Infisical/agent-vault/internal/ca"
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

	// The provider stops before or after the write. The next start must pass.
	for calls := range 2 {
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

	// Lost key rows, with a value that the lost key encrypted: no new key.
	for name, lose := range map[string]string{
		"wrappings lost":            "DELETE FROM dek_wrappings",
		"wrappings and record lost": "DELETE FROM dek_wrappings; DELETE FROM master_key",
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "lost.db")
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			wrapper := newEncryptedFaultWrapper("test-kms", "key", 1)
			key, err := start(db, wrapper)
			if err != nil {
				t.Fatal(err)
			}
			key.Wipe()
			vault, err := db.GetVault(ctx, "default")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.SetCredential(ctx, vault.ID, "K", []byte("ciphertext"), []byte("nonce")); err != nil {
				t.Fatal(err)
			}
			before, _ := db.GetMasterKeyRecord(ctx)
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = raw.Close() }()
			if _, err := raw.Exec(lose); err != nil {
				t.Fatal(err)
			}
			if _, err := start(db, wrapper); err == nil || !strings.Contains(err.Error(), "restore") {
				t.Fatalf("err = %v", err)
			}
			after, _ := db.GetMasterKeyRecord(ctx)
			if after != nil && !bytes.Equal(after.Sentinel, before.Sentinel) {
				t.Fatal("the sentinel changed")
			}
			if rows, _ := db.ListDEKWrappings(ctx, true); len(rows) != 0 {
				t.Fatalf("wrappings = %d", len(rows))
			}
		})
	}

	// The SQLite instance keeps the proxy CA key in a file.
	t.Run("CA key file and empty database", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		if _, err := ca.New(make([]byte, 32), ca.Options{}); err != nil {
			t.Fatal(err)
		}
		db := open(t)
		if _, err := start(db, newEncryptedFaultWrapper("test-kms", "key", 1)); err == nil || !strings.Contains(err.Error(), "restore") {
			t.Fatalf("err = %v", err)
		}
		if record, _ := db.GetMasterKeyRecord(context.Background()); record != nil {
			t.Fatal("a key record was written")
		}
	})

	// An empty password is no password: no plaintext key is written, also when
	// the provider fails.
	for name, emptyPassword := range map[string]func() (runtimeconfig.Encryption, bool){
		"empty password variable": func() (runtimeconfig.Encryption, bool) {
			withEmpty := encryption
			withEmpty.LegacyMasterPassword = runtimeconfig.NewSecretValue(nil)
			return withEmpty, false
		},
		"empty line on password-stdin": func() (runtimeconfig.Encryption, bool) { return encryption, true },
	} {
		t.Run(name, func(t *testing.T) {
			db := open(t)
			wrapper := newEncryptedFaultWrapper("test-kms", "key", 1)
			attempt := func() error {
				configuration, passwordStdin := emptyPassword()
				reader, writer, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				_, _ = writer.WriteString("\n")
				_ = writer.Close()
				previous := os.Stdin
				os.Stdin = reader
				defer func() { os.Stdin = previous; _ = reader.Close() }()
				key, err := unlockOrSetupWithWrapperSet(&cobra.Command{}, db, passwordStdin, configuration,
					map[string]keywrap.KeyWrapper{"primary": wrapper})
				if err == nil {
					key.Wipe()
				}
				return err
			}
			wrapper.setFault(true, false)
			if err := attempt(); err == nil {
				t.Fatal("start passed with a failed provider")
			}
			if record, _ := db.GetMasterKeyRecord(context.Background()); record != nil {
				t.Fatal("a key record was written")
			}
			wrapper.setFault(false, false)
			if err := attempt(); err != nil {
				t.Fatal(err)
			}
			checkNoKeyCopy(t, db)
		})
	}
}

// duringWrapHook runs a function one time, during the first wrap.
type duringWrapHook struct {
	keywrap.KeyWrapper
	hook func()
}

func (w *duringWrapHook) Wrap(ctx context.Context, dek []byte, binding keywrap.Binding) (keywrap.WrappedDEK, error) {
	if hook := w.hook; hook != nil {
		w.hook = nil
		hook()
	}
	return w.KeyWrapper.Wrap(ctx, dek, binding)
}

// The password path does not take the lock. If it writes its record while the
// provider wraps, the primary must wrap the key of that record.
func TestFirstKeySetupWithAPasswordPathWriter(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	db, err := store.Open(filepath.Join(t.TempDir(), "race.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	wrapper := &duringWrapHook{KeyWrapper: newEncryptedFaultWrapper("test-kms", "key", 1)}
	wrapper.hook = func() {
		other, err := setupMasterKey(db, nil)
		if err != nil {
			t.Fatal(err)
		}
		other.Wipe()
	}
	encryption := runtimeconfig.Encryption{PrimaryWrapper: "primary"}
	for attempt := range 2 {
		key, err := unlockOrSetupWithWrapperSet(&cobra.Command{}, db, false, encryption,
			map[string]keywrap.KeyWrapper{"primary": wrapper})
		if err != nil {
			t.Fatalf("start %d: %v", attempt, err)
		}
		key.Wipe()
	}
}

// The first setup stores each configured recovery wrapper.
func TestFirstKeySetupWithARecoveryWrapper(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	db, err := store.Open(filepath.Join(t.TempDir(), "recovery.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	wrappers := map[string]keywrap.KeyWrapper{
		"primary":  newEncryptedFaultWrapper("test-kms", "key", 1),
		"recovery": newEncryptedFaultWrapper("age-x25519", "recipient", 2),
	}
	encryption := runtimeconfig.Encryption{PrimaryWrapper: "primary"}
	for attempt := range 2 {
		key, err := unlockOrSetupWithWrapperSet(&cobra.Command{}, db, false, encryption, wrappers)
		if err != nil {
			t.Fatalf("start %d: %v", attempt, err)
		}
		key.Wipe()
	}
	rows, err := db.ListDEKWrappings(context.Background(), true)
	if err != nil || len(rows) != 2 || rows[0].Provider != "test-kms" || rows[1].Provider != "age-x25519" {
		t.Fatalf("wrappings = %d, %v", len(rows), err)
	}
}
