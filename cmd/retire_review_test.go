package cmd

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
	runtimeconfig "github.com/Infisical/agent-vault/internal/config"
	"github.com/Infisical/agent-vault/internal/keywrap"
	"github.com/Infisical/agent-vault/internal/keywrap/agerecovery"
	"github.com/Infisical/agent-vault/internal/store"
	"github.com/spf13/cobra"
)

// A master-password command that waits at its prompt must not write a copy of
// the key after the provider became primary and the owner retired the password.
func TestMasterPasswordCommandRechecksAfterPrompt(t *testing.T) {
	ctx := context.Background()
	for _, command := range []*cobra.Command{masterPasswordSetCmd, masterPasswordChangeCmd, masterPasswordRemoveCmd} {
		t.Run(command.Name(), func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv("DATABASE_URL", "")
			path, err := store.DefaultDBPath()
			if err != nil {
				t.Fatal(err)
			}
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			password := []byte("old-password")
			if command == masterPasswordSetCmd {
				password = nil
			}
			unlocked, err := setupMasterKey(db, bytes.Clone(password))
			if err != nil {
				t.Fatal(err)
			}
			defer unlocked.Wipe()
			binding, err := keywrap.EnsureInstanceBinding(ctx, db)
			if err != nil {
				t.Fatal(err)
			}

			// While the command waits, another process makes the provider
			// primary and retires the password copy.
			changed := false
			concurrentChange := func() {
				if changed {
					return
				}
				changed = true
				record := &store.DEKWrappingRecord{Provider: "test-kms", KeyID: binding.InstanceID,
					WrappedDEK: []byte("x"), Status: store.DEKWrappingPrimary, VerifiedAt: time.Now()}
				if err := db.InsertDEKWrapping(ctx, record); err != nil {
					t.Fatal(err)
				}
				current, err := db.GetMasterKeyRecord(ctx)
				if err != nil {
					t.Fatal(err)
				}
				current.DEKCiphertext, current.DEKNonce, current.DEKPlaintext, current.Salt = nil, nil, nil, nil
				current.KDFTime, current.KDFMemory, current.KDFThreads = nil, nil, nil
				if err := db.UpdateMasterKeyRecord(ctx, current); err != nil {
					t.Fatal(err)
				}
			}
			originalPassword, originalNew := promptPassword, promptNewPassword
			defer func() { promptPassword, promptNewPassword = originalPassword, originalNew }()
			promptPassword = func(string) ([]byte, error) {
				// "remove" has no other prompt.
				if command == masterPasswordRemoveCmd {
					concurrentChange()
				}
				return []byte("old-password"), nil
			}
			promptNewPassword = func(string, string) ([]byte, error) {
				concurrentChange()
				return []byte("new-password"), nil
			}

			if err := command.RunE(command, nil); err == nil {
				t.Error("the command reported success")
			}
			after, err := db.GetMasterKeyRecord(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !changed || !passwordWrappingRemoved(after) {
				t.Fatalf("a copy of the key was written again (prompt ran: %v)", changed)
			}
		})
	}
}

// A crash between the promotion commit and the scrub leaves the plain DEK in
// the WAL. The next provider start must truncate the WAL.
func TestProviderStartTruncatesWALAfterCrash(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "crash.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	unlocked, err := setupMasterKey(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer unlocked.Wipe()
	wrapper := newOpaqueWrapper()
	record, err := db.GetMasterKeyRecord(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dek := bytes.Clone(record.DEKPlaintext)
	// The state after the commit and before the scrub.
	if err := db.InsertDEKWrapping(ctx, &store.DEKWrappingRecord{
		Provider: wrapper.identity.Provider, KeyID: wrapper.identity.KeyID, KeyVersion: "1",
		WrappedDEK: xorBytes(dek), Status: store.DEKWrappingPrimary, VerifiedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	record.DEKPlaintext = nil
	if err := db.UpdateMasterKeyRecord(ctx, record); err != nil {
		t.Fatal(err)
	}
	if len(databaseFilesContain(t, path, dek)) == 0 {
		t.Fatal("test is not valid: no plain copy is in the files")
	}

	started, err := unlockOrSetupWithWrapperSet(&cobra.Command{}, db, false,
		runtimeconfig.Encryption{PrimaryWrapper: "kms"}, map[string]keywrap.KeyWrapper{"kms": wrapper})
	if err != nil {
		t.Fatal(err)
	}
	started.Wipe()
	if found := databaseFilesContain(t, path, dek); len(found) > 0 {
		t.Fatalf("plain copy remains in %v", found)
	}
}

func newAgeWrapper(t *testing.T) keywrap.KeyWrapper {
	t.Helper()
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := agerecovery.New(identity.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	return wrapper
}

// An age wrapper added to the configuration after the migration must be stored.
func TestProviderStartStoresRecoveryWrapperAddedLater(t *testing.T) {
	ctx := context.Background()
	db, _, _ := retireFixture(t)
	wrappers := map[string]keywrap.KeyWrapper{"kms": newOpaqueWrapper()}
	if err := startWith(db, wrappers, nil); err != nil {
		t.Fatal(err)
	}
	wrappers["recovery"] = newAgeWrapper(t)
	for range 2 {
		if err := startWith(db, wrappers, nil); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.ListDEKWrappings(ctx, false)
	if err != nil || len(rows) != 2 || rows[1].Provider != "age-x25519" {
		t.Fatalf("wrappings = %d, %v", len(rows), err)
	}
}

func TestRetireWithoutRecoveryWrapperNeedsConsent(t *testing.T) {
	ctx := context.Background()
	db, _, actor := retireFixture(t)
	wrappers := map[string]keywrap.KeyWrapper{"kms": newOpaqueWrapper()}
	if err := startWith(db, wrappers, nil); err != nil {
		t.Fatal(err)
	}
	removed, err := retirePasswordWrapping(ctx, db, wrappers, actor, testOwnerSPIFFEID, false)
	if removed || err == nil {
		t.Fatalf("removed = %v, err = %v", removed, err)
	}
}
