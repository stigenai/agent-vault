package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	runtimeconfig "github.com/Infisical/agent-vault/internal/config"
	"github.com/Infisical/agent-vault/internal/keywrap"
	"github.com/Infisical/agent-vault/internal/store"
	"github.com/spf13/cobra"
)

// opaqueWrapper is a test provider whose ciphertext does not contain the DEK
// bytes, so a byte search of the database files is meaningful.
type opaqueWrapper struct{ commandTestWrapper }

func xorBytes(in []byte) []byte {
	out := make([]byte, len(in))
	for i, b := range in {
		out[i] = b ^ 0x5a
	}
	return out
}

func (w *opaqueWrapper) Wrap(_ context.Context, plaintext []byte, _ keywrap.Binding) (keywrap.WrappedDEK, error) {
	return keywrap.WrappedDEK{Ciphertext: xorBytes(plaintext), KeyVersion: "1"}, nil
}

func (w *opaqueWrapper) Unwrap(_ context.Context, wrapped keywrap.WrappedDEK, _ keywrap.Binding) ([]byte, error) {
	return xorBytes(wrapped.Ciphertext), nil
}

func newOpaqueWrapper() *opaqueWrapper {
	return &opaqueWrapper{commandTestWrapper{identity: keywrap.Identity{Provider: "test-kms", KeyID: "opaque"}}}
}

func databaseFilesContain(t *testing.T, path string, needle []byte) []string {
	t.Helper()
	var found []string
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		data, err := os.ReadFile(path + suffix)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, needle) {
			found = append(found, filepath.Base(path+suffix))
		}
	}
	return found
}

func TestFirstStartWithProviderLeavesNoPlaintextDEKBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "first.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	wrapper := newOpaqueWrapper()
	// A set but empty password selects a passwordless first start without a prompt.
	mk, err := unlockOrSetupWithWrapperSet(&cobra.Command{}, db, false,
		runtimeconfig.Encryption{PrimaryWrapper: "kms", LegacyMasterPassword: runtimeconfig.NewSecretValue(nil)},
		map[string]keywrap.KeyWrapper{"kms": wrapper})
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Wipe()
	if found := databaseFilesContain(t, path, mk.Key()); len(found) > 0 {
		t.Fatalf("plaintext DEK bytes remain in %v", found)
	}
}

func TestPasswordStartAfterRetirementExplainsItself(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "retired.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mk, err := setupMasterKey(db, []byte("old-password"))
	if err != nil {
		t.Fatal(err)
	}
	mk.Wipe()
	record, err := db.GetMasterKeyRecord(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	record.DEKCiphertext, record.DEKNonce, record.Salt = nil, nil, nil
	record.KDFTime, record.KDFMemory, record.KDFThreads = nil, nil, nil
	if err := db.UpdateMasterKeyRecord(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	_, err = unlockOrSetupWithPassword(db, []byte("old-password"))
	if err == nil || !strings.Contains(err.Error(), "password wrapping of the encryption key was removed") {
		t.Fatalf("err = %v", err)
	}
}

// hookWrapper runs onUnwrap after it unwraps, to simulate a concurrent change.
type hookWrapper struct {
	opaqueWrapper
	onUnwrap func()
}

func (w *hookWrapper) Unwrap(ctx context.Context, wrapped keywrap.WrappedDEK, binding keywrap.Binding) ([]byte, error) {
	dek, err := w.opaqueWrapper.Unwrap(ctx, wrapped, binding)
	if w.onUnwrap != nil {
		w.onUnwrap()
	}
	return dek, err
}

type wrongKeyWrapper struct{ opaqueWrapper }

func (*wrongKeyWrapper) Unwrap(context.Context, keywrap.WrappedDEK, keywrap.Binding) ([]byte, error) {
	return make([]byte, 32), nil
}

const testOwnerSPIFFEID = "spiffe://cluster.example/ns/operators/sa/owner"

// retireFixture is a password instance with a SPIFFE owner.
func retireFixture(t *testing.T) (*store.SQLStore, string, *store.Agent) {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "retire.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	mk, err := setupMasterKey(db, []byte("old-password"))
	if err != nil {
		t.Fatal(err)
	}
	mk.Wipe()
	if _, err := db.BootstrapSPIFFEOwners(ctx, []string{testOwnerSPIFFEID}); err != nil {
		t.Fatal(err)
	}
	actor, err := db.GetAgentBySPIFFEID(ctx, testOwnerSPIFFEID)
	if err != nil {
		t.Fatal(err)
	}
	return db, path, actor
}

// startWith runs the server unlock step with the old password still set.
// Nil wrappers means a configuration without encryption.wrappers.
func startWith(db store.Store, wrappers map[string]keywrap.KeyWrapper, stderr *bytes.Buffer) error {
	command := &cobra.Command{}
	if stderr != nil {
		command.SetErr(stderr)
	}
	encryption := runtimeconfig.Encryption{
		PrimaryWrapper:       "kms",
		LegacyMasterPassword: runtimeconfig.NewSecretValue([]byte("old-password")),
	}
	if wrappers == nil {
		_, err := unlockOrSetup(command, db, false, encryption.LegacyMasterPassword)
		return err
	}
	_, err := unlockOrSetupWithWrapperSet(command, db, false, encryption, wrappers)
	return err
}

// promote makes the "kms" wrapper primary for the fixture DEK.
func promote(t *testing.T, db *store.SQLStore, wrappers map[string]keywrap.KeyWrapper) {
	t.Helper()
	ctx := context.Background()
	unlocked, err := unlockOrSetupWithPassword(db, []byte("old-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlocked.Wipe()
	binding, err := keywrap.EnsureInstanceBinding(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	dek := unlocked.Key()
	if _, err := keywrap.EnsurePrimary(ctx, db, wrappers["kms"], dek, binding, serverStartActor); err != nil {
		t.Fatal(err)
	}
}

func TestRetirePasswordWrapping(t *testing.T) {
	ctx := context.Background()
	db, path, actor := retireFixture(t)
	before, err := db.GetMasterKeyRecord(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wrappers := map[string]keywrap.KeyWrapper{"kms": newOpaqueWrapper()}
	if err := startWith(db, wrappers, nil); err != nil {
		t.Fatal(err)
	}
	if found := databaseFilesContain(t, path, before.DEKCiphertext); len(found) == 0 {
		t.Fatal("test is not valid: the password-wrapped DEK is not in the files before removal")
	}

	removed, err := retirePasswordWrapping(ctx, db, wrappers, actor, testOwnerSPIFFEID, true)
	if err != nil || !removed {
		t.Fatalf("removed = %v, %v", removed, err)
	}
	for name, needle := range map[string][]byte{"wrapped DEK": before.DEKCiphertext, "salt": before.Salt} {
		if found := databaseFilesContain(t, path, needle); len(found) > 0 {
			t.Fatalf("%s bytes remain in %v", name, found)
		}
	}
	if err := startWith(db, nil, nil); !errors.Is(err, errPasswordWrappingRemoved) {
		t.Fatalf("password-only start = %v", err)
	}
	var stderr bytes.Buffer
	if err := startWith(db, wrappers, &stderr); err != nil {
		t.Fatalf("provider start = %v", err)
	}
	if !strings.Contains(stderr.String(), "The password has no effect") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	removed, err = retirePasswordWrapping(ctx, db, wrappers, actor, testOwnerSPIFFEID, true)
	if err != nil || removed {
		t.Fatalf("second run = %v, %v", removed, err)
	}
	record, err := db.GetMasterKeyRecord(ctx)
	if err != nil || !passwordWrappingRemoved(record) {
		t.Fatalf("a password wrapping came back: %v", err)
	}
	events, err := ownerEvents(ctx, db)
	if err != nil || len(events) != 1 || events[0].ActorSPIFFEID != testOwnerSPIFFEID ||
		events[0].RecoveryProvider != "password" || events[0].NewPrimaryKeyID != "opaque" {
		t.Fatalf("events = %#v, %v", events, err)
	}
}

func TestRetirePasswordWrappingRefuses(t *testing.T) {
	ctx := context.Background()
	type fixture struct {
		db       *store.SQLStore
		actor    *store.Agent
		wrapper  *hookWrapper
		wrappers map[string]keywrap.KeyWrapper
	}
	tests := []struct {
		name  string
		setup func(t *testing.T, f fixture)
		want  string
	}{
		{name: "no provider primary", want: "no provider wrapping is primary",
			setup: func(*testing.T, fixture) {}},
		{name: "primary not configured", want: "is not configured",
			setup: func(t *testing.T, f fixture) {
				promote(t, f.db, f.wrappers)
				delete(f.wrappers, "kms")
			}},
		{name: "provider returns another key", want: "does not hold the DEK",
			setup: func(t *testing.T, f fixture) {
				promote(t, f.db, f.wrappers)
				f.wrappers["kms"] = &wrongKeyWrapper{*newOpaqueWrapper()}
			}},
		{name: "actor lost owner role", want: "not an active SPIFFE instance owner",
			setup: func(t *testing.T, f fixture) {
				promote(t, f.db, f.wrappers)
				if err := f.db.UpdateAgentRole(ctx, f.actor.ID, "member"); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "primary changes during the command", want: "the primary DEK wrapping changed",
			setup: func(t *testing.T, f fixture) {
				promote(t, f.db, f.wrappers)
				other := &commandTestWrapper{identity: keywrap.Identity{Provider: "test-kms", KeyID: "other"}}
				f.wrapper.onUnwrap = func() {
					f.wrapper.onUnwrap = nil
					promote(t, f.db, map[string]keywrap.KeyWrapper{"kms": other})
				}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db, _, actor := retireFixture(t)
			wrapper := &hookWrapper{opaqueWrapper: *newOpaqueWrapper()}
			wrappers := map[string]keywrap.KeyWrapper{"kms": wrapper}
			tc.setup(t, fixture{db: db, actor: actor, wrapper: wrapper, wrappers: wrappers})
			removed, err := retirePasswordWrapping(ctx, db, wrappers, actor, testOwnerSPIFFEID, true)
			if removed || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("removed = %v, err = %v", removed, err)
			}
			if err := startWith(db, nil, nil); err != nil {
				t.Fatalf("password copy was changed: %v", err)
			}
			if events, err := ownerEvents(ctx, db); err != nil || len(events) != 0 {
				t.Fatalf("events = %#v, %v", events, err)
			}
		})
	}
}

func TestMasterPasswordCommandsRefuseWithProviderPrimary(t *testing.T) {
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
			defer db.Close()
			// "set" needs a passwordless record; the others need a password one.
			password := []byte("old-password")
			if command == masterPasswordSetCmd {
				password = nil
			}
			unlocked, err := setupMasterKey(db, bytes.Clone(password))
			if err != nil {
				t.Fatal(err)
			}
			unlocked.Wipe()
			binding, err := keywrap.EnsureInstanceBinding(ctx, db)
			if err != nil {
				t.Fatal(err)
			}
			// Add the wrapping without clearing the plain copy, so that "set"
			// reaches its own check.
			record := &store.DEKWrappingRecord{Provider: "test-kms", KeyID: binding.InstanceID,
				WrappedDEK: []byte("x"), Status: store.DEKWrappingPrimary, VerifiedAt: time.Now()}
			if err := db.InsertDEKWrapping(ctx, record); err != nil {
				t.Fatal(err)
			}
			before, err := db.GetMasterKeyRecord(ctx)
			if err != nil {
				t.Fatal(err)
			}

			err = command.RunE(command, nil)
			if err == nil || !strings.Contains(err.Error(), "owner key-recovery retire-password") {
				t.Fatalf("err = %v", err)
			}
			after, err := db.GetMasterKeyRecord(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before.DEKCiphertext, after.DEKCiphertext) || !bytes.Equal(before.DEKPlaintext, after.DEKPlaintext) {
				t.Fatal("the command changed the stored key")
			}
		})
	}
}

func TestFirstStartWithProviderWritesNoPasswordCopy(t *testing.T) {
	ctx := context.Background()
	wrappers := map[string]keywrap.KeyWrapper{"kms": newOpaqueWrapper()}
	open := func(t *testing.T) *store.SQLStore {
		t.Helper()
		db, err := store.Open(filepath.Join(t.TempDir(), "new.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}

	t.Run("a master password is refused", func(t *testing.T) {
		db := open(t)
		_, err := unlockOrSetupWithWrapperSet(&cobra.Command{}, db, false, runtimeconfig.Encryption{
			PrimaryWrapper: "kms", LegacyMasterPassword: runtimeconfig.NewSecretValue([]byte("old-password")),
		}, wrappers)
		if err == nil || !strings.Contains(err.Error(), "remove the master password") {
			t.Fatalf("err = %v", err)
		}
		if record, err := db.GetMasterKeyRecord(ctx); err != nil || record != nil {
			t.Fatalf("the refused start wrote a key record: %v", err)
		}
	})

	t.Run("a password from standard input is refused", func(t *testing.T) {
		db := open(t)
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		original := os.Stdin
		defer func() { os.Stdin = original }()
		os.Stdin = reader
		if _, err := writer.WriteString("typed-password\n"); err != nil {
			t.Fatal(err)
		}
		_ = writer.Close()
		_, err = unlockOrSetupWithWrapperSet(&cobra.Command{}, db, true,
			runtimeconfig.Encryption{PrimaryWrapper: "kms"}, wrappers)
		if err == nil || !strings.Contains(err.Error(), "remove the master password") {
			t.Fatalf("err = %v", err)
		}
		if record, err := db.GetMasterKeyRecord(ctx); err != nil || record != nil {
			t.Fatalf("the refused start wrote a key record: %v", err)
		}
	})

	t.Run("an empty password starts", func(t *testing.T) {
		db := open(t)
		unlocked, err := unlockOrSetupWithWrapperSet(&cobra.Command{}, db, false, runtimeconfig.Encryption{
			PrimaryWrapper: "kms", LegacyMasterPassword: runtimeconfig.NewSecretValue(nil),
		}, wrappers)
		if err != nil {
			t.Fatal(err)
		}
		unlocked.Wipe()
		record, err := db.GetMasterKeyRecord(ctx)
		if err != nil || !passwordWrappingRemoved(record) {
			t.Fatalf("a password or plain copy is stored: %v", err)
		}
	})
}

// Before the refusal, "master-password remove" could store the plain DEK while
// a provider wrapping was primary. retire-password removes that copy too.
func TestRetirePasswordWrappingRemovesPlaintextCopy(t *testing.T) {
	ctx := context.Background()
	db, path, actor := retireFixture(t)
	wrappers := map[string]keywrap.KeyWrapper{"kms": newOpaqueWrapper()}
	unlocked, err := unlockOrSetupWithPassword(db, []byte("old-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlocked.Wipe()
	promote(t, db, wrappers)
	record, err := db.GetMasterKeyRecord(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dek := bytes.Clone(unlocked.Key())
	record.DEKPlaintext = dek
	record.DEKCiphertext, record.DEKNonce = nil, nil
	if err := db.UpdateMasterKeyRecord(ctx, record); err != nil {
		t.Fatal(err)
	}

	removed, err := retirePasswordWrapping(ctx, db, wrappers, actor, testOwnerSPIFFEID, true)
	if err != nil || !removed {
		t.Fatalf("removed = %v, %v", removed, err)
	}
	if found := databaseFilesContain(t, path, dek); len(found) > 0 {
		t.Fatalf("plain copy remains in %v", found)
	}
}

// ownerEvents are the audit events that a person caused.
func ownerEvents(ctx context.Context, db store.KeyRecoveryStore) ([]store.KeyRecoveryEvent, error) {
	events, err := db.ListKeyRecoveryEvents(ctx, 20)
	return slices.DeleteFunc(events, func(event store.KeyRecoveryEvent) bool { return event.ActorID == serverStartActor }), err
}
