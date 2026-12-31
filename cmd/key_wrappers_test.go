package cmd

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/Infisical/agent-vault/internal/auth"
	runtimeconfig "github.com/Infisical/agent-vault/internal/config"
	"github.com/Infisical/agent-vault/internal/keywrap"
	"github.com/Infisical/agent-vault/internal/keywrap/agerecovery"
	"github.com/Infisical/agent-vault/internal/store"
	"github.com/spf13/cobra"
)

type commandTestWrapper struct {
	identity  keywrap.Identity
	fail      bool
	wrapCalls atomic.Int64
}

func TestStartEventsReplicas(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			var open func() (store.Store, error)
			if backend == "sqlite" {
				path := filepath.Join(t.TempDir(), "replicas.db")
				open = func() (store.Store, error) { return store.Open(path) }
			} else {
				admin := os.Getenv("AGENT_VAULT_TEST_POSTGRES_URL")
				if admin == "" {
					t.Skip("set AGENT_VAULT_TEST_POSTGRES_URL to run PostgreSQL integration tests")
				}
				db, err := sql.Open("pgx", admin)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = db.Close() })
				name := fmt.Sprintf("av_start_events_%d", time.Now().UnixNano())
				if _, err := db.Exec("CREATE DATABASE " + name); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _, _ = db.Exec("DROP DATABASE " + name) })
				dsn, err := url.Parse(admin)
				if err != nil {
					t.Fatal(err)
				}
				dsn.Path = "/" + name
				open = func() (store.Store, error) {
					return store.OpenStore(store.StoreConfig{DatabaseURL: dsn.String()})
				}
			}
			replicas := make([]store.Store, 4)
			for i := range replicas {
				db, err := open()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = db.Close() })
				replicas[i] = db
			}
			identity, err := age.GenerateX25519Identity()
			if err != nil {
				t.Fatal(err)
			}
			recovery, err := agerecovery.New(identity.Recipient().String())
			if err != nil {
				t.Fatal(err)
			}
			wrappers := map[string]keywrap.KeyWrapper{
				"first":    &commandTestWrapper{identity: keywrap.Identity{Provider: "test-kms", KeyID: "first"}},
				"recovery": recovery,
			}
			eventIDs := make(map[string]bool)
			for phase, primary := range []string{"first", "second", "second"} {
				if primary == "second" {
					wrappers["second"] = &commandTestWrapper{identity: keywrap.Identity{Provider: "test-kms", KeyID: "second"}}
				}
				start := make(chan struct{})
				results := make(chan error, len(replicas))
				for _, db := range replicas {
					go func() {
						<-start
						key, err := unlockOrSetupWithWrapperSet(&cobra.Command{}, db, false, runtimeconfig.Encryption{PrimaryWrapper: primary}, wrappers)
						if key != nil {
							key.Wipe()
						}
						results <- err
					}()
				}
				close(start)
				for range replicas {
					if err := <-results; err != nil {
						t.Error(err)
					}
				}
				want := 2
				if primary == "second" {
					want = 3
				}
				events, err := replicas[0].(store.KeyRecoveryStore).ListKeyRecoveryEvents(context.Background(), 20)
				if err != nil || len(events) != want {
					t.Fatalf("%s: event count = %d, want %d, error = %v", primary, len(events), want, err)
				}
				for _, event := range events {
					if eventIDs[event.ID] {
						continue
					}
					if phase == 2 {
						t.Fatalf("repeat start wrote audit event %s", event.ID)
					}
					if phase == 1 && (event.ActorID != "server-start" ||
						event.RecoveryKeyID != "first" || event.NewPrimaryKeyID != "second") {
						t.Fatalf("rotation audit event = %+v, want server-start from first to second", event)
					}
					eventIDs[event.ID] = true
				}
				if len(eventIDs) != want {
					t.Fatalf("%s: audit history changed, saw %d distinct IDs, want %d", primary, len(eventIDs), want)
				}
			}
		})
	}
}

func TestStartEventFailureLeavesNoRow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER reject_start_event BEFORE INSERT ON key_recovery_events
		BEGIN SELECT RAISE(ABORT, 'audit event refused'); END`); err != nil {
		t.Fatal(err)
	}
	original, verification, err := auth.SetupPasswordless()
	if err != nil {
		t.Fatal(err)
	}
	defer original.Wipe()
	ctx := context.Background()
	if err := db.SetMasterKeyRecord(ctx, verificationToStoreRecord(verification)); err != nil {
		t.Fatal(err)
	}
	wrappers := map[string]keywrap.KeyWrapper{
		"primary": &commandTestWrapper{identity: keywrap.Identity{Provider: "test-kms", KeyID: "key"}},
	}
	start := func() error {
		key, err := unlockOrSetupWithWrapperSet(&cobra.Command{}, db, false, runtimeconfig.Encryption{PrimaryWrapper: "primary"}, wrappers)
		if key != nil {
			key.Wipe()
		}
		return err
	}
	if err := start(); err == nil {
		t.Fatal("start passed after the audit write failed")
	}
	rows, err := db.ListDEKWrappings(ctx, true)
	if err != nil || len(rows) != 0 {
		t.Fatalf("wrapping count = %d, error = %v", len(rows), err)
	}
	record, err := db.GetMasterKeyRecord(ctx)
	if err != nil || record == nil || !bytes.Equal(record.DEKPlaintext, original.Key()) {
		t.Fatal("start did not preserve the plaintext key")
	}
	if _, err := raw.Exec("DROP TRIGGER reject_start_event"); err != nil {
		t.Fatal(err)
	}
	if err := start(); err != nil {
		t.Fatal(err)
	}
	events, err := db.ListKeyRecoveryEvents(ctx, 10)
	if err != nil || len(events) != 1 || events[0].ActorID != serverStartActor {
		t.Fatalf("start event count = %d, error = %v", len(events), err)
	}
}

func (w *commandTestWrapper) Identity() keywrap.Identity { return w.identity }
func (w *commandTestWrapper) Wrap(_ context.Context, plaintext []byte, _ keywrap.Binding) (keywrap.WrappedDEK, error) {
	w.wrapCalls.Add(1)
	if w.fail {
		return keywrap.WrappedDEK{}, errors.New("provider unavailable")
	}
	return keywrap.WrappedDEK{Ciphertext: append([]byte("wrapped:"), plaintext...), KeyVersion: "1"}, nil
}
func (w *commandTestWrapper) Unwrap(_ context.Context, wrapped keywrap.WrappedDEK, _ keywrap.Binding) ([]byte, error) {
	if w.fail || !bytes.HasPrefix(wrapped.Ciphertext, []byte("wrapped:")) {
		return nil, errors.New("provider unavailable")
	}
	return append([]byte(nil), wrapped.Ciphertext[len("wrapped:"):]...), nil
}

func TestConfiguredWrapperMigrationAndFailClosedStartup(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "wrapped.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	original, verification, err := auth.SetupPasswordless()
	if err != nil {
		t.Fatal(err)
	}
	defer original.Wipe()
	if err := db.SetMasterKeyRecord(context.Background(), verificationToStoreRecord(verification)); err != nil {
		t.Fatal(err)
	}
	primary := &commandTestWrapper{identity: keywrap.Identity{Provider: "test-kms", KeyID: "key-one"}}
	ageIdentity, _ := age.GenerateX25519Identity()
	recovery, err := agerecovery.New(ageIdentity.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	wrappers := map[string]keywrap.KeyWrapper{"primary": primary, "recovery": recovery}
	encryption := runtimeconfig.Encryption{PrimaryWrapper: "primary"}
	cmd := &cobra.Command{}

	unlocked, err := unlockOrSetupWithWrapperSet(cmd, db, false, encryption, wrappers)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(unlocked.Key(), original.Key()) {
		t.Fatal("migration changed DEK")
	}
	unlocked.Wipe()
	record, _ := db.GetMasterKeyRecord(context.Background())
	if record.DEKPlaintext != nil {
		t.Fatal("verified provider migration left plaintext DEK")
	}
	rows, err := db.ListDEKWrappings(context.Background(), false)
	if err != nil || len(rows) != 2 || rows[0].Status != store.DEKWrappingPrimary {
		t.Fatalf("wrappings = %#v, %v", rows, err)
	}
	second := &commandTestWrapper{identity: keywrap.Identity{Provider: "test-kms", KeyID: "key-two"}}
	wrappers["second"] = second
	encryption.PrimaryWrapper = "second"
	rotated, err := unlockOrSetupWithWrapperSet(cmd, db, false, encryption, wrappers)
	if err != nil {
		t.Fatal(err)
	}
	rotated.Wipe()
	rows, err = db.ListDEKWrappings(context.Background(), false)
	if err != nil || len(rows) != 3 || rows[0].KeyID != "key-two" || rows[0].Status != store.DEKWrappingPrimary {
		t.Fatalf("rotated wrappings = %#v, %v", rows, err)
	}
	if events, err := ownerEvents(context.Background(), db); err != nil || len(events) != 0 {
		t.Fatalf("a start wrote an event with another actor: %+v, %v", events, err)
	}

	// Even if legacy plaintext reappears during a rolling-version accident,
	// an established provider primary never downgrades to it on outage.
	record.DEKPlaintext = append([]byte(nil), original.Key()...)
	if err := db.UpdateMasterKeyRecord(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	second.fail = true
	if _, err := unlockOrSetupWithWrapperSet(cmd, db, false, encryption, wrappers); err == nil {
		t.Fatal("provider outage downgraded to legacy plaintext")
	}
}
