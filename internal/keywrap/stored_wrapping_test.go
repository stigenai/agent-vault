package keywrap

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Infisical/agent-vault/internal/store"
)

func TestEnsurePrimaryVerifiesStoredWrapping(t *testing.T) {
	ctx := context.Background()
	dek := bytes.Repeat([]byte{4}, 32)
	wrapper := fakeWrapper{identity: Identity{Provider: "test-kms", KeyID: "key"}}
	for _, test := range []struct {
		name, stored string
		ok           bool
	}{
		{"same DEK", string(dek), true},
		{"other DEK", strings.Repeat("x", 32), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, err := store.Open(filepath.Join(t.TempDir(), "stored.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.SetMasterKeyRecord(ctx, &store.MasterKeyRecord{Sentinel: []byte("s"), SentinelNonce: []byte("n"), DEKPlaintext: bytes.Clone(dek)}); err != nil {
				t.Fatal(err)
			}
			binding, err := EnsureInstanceBinding(ctx, db)
			if err != nil {
				t.Fatal(err)
			}
			row := &store.DEKWrappingRecord{Provider: "test-kms", KeyID: "key", KeyVersion: "v1",
				WrappedDEK: []byte(test.stored), Status: store.DEKWrappingActive, VerifiedAt: time.Now()}
			if err := db.InsertDEKWrapping(ctx, row); err != nil {
				t.Fatal(err)
			}
			primary, err := EnsurePrimary(ctx, db, wrapper, dek, binding, "server-start")
			if test.ok {
				if err != nil || primary.ID != row.ID || string(primary.WrappedDEK) != test.stored {
					t.Fatalf("stored wrapping did not become primary: %v", err)
				}
				events, err := db.ListKeyRecoveryEvents(ctx, 10)
				if err != nil || len(events) != 1 || events[0].ActorID != "server-start" {
					t.Fatalf("events = %+v, error = %v", events, err)
				}
				return
			}
			if err == nil {
				t.Fatal("start accepted a stored wrapping of a different DEK")
			}
			rows, err := db.ListDEKWrappings(ctx, true)
			if err != nil || len(rows) != 1 || rows[0].Status != store.DEKWrappingActive {
				t.Fatalf("refused start changed the wrappings: %v", err)
			}
			record, err := db.GetMasterKeyRecord(ctx)
			if err != nil || !bytes.Equal(record.DEKPlaintext, dek) {
				t.Fatalf("refused start removed the plaintext DEK: %v", err)
			}
		})
	}
}

type wrappingLookupFailure struct {
	store.KeyWrappingStore
	err error
}

func (wrappingLookupFailure) PutDEKWrapping(context.Context, *store.DEKWrappingRecord, bool, string) error {
	return store.ErrDEKWrappingDiffers
}

func (s wrappingLookupFailure) ListDEKWrappings(context.Context, bool) ([]store.DEKWrappingRecord, error) {
	return nil, s.err
}

func TestEnsurePrimaryReturnsLookupError(t *testing.T) {
	want := errors.New("stored wrapping lookup failed")
	wrapper := fakeWrapper{identity: Identity{Provider: "test-kms", KeyID: "key"}}
	dek := bytes.Repeat([]byte{4}, 32)
	primary, err := EnsurePrimary(context.Background(), wrappingLookupFailure{err: want}, wrapper, dek, Binding{InstanceID: "i"}, "server-start")
	if primary != nil || !errors.Is(err, want) {
		t.Fatalf("want no primary and the lookup error, got primary present: %t, error: %v", primary != nil, err)
	}
}

func TestEnsureReturnsStoreError(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "error.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	dek := bytes.Repeat([]byte{4}, 32)
	wrapper := fakeWrapper{identity: Identity{Provider: "test-kms", KeyID: "key"}}
	const want = "audit actor is required"
	if _, err := EnsurePrimary(ctx, db, wrapper, dek, Binding{InstanceID: "i"}, ""); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("primary: %v", err)
	}
	if _, err := EnsureAdditional(ctx, db, wrapper, dek, Binding{InstanceID: "i"}, ""); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("additional: %v", err)
	}
}

// faultStore gives a planned answer in place of the answer of the real store.
type faultStore struct {
	store.KeyRecoveryStore
	insertErr, listErr, promoteErr, primaryErr error
	primary                                    *store.DEKWrappingRecord
}

func (s faultStore) InsertDEKWrapping(ctx context.Context, record *store.DEKWrappingRecord) error {
	if s.insertErr != nil {
		return s.insertErr
	}
	return s.KeyRecoveryStore.InsertDEKWrapping(ctx, record)
}

func (s faultStore) ListDEKWrappings(ctx context.Context, all bool) ([]store.DEKWrappingRecord, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.KeyRecoveryStore.ListDEKWrappings(ctx, all)
}

func (s faultStore) PromoteDEKWrappingWithRecoveryAudit(context.Context, string, store.KeyRecoveryEvent) error {
	return s.promoteErr
}

func (s faultStore) GetPrimaryDEKWrapping(context.Context) (*store.DEKWrappingRecord, error) {
	return s.primary, s.primaryErr
}

func TestEnsurePrimaryReturnsEachFault(t *testing.T) {
	ctx := context.Background()
	fault := errors.New("test fault")
	other := &store.DEKWrappingRecord{ID: "other"}
	dek := bytes.Repeat([]byte{4}, 32)
	for _, test := range []struct {
		name     string
		wrapErr  error
		stored   string
		faults   faultStore
		want     string
		recovery bool
	}{
		{name: "start wrap", wrapErr: fault, want: "test fault"},
		{name: "start primary read", faults: faultStore{primary: other, primaryErr: fault}, want: "test fault"},
		{name: "start other primary", faults: faultStore{primary: other}, want: "did not remain primary"},
		{name: "recovery wrap", wrapErr: fault, want: "test fault", recovery: true},
		{name: "recovery lookup", faults: faultStore{insertErr: errors.New("row exists"), listErr: fault}, want: "test fault", recovery: true},
		{name: "recovery other DEK", stored: strings.Repeat("x", 32), want: "verification mismatch", recovery: true},
		{name: "recovery promotion", faults: faultStore{promoteErr: fault}, want: "test fault", recovery: true},
		{name: "recovery primary read", faults: faultStore{primary: other, primaryErr: fault}, want: "test fault", recovery: true},
		{name: "recovery other primary", faults: faultStore{primary: other}, want: "did not remain primary", recovery: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, err := store.Open(filepath.Join(t.TempDir(), "fault.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.SetMasterKeyRecord(ctx, &store.MasterKeyRecord{Sentinel: []byte("s"), SentinelNonce: []byte("n"), DEKPlaintext: bytes.Clone(dek)}); err != nil {
				t.Fatal(err)
			}
			if test.stored != "" {
				if err := db.InsertDEKWrapping(ctx, &store.DEKWrappingRecord{Provider: "test-kms", KeyID: "key", KeyVersion: "v1",
					WrappedDEK: []byte(test.stored), Status: store.DEKWrappingActive, VerifiedAt: time.Now()}); err != nil {
					t.Fatal(err)
				}
			}
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("call panicked instead of returning %q: %v", test.want, recovered)
				}
			}()
			test.faults.KeyRecoveryStore = db
			wrapper := fakeWrapper{identity: Identity{Provider: "test-kms", KeyID: "key"}, err: test.wrapErr}
			binding := Binding{InstanceID: "i"}
			var primary *store.DEKWrappingRecord
			if test.recovery {
				primary, err = EnsureRecoveryPrimary(ctx, test.faults, wrapper, dek, binding, store.KeyRecoveryEvent{})
			} else {
				primary, err = EnsurePrimary(ctx, test.faults, wrapper, dek, binding, "server-start")
			}
			if primary != nil || err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("primary returned = %t, error = %v, want %q", primary != nil, err, test.want)
			}
		})
	}
}
