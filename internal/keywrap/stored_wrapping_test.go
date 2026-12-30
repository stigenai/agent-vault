package keywrap

import (
	"bytes"
	"context"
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
