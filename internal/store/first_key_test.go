package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func firstKey() (*MasterKeyRecord, *DEKWrappingRecord) {
	return &MasterKeyRecord{Sentinel: []byte("sentinel"), SentinelNonce: []byte("nonce")},
		&DEKWrappingRecord{Provider: "test-kms", KeyID: "key", WrappedDEK: []byte("wrapped"), VerifiedAt: time.Now()}
}

func TestCreateProviderKey(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "key.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	record, wrapping := firstKey()
	if err := db.CreateProviderKey(ctx, record, wrapping); err != nil {
		t.Fatal(err)
	}
	primary, err := db.GetPrimaryDEKWrapping(ctx)
	if err != nil || string(primary.WrappedDEK) != "wrapped" {
		t.Fatalf("primary = %v, %v", primary, err)
	}
	second, secondWrapping := firstKey()
	second.Sentinel = []byte("other")
	if err := db.CreateProviderKey(ctx, second, secondWrapping); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("second create: %v", err)
	}
	stored, err := db.GetMasterKeyRecord(ctx)
	if err != nil || string(stored.Sentinel) != "sentinel" {
		t.Fatalf("sentinel changed: %v, %v", stored, err)
	}
}

// A database with a stored ciphertext, or a part of an earlier key, gets no
// new key.
func TestCreateProviderKeyRefusesEncryptedData(t *testing.T) {
	cases := map[string]string{
		"credential": `INSERT INTO credentials (id, vault_id, key, ciphertext, nonce, created_at, updated_at)
			VALUES ('i', 'v', 'K', x'01', x'02', '2026-01-01 00:00:00', '2026-01-01 00:00:00')`,
		"proposal credential": `INSERT INTO proposal_credentials (vault_id, proposal_id, key, ciphertext, nonce)
			VALUES ('v', 1, 'K', x'01', x'02')`,
		"OAuth client secret": `INSERT INTO credential_oauth (vault_id, credential_key, token_url, client_id, client_secret_ct)
			VALUES ('v', 'K', 'https://example.com', 'c', x'01')`,
		"OAuth refresh token": `INSERT INTO credential_oauth (vault_id, credential_key, token_url, client_id, refresh_token_ct)
			VALUES ('v', 'K', 'https://example.com', 'c', x'01')`,
		"CA key":                      `INSERT INTO ca_state (id, root_cert, root_key_ct, root_key_nonce) VALUES (1, x'01', x'02', x'03')`,
		"sentinel without a key copy": `INSERT INTO master_key (id, sentinel, sentinel_nonce) VALUES (1, x'01', x'02')`,
		"wrapping without a record": `INSERT INTO dek_wrappings (id, provider, key_id, wrapped_dek, status, verified_at)
			VALUES ('w', 'test-kms', 'key', x'01', 'active', '2026-01-01 00:00:00')`,
	}
	for name, insert := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "key.db")
			db, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			// A second connection with no foreign key checks.
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = raw.Close() }()
			if _, err := raw.Exec(insert); err != nil {
				t.Fatal(err)
			}
			record, wrapping := firstKey()
			if err := db.CreateProviderKey(ctx, record, wrapping); !errors.Is(err, ErrKeyRowsLost) {
				t.Fatalf("err = %v", err)
			}
			if _, err := db.GetPrimaryDEKWrapping(ctx); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("a primary wrapping was written: %v", err)
			}
			stored, err := db.GetMasterKeyRecord(ctx)
			if err != nil || stored != nil && string(stored.Sentinel) == "sentinel" {
				t.Fatalf("the sentinel was written: %v", err)
			}
		})
	}
}

// Writers that start together make one key, also in two processes, which
// have no lock in common.
func TestCreateProviderKeyConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.db")
	var stores []*SQLStore
	for range 4 {
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		stores = append(stores, db)
	}
	results := make(chan error, len(stores))
	var wg sync.WaitGroup
	for _, db := range stores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			record, wrapping := firstKey()
			results <- db.CreateProviderKey(context.Background(), record, wrapping)
		}()
	}
	wg.Wait()
	close(results)
	created := 0
	for err := range results {
		switch {
		case err == nil:
			created++
		case !errors.Is(err, ErrKeyExists):
			t.Fatal(err)
		}
	}
	if created != 1 {
		t.Fatalf("created = %d", created)
	}
}

func TestPostgresHACreateProviderKey(t *testing.T) {
	ctx := context.Background()
	replicas := newPostgresHATestDatabase(t).openReplicas(t, 4)
	defer closePostgresHAStores(replicas)
	results := make(chan error, len(replicas))
	var wg sync.WaitGroup
	for _, db := range replicas {
		wg.Add(1)
		go func() {
			defer wg.Done()
			record, wrapping := firstKey()
			results <- db.CreateProviderKey(ctx, record, wrapping)
		}()
	}
	wg.Wait()
	close(results)
	created := 0
	for err := range results {
		switch {
		case err == nil:
			created++
		case !errors.Is(err, ErrKeyExists):
			t.Fatal(err)
		}
	}
	if created != 1 {
		t.Fatalf("created = %d", created)
	}
	if _, err := replicas[0].db.ExecContext(ctx, "DELETE FROM dek_wrappings"); err != nil {
		t.Fatal(err)
	}
	record, wrapping := firstKey()
	if err := replicas[0].CreateProviderKey(ctx, record, wrapping); !errors.Is(err, ErrKeyRowsLost) {
		t.Fatalf("lost wrappings: %v", err)
	}
}

// A person with no login does not become the owner of a supplied instance.
func TestRegisterFirstUserUnmanaged(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	key := ManagedResourceKey{Kind: ManagedResourceVault, ResourceID: "vault"}
	if _, err := db.CompareAndSwapManagedResource(ctx, key, "manager", 0); err != nil {
		t.Fatal(err)
	}
	register := func(create func(context.Context, string, []byte, []byte, string, uint32, uint32, uint8) (*User, error)) error {
		_, err := create(ctx, "first@example.com", []byte("hash"), []byte("salt"), "", 1, 1, 1)
		return err
	}
	if err := register(db.RegisterFirstUserUnmanaged); !errors.Is(err, ErrSuppliedInstance) {
		t.Fatalf("unmanaged: %v", err)
	}
	// The owner question of a terminal stays open.
	if err := register(db.RegisterFirstUser); err != nil {
		t.Fatal(err)
	}
}
