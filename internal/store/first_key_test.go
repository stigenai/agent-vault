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
		&DEKWrappingRecord{Provider: "test-kms", KeyID: "key", KeyVersion: "v1", WrappedDEK: []byte("wrapped"), VerifiedAt: time.Now()}
}

func TestPutDEKWrapping(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "put.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	master, _ := firstKey()
	_, initial := firstKey()
	initial.Status = DEKWrappingActive
	if err := db.PutDEKWrapping(ctx, initial, true, "server-start"); err == nil {
		t.Fatal("write passed without a master key")
	}
	if err := db.SetMasterKeyRecord(ctx, master); err != nil {
		t.Fatal(err)
	}
	if err := db.PutDEKWrapping(ctx, initial, true, ""); err == nil {
		t.Fatal("write passed without an audit actor")
	}
	invalid := *initial
	invalid.VerifiedAt = time.Time{}
	if err := db.PutDEKWrapping(ctx, &invalid, true, "server-start"); err == nil {
		t.Fatal("write passed without verification")
	}
	record := DEKWrappingRecord{Provider: "test-kms", KeyID: "key", KeyVersion: "1", WrappedDEK: []byte("test"), Status: DEKWrappingActive, VerifiedAt: time.Now()}
	for _, primary := range []bool{false, false, true, true, false} {
		if err := db.PutDEKWrapping(ctx, &record, primary, "server-start"); err != nil {
			t.Fatal(err)
		}
	}
	if record.Status != DEKWrappingPrimary {
		t.Fatalf("status = %s", record.Status)
	}
	record.WrappedDEK = []byte("different")
	if err := db.PutDEKWrapping(ctx, &record, true, "server-start"); !errors.Is(err, ErrDEKWrappingDiffers) {
		t.Fatalf("different bytes: %v", err)
	}
	events, err := db.ListKeyRecoveryEvents(ctx, 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("event count = %d, error = %v", len(events), err)
	}
	for _, event := range events {
		if event.ActorID != "server-start" || event.RecoveryWrappingID != record.ID ||
			event.RecoveryProvider != record.Provider || event.RecoveryKeyID != record.KeyID {
			t.Fatal("incorrect audit subject")
		}
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER reject_audit BEFORE INSERT ON key_recovery_events
		BEGIN SELECT RAISE(ABORT, 'audit event refused'); END`); err != nil {
		t.Fatal(err)
	}
	_, next := firstKey()
	next.KeyID = "next"
	next.Status = DEKWrappingActive
	for _, primary := range []bool{false, true} {
		if err := db.PutDEKWrapping(ctx, next, primary, "server-start"); err == nil {
			t.Fatal("write passed after the audit write failed")
		}
		rows, err := db.ListDEKWrappings(ctx, true)
		if err != nil || len(rows) != 1 || rows[0].KeyID != "key" || rows[0].Status != DEKWrappingPrimary {
			t.Fatalf("failed write changed the wrappings, error = %v", err)
		}
	}
	next.Status = DEKWrappingRetired
	if err := db.InsertDEKWrapping(ctx, next); err != nil {
		t.Fatal(err)
	}
	next.Status = DEKWrappingActive
	next.ID = ""
	if err := db.PutDEKWrapping(ctx, next, true, "server-start"); err == nil || err.Error() != "the DEK wrapping is retired" {
		t.Fatalf("retired wrapping: %v", err)
	}
}

func TestPutDEKWrappingReplicas(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replicas.db")
	var replicas []*SQLStore
	for range 4 {
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		replicas = append(replicas, db)
	}
	checkPutDEKWrappingReplicas(t, replicas)
}

func TestPostgresHAPutDEKWrapping(t *testing.T) {
	replicas := newPostgresHATestDatabase(t).openReplicas(t, 4)
	defer closePostgresHAStores(replicas)
	checkPutDEKWrappingReplicas(t, replicas)
}

func checkPutDEKWrappingReplicas(t *testing.T, replicas []*SQLStore) {
	t.Helper()
	ctx := context.Background()
	master, _ := firstKey()
	if err := replicas[0].SetMasterKeyRecord(ctx, master); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, len(replicas))
	for i, replica := range replicas {
		go func() {
			<-start
			_, row := firstKey()
			row.Status = DEKWrappingActive
			row.WrappedDEK = []byte{byte(i + 1)}
			results <- replica.PutDEKWrapping(ctx, row, true, "server-start")
		}()
	}
	close(start)
	succeeded := 0
	for range replicas {
		switch err := <-results; {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrDEKWrappingDiffers):
		default:
			t.Errorf("put wrapping: %v", err)
		}
	}
	events, err := replicas[0].ListKeyRecoveryEvents(ctx, 10)
	if succeeded != 1 || err != nil || len(events) != 1 {
		t.Fatalf("writes = %d, events = %d, error = %v", succeeded, len(events), err)
	}
}

func TestCreateProviderKey(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "key.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	record, wrapping := firstKey()
	if err := db.CreateProviderKey(ctx, record, wrapping, "server-start"); err != nil {
		t.Fatal(err)
	}
	primary, err := db.GetPrimaryDEKWrapping(ctx)
	if err != nil || string(primary.WrappedDEK) != "wrapped" {
		t.Fatalf("primary = %v, %v", primary, err)
	}
	second, secondWrapping := firstKey()
	second.Sentinel = []byte("other")
	if err := db.CreateProviderKey(ctx, second, secondWrapping, "server-start"); !errors.Is(err, ErrKeyExists) {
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
			if err := db.CreateProviderKey(ctx, record, wrapping, "server-start"); !errors.Is(err, ErrKeyRowsLost) {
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
			results <- db.CreateProviderKey(context.Background(), record, wrapping, "server-start")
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
			results <- db.CreateProviderKey(ctx, record, wrapping, "server-start")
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
	if err := replicas[0].CreateProviderKey(ctx, record, wrapping, "server-start"); !errors.Is(err, ErrKeyRowsLost) {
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
