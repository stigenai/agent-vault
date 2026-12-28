package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The WAL checkpoint must run also when the database rebuild fails.
func TestScrubTruncatesWALWhenVacuumFails(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "scrub.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	marker := []byte("removed-value-0123456789abcdef-marker")
	if err := s.SetMasterKeyRecord(ctx, &MasterKeyRecord{
		Sentinel: []byte("s"), SentinelNonce: []byte("n"), DEKPlaintext: marker,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE master_key SET dek_plaintext = NULL`); err != nil {
		t.Fatal(err)
	}

	vacuumStatement = `VACUUM INTO '/no/such/directory/x.db'`
	defer func() { vacuumStatement = `VACUUM` }()
	err = s.ScrubDeletedData(ctx)
	if err == nil || !strings.Contains(err.Error(), "vacuuming database") {
		t.Fatalf("err = %v", err)
	}
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(path + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, marker) {
			t.Fatalf("removed bytes remain in %s", filepath.Base(path+suffix))
		}
	}
}
