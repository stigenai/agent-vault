package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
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

	original := runVacuum
	defer func() { runVacuum = original }()
	runVacuum = func(context.Context, *sql.Conn) error {
		// A kill at this point must leave no removed bytes in the WAL.
		if data, err := os.ReadFile(path + "-wal"); err != nil || bytes.Contains(data, marker) {
			t.Errorf("removed bytes are in the WAL when the rebuild starts: %v", err)
		}
		return errors.New("disk full")
	}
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
