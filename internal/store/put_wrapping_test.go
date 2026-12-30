package store

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestPutDEKWrappingState(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	vacuums, vacuum := 0, runVacuum
	runVacuum = func(ctx context.Context, conn *sql.Conn) error {
		vacuums++
		return vacuum(ctx, conn)
	}
	t.Cleanup(func() { runVacuum = vacuum })
	master, a := firstKey()
	master.DEKPlaintext = []byte("test")
	if err := db.SetMasterKeyRecord(ctx, master); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	put := func(row *DEKWrappingRecord, primary bool) KeyRecoveryEvent {
		t.Helper()
		if err := db.PutDEKWrapping(ctx, row, primary, "server-start"); err != nil {
			t.Fatal(err)
		}
		events, err := db.ListKeyRecoveryEvents(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		var added KeyRecoveryEvent
		for _, event := range events {
			if !seen[event.ID] {
				seen[event.ID], added = true, event
			}
		}
		return added
	}

	a.Status = DEKWrappingRetired
	if err := db.PutDEKWrapping(ctx, a, false, "server-start"); err == nil {
		t.Fatal("write accepted a retired wrapping")
	}
	a.Status = DEKWrappingPrimary
	event := put(a, false)
	if a.Status != DEKWrappingActive || event.RecoveryWrappingID != a.ID || event.NewPrimaryWrappingID != "" {
		t.Fatalf("added wrapping: status = %s, event = %+v", a.Status, event)
	}
	event = put(a, true)
	if a.Status != DEKWrappingPrimary || event.RecoveryWrappingID != a.ID || event.NewPrimaryWrappingID != a.ID || vacuums != 1 {
		t.Fatalf("first primary: status = %s, vacuums = %d, event = %+v", a.Status, vacuums, event)
	}
	_, b := firstKey()
	b.KeyID, b.Status = "next", DEKWrappingActive
	event = put(b, true)
	if event.RecoveryWrappingID != a.ID || event.NewPrimaryWrappingID != b.ID || vacuums != 1 {
		t.Fatalf("new primary: vacuums = %d, event = %+v", vacuums, event)
	}
	_, again := firstKey()
	again.Status = DEKWrappingActive
	if err := db.InsertDEKWrapping(ctx, again); err == nil {
		t.Fatal("insert accepted a second row for one key version")
	}
	_, again = firstKey()
	again.Status, again.WrappedDEK = DEKWrappingActive, []byte("other")
	put(again, false)
	if again.ID != a.ID || !bytes.Equal(again.WrappedDEK, a.WrappedDEK) {
		t.Fatal("write did not return the stored wrapping")
	}
}

func TestCreateProviderKeyEventFailureLeavesNoKey(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "first.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.db.Exec(`CREATE TRIGGER reject_audit BEFORE INSERT ON key_recovery_events
		BEGIN SELECT RAISE(ABORT, 'audit event refused'); END`); err != nil {
		t.Fatal(err)
	}
	master, row := firstKey()
	if err := db.CreateProviderKey(ctx, master, row, "server-start"); err == nil {
		t.Fatal("write passed after the audit write failed")
	}
	record, err := db.GetMasterKeyRecord(ctx)
	if err != nil || record != nil {
		t.Fatalf("key record exists = %t, error = %v", record != nil, err)
	}
	rows, err := db.ListDEKWrappings(ctx, true)
	if err != nil || len(rows) != 0 {
		t.Fatalf("wrapping count = %d, error = %v", len(rows), err)
	}
	if _, err := db.db.Exec("DROP TRIGGER reject_audit"); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateProviderKey(ctx, master, row, "server-start"); err != nil {
		t.Fatal(err)
	}
	primary, err := db.GetPrimaryDEKWrapping(ctx)
	if err != nil {
		t.Fatal(err)
	}
	events, err := db.ListKeyRecoveryEvents(ctx, 10)
	if err != nil || len(events) != 1 || events[0].ActorID != "server-start" ||
		events[0].RecoveryWrappingID != primary.ID || events[0].NewPrimaryWrappingID != primary.ID {
		t.Fatalf("events = %+v, error = %v", events, err)
	}
}
