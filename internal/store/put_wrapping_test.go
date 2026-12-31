package store

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"path/filepath"
	"strings"
	"testing"
)

func TestPutDEKWrappingFailures(t *testing.T) {
	for _, tc := range []struct {
		name, setup, restore, want string
	}{
		{name: "begin", want: "beginning DEK wrapping write:"},
		{name: "lock", setup: `CREATE TRIGGER fault BEFORE UPDATE OF id ON master_key
			BEGIN SELECT RAISE(ABORT, 'test fault'); END`, want: "locking master key:"},
		{name: "primary read", setup: "ALTER TABLE dek_wrappings RENAME TO saved_wrappings",
			restore: "ALTER TABLE saved_wrappings RENAME TO dek_wrappings", want: "selecting primary DEK wrapping:"},
		{name: "nil input", want: "a non-retired DEK wrapping is required"},
		{name: "insert", setup: `CREATE TRIGGER fault BEFORE INSERT ON dek_wrappings
			BEGIN SELECT RAISE(ABORT, 'test fault'); END`, want: "inserting DEK wrapping:"},
		{name: "stored row read", setup: `CREATE TRIGGER fault AFTER INSERT ON dek_wrappings
			BEGIN DELETE FROM dek_wrappings WHERE id = NEW.id; END`, want: "selecting stored DEK wrapping:"},
		{name: "promotion", setup: `CREATE TRIGGER fault BEFORE UPDATE OF status ON dek_wrappings
			WHEN NEW.status = 'primary' BEGIN SELECT RAISE(ABORT, 'test fault'); END`, want: "promoting DEK wrapping:"},
		{name: "commit", setup: `CREATE TABLE deferred_fault (
			id INTEGER REFERENCES master_key(id) DEFERRABLE INITIALLY DEFERRED);
			CREATE TRIGGER fault AFTER INSERT ON key_recovery_events
			BEGIN INSERT INTO deferred_fault VALUES (2); END`, want: "committing DEK wrapping write:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			db, err := Open(filepath.Join(t.TempDir(), "fault.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			master, initial := firstKey()
			initial.Status = DEKWrappingActive
			if err := db.SetMasterKeyRecord(ctx, master); err != nil {
				t.Fatal(err)
			}
			if err := db.PutDEKWrapping(ctx, initial, true, "server-start"); err != nil {
				t.Fatal(err)
			}
			if tc.setup != "" {
				if _, err := db.db.Exec(tc.setup); err != nil {
					t.Fatal(err)
				}
			}
			callCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			if tc.name == "begin" {
				cancel()
			}
			_, next := firstKey()
			next.KeyID, next.Status = "next", DEKWrappingActive
			if tc.name == "nil input" {
				next = nil
			}
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("write panicked instead of returning %q: %v", tc.want, recovered)
				}
			}()
			err = db.PutDEKWrapping(callCtx, next, tc.name != "stored row read", "server-start")
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("write error = %v, want prefix %q", err, tc.want)
			}
			if tc.restore != "" {
				if _, err := db.db.Exec(tc.restore); err != nil {
					t.Fatal(err)
				}
			}
			rows, err := db.ListDEKWrappings(ctx, true)
			if err != nil || len(rows) != 1 || rows[0].ID != initial.ID || rows[0].Status != DEKWrappingPrimary {
				t.Fatalf("failed write changed the wrappings: count = %d, error = %v", len(rows), err)
			}
			events, err := db.ListKeyRecoveryEvents(ctx, 10)
			if err != nil || len(events) != 1 {
				t.Fatalf("event count = %d, error = %v", len(events), err)
			}
		})
	}
}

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
	requireStartEvent(t, event, a, &DEKWrappingRecord{})
	if a.Status != DEKWrappingActive {
		t.Fatalf("added wrapping: status = %s", a.Status)
	}
	event = put(a, true)
	requireStartEvent(t, event, a, a)
	if a.Status != DEKWrappingPrimary || vacuums != 1 {
		t.Fatalf("first primary: status = %s, vacuums = %d", a.Status, vacuums)
	}
	_, b := firstKey()
	b.KeyID, b.Status = "next", DEKWrappingActive
	event = put(b, true)
	requireStartEvent(t, event, a, b)
	if vacuums != 1 {
		t.Fatalf("new primary: vacuums = %d", vacuums)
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

func requireStartEvent(t *testing.T, got KeyRecoveryEvent, subject, primary *DEKWrappingRecord) {
	t.Helper()
	want := KeyRecoveryEvent{
		ID: got.ID, CreatedAt: got.CreatedAt, ActorID: "server-start", ActorSPIFFEID: "server-start",
		RecoveryWrappingID: subject.ID, RecoveryProvider: subject.Provider, RecoveryKeyID: subject.KeyID,
		NewPrimaryWrappingID: primary.ID, NewPrimaryProvider: primary.Provider,
		NewPrimaryKeyID: primary.KeyID, NewPrimaryKeyVersion: primary.KeyVersion,
	}
	if got.ID == "" || got != want {
		t.Fatalf("event = %+v, want %+v", got, want)
	}
}

type noRowCount struct{}

func (noRowCount) ExecContext(context.Context, string, ...any) (sql.Result, error) {
	return driver.ResultNoRows, nil
}

func TestInsertDEKWrappingRefusesInvalidRecord(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "invalid.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const invalid = "invalid DEK wrapping record"
	for _, tc := range []struct {
		name, want string
		change     func(*DEKWrappingRecord)
	}{
		{"provider", invalid, func(r *DEKWrappingRecord) { r.Provider = "" }},
		{"key ID", invalid, func(r *DEKWrappingRecord) { r.KeyID = "" }},
		{"wrapped DEK", invalid, func(r *DEKWrappingRecord) { r.WrappedDEK = nil }},
		{"status", "invalid DEK wrapping status", func(r *DEKWrappingRecord) { r.Status = "other" }},
	} {
		_, row := firstKey()
		row.Status = DEKWrappingActive
		tc.change(row)
		if err := db.InsertDEKWrapping(ctx, row); err == nil || err.Error() != tc.want {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}
	if err := db.InsertDEKWrapping(ctx, nil); err == nil || err.Error() != invalid {
		t.Errorf("nil record: error = %v", err)
	}
	_, row := firstKey()
	row.Status = DEKWrappingActive
	if _, err := db.insertDEKWrapping(ctx, noRowCount{}, row); err == nil {
		t.Error("insert passed with no row count")
	}
}

func TestCreateProviderKeyFailureLeavesNoKey(t *testing.T) {
	for _, tc := range []struct{ name, setup, want string }{
		{"wrapper insert", "CREATE TRIGGER fault BEFORE INSERT ON dek_wrappings BEGIN SELECT RAISE(ABORT, 'test fault'); END", "insert DEK wrapping:"},
		{"audit insert", "CREATE TRIGGER fault BEFORE INSERT ON key_recovery_events BEGIN SELECT RAISE(ABORT, 'test fault'); END", "recording key recovery audit:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			db, err := Open(filepath.Join(t.TempDir(), "first.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.db.Exec(tc.setup); err != nil {
				t.Fatal(err)
			}
			master, row := firstKey()
			if err := db.CreateProviderKey(ctx, master, row, "server-start"); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("write error = %v, want prefix %q", err, tc.want)
			}
			record, err := db.GetMasterKeyRecord(ctx)
			if err != nil || record != nil {
				t.Fatalf("key record exists = %t, error = %v", record != nil, err)
			}
			rows, err := db.ListDEKWrappings(ctx, true)
			if err != nil || len(rows) != 0 {
				t.Fatalf("wrapping count = %d, error = %v", len(rows), err)
			}
			if _, err := db.db.Exec("DROP TRIGGER fault"); err != nil {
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
			if err != nil || len(events) != 1 {
				t.Fatalf("event count = %d, error = %v", len(events), err)
			}
			requireStartEvent(t, events[0], primary, primary)
		})
	}
}
