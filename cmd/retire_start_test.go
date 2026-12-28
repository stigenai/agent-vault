package cmd

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	runtimeconfig "github.com/Infisical/agent-vault/internal/config"
	"github.com/Infisical/agent-vault/internal/keywrap"
	"github.com/Infisical/agent-vault/internal/store"
	"github.com/spf13/cobra"
)

// A test binary has no terminal. With no password given, a start on a database
// with no key record must not make a key.
func TestProviderStartWithNoPasswordAndNoTerminalMakesNoKey(t *testing.T) {
	db, err := store.Open(t.TempDir() + "/none.db")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for _, down := range []bool{false, true} {
		wrapper := &commandTestWrapper{identity: keywrap.Identity{Provider: "test-kms", KeyID: "k"}, fail: down}
		_, err := unlockOrSetupWithWrapperSet(&cobra.Command{}, db, false,
			runtimeconfig.Encryption{PrimaryWrapper: "kms"}, map[string]keywrap.KeyWrapper{"kms": wrapper})
		if err == nil {
			t.Fatalf("provider down = %v: the start made a key", down)
		}
		if record, err := db.GetMasterKeyRecord(context.Background()); err != nil || record != nil {
			t.Fatalf("provider down = %v: a key record was written: %v", down, err)
		}
	}
}

// A start that stores or changes a wrapper row must say so and record it.
func TestProviderStartReportsWrapperChanges(t *testing.T) {
	ctx := context.Background()
	db, _, _ := retireFixture(t)
	start := func(wrappers map[string]keywrap.KeyWrapper) string {
		t.Helper()
		var stderr bytes.Buffer
		if err := startWith(db, wrappers, &stderr); err != nil {
			t.Fatal(err)
		}
		return stderr.String()
	}
	events := func() []store.KeyRecoveryEvent {
		t.Helper()
		list, err := db.ListKeyRecoveryEvents(ctx, 20)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}

	wrappers := map[string]keywrap.KeyWrapper{"kms": newOpaqueWrapper()}
	if log := start(wrappers); !strings.Contains(log, `name="kms" kind=test-kms key=opaque status=primary`) {
		t.Fatalf("first start log = %q", log)
	}
	recovery := newAgeWrapper(t)
	wrappers["recovery"] = recovery
	recipient := recovery.Identity().KeyID
	before := len(events())
	if log := start(wrappers); !strings.Contains(log, `name="recovery" kind=age-x25519 key=`+recipient) {
		t.Fatalf("added age wrapper log = %q", log)
	}
	added := events()
	// Events of the same second have no fixed order.
	if len(added) != before+1 || !slices.ContainsFunc(added, func(event store.KeyRecoveryEvent) bool {
		return event.ActorID == serverStartActor && event.RecoveryKeyID == recipient
	}) {
		t.Fatalf("events = %#v", added)
	}
	if log := start(wrappers); strings.Contains(log, "encryption wrapper") || len(events()) != before+1 {
		t.Fatalf("a start with no change reported one: %q", log)
	}
}

// An age row whose recipient is not in the configuration is not a recovery path
// that the owner can rely on.
func TestRetireCountsOnlyConfiguredRecoveryWrapper(t *testing.T) {
	ctx := context.Background()
	db, _, actor := retireFixture(t)
	wrappers := map[string]keywrap.KeyWrapper{"kms": newOpaqueWrapper(), "recovery": newAgeWrapper(t)}
	if err := startWith(db, wrappers, nil); err != nil {
		t.Fatal(err)
	}
	wrappers["recovery"] = newAgeWrapper(t)
	removed, err := retirePasswordWrapping(ctx, db, wrappers, actor, testOwnerSPIFFEID, false)
	if removed || err == nil {
		t.Fatalf("removed = %v, err = %v", removed, err)
	}
}
