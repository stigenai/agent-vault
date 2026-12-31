package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Infisical/agent-vault/internal/fleetconfig"
	"github.com/Infisical/agent-vault/internal/fleetplan"
	"github.com/Infisical/agent-vault/internal/notify"
	"github.com/Infisical/agent-vault/internal/ratelimit"
	"github.com/Infisical/agent-vault/internal/store"
)

// The load at server start must not change an agent that is an instance owner.
func TestReconcileFleetRefusesAChangeOfAnOwnerAgent(t *testing.T) {
	noImports := func(*fleetplan.Plan) ([]FleetImport, error) { return nil, nil }
	cases := map[string]struct {
		change  func(*fleetconfig.Manifest)
		refused bool
	}{
		"demote":            {func(m *fleetconfig.Manifest) { m.Agents[0].Role = "member" }, true},
		"new SPIFFE ID":     {func(m *fleetconfig.Manifest) { m.Agents[0].SPIFFEID += "-2"; m.Agents[0].Role = "owner" }, true},
		"no change of role": {func(m *fleetconfig.Manifest) { m.Agents[0].Role = "owner" }, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv, ms, _ := setupFleetApplyTest(t)
			manifest := fleetApplyManifest()
			if err := srv.ReconcileFleet(context.Background(), manifest, noImports); err != nil {
				t.Fatal(err)
			}
			agent, err := ms.GetAgentByName(context.Background(), manifest.Agents[0].Name)
			if err != nil {
				t.Fatal(err)
			}
			if err := ms.UpdateAgentRole(context.Background(), agent.ID, "owner"); err != nil {
				t.Fatal(err)
			}
			tc.change(manifest)
			err = srv.ReconcileFleet(context.Background(), manifest, noImports)
			if tc.refused != (err != nil && strings.Contains(err.Error(), "instance owner")) {
				t.Fatalf("err = %v", err)
			}
			if after, _ := ms.GetAgentByName(context.Background(), manifest.Agents[0].Name); after.Role != "owner" {
				t.Fatalf("role = %q", after.Role)
			}
		})
	}
}

type managedListStore struct {
	Store
	fail  bool
	calls int
}

func (m *managedListStore) ListManagedResources(ctx context.Context) ([]store.ManagedResource, error) {
	m.calls++
	if m.fail {
		return nil, errors.New("read failed")
	}
	return m.Store.ListManagedResources(ctx)
}

// The hint for a server with no owner must name a way that works.
func TestNoOwnerHint(t *testing.T) {
	const register = "No owner account exists. Run 'agent-vault auth register' to create the first account."
	const spiffe = "No active SPIFFE owner exists; one-time bootstrap cannot be replayed."
	closed := "No owner account exists. " + firstRegistrationClosed
	cases := map[string]struct {
		mode                  string
		setting, managed, bad bool
		want                  string
	}{
		"setting on":               {mode: "legacy", setting: true, want: closed},
		"setting off after a load": {mode: "hybrid", managed: true, want: closed},
		"failed read":              {mode: "legacy", bad: true, want: closed},
		"not closed":               {mode: "legacy", want: register},
		"spiffe":                   {mode: "spiffe", setting: true, managed: true, want: spiffe},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			db, err := store.OpenStore(store.StoreConfig{SQLitePath: filepath.Join(t.TempDir(), "db.sqlite")})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			if tc.managed {
				vault, err := db.GetVault(ctx, store.DefaultVault)
				if err != nil {
					t.Fatal(err)
				}
				key := store.ManagedResourceKey{Kind: store.ManagedResourceVault, ResourceID: vault.ID}
				if _, err := db.CompareAndSwapManagedResource(ctx, key, "m", 0); err != nil {
					t.Fatal(err)
				}
			}
			limit, _ := ratelimit.LoadFromEnv()
			counting := &managedListStore{Store: db, fail: tc.bad}
			srv := NewWithRuntime("127.0.0.1:0", counting, make([]byte, 32), notify.New(nil), false, "http://127.0.0.1:14321",
				slog.New(slog.DiscardHandler), RuntimeOptions{AuthMode: tc.mode, CloseFirstRegistration: tc.setting, RateLimit: limit})
			// Login gives 404 in spiffe mode.
			method, path := http.MethodPost, "/v1/auth/login"
			if tc.mode == "spiffe" {
				method, path = http.MethodGet, "/v1/auth/me"
			}
			// The second request is inside the throttle time.
			for range 2 {
				response := httptest.NewRecorder()
				srv.httpServer.Handler.ServeHTTP(response, httptest.NewRequest(method, path, strings.NewReader("{}")))
				var body map[string]string
				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if response.Code != http.StatusServiceUnavailable || body["error"] != "not_initialized" || body["message"] != tc.want {
					t.Fatalf("%d %q: %q", response.Code, body["error"], body["message"])
				}
			}
			status := readStatus(t, srv)
			want := tc.want
			if tc.want == register {
				want = ""
			}
			if status.Closed != want || !status.NeedsFirstUser {
				t.Fatalf("status = %+v, want closed %q", status, want)
			}
			if counting.calls > 1 {
				t.Fatalf("ListManagedResources calls = %d", counting.calls)
			}
		})
	}
}

type statusBody struct {
	NeedsFirstUser bool   `json:"needs_first_user"`
	Closed         string `json:"first_registration_closed"`
}

func readStatus(t *testing.T, srv *Server) statusBody {
	t.Helper()
	response := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
	var body statusBody
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", response.Code, response.Body)
	}
	return body
}

// The first request to a new server can be the status request of the web page.
func TestStatusTellsThatFirstRegistrationIsClosed(t *testing.T) {
	closed := "No owner account exists. " + firstRegistrationClosed
	cases := map[string]struct {
		mode                 string
		setting, initialized bool
		want                 string
	}{
		"legacy, setting on": {mode: "legacy", setting: true, want: closed},
		"hybrid, setting on": {mode: "hybrid", setting: true, want: closed},
		"not closed":         {mode: "legacy"},
		"spiffe, no setting": {mode: "spiffe", want: "No active SPIFFE owner exists; one-time bootstrap cannot be replayed."},
		"owner exists":       {mode: "legacy", setting: true, initialized: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv := NewWithRuntime("127.0.0.1:0", newMockStore(), make([]byte, 32), nil, tc.initialized, "http://127.0.0.1:14321",
				slog.New(slog.DiscardHandler), RuntimeOptions{AuthMode: tc.mode, CloseFirstRegistration: tc.setting})
			status := readStatus(t, srv)
			if status.Closed != tc.want || status.NeedsFirstUser == tc.initialized {
				t.Fatalf("status = %+v, want closed %q", status, tc.want)
			}
		})
	}
}

// With the fleet file load, no person claims the instance over HTTP.
func TestFirstRegistrationIsClosedWithFleetLoad(t *testing.T) {
	for mode, want := range map[string]int{
		"legacy": http.StatusForbidden, "hybrid": http.StatusForbidden, "spiffe": http.StatusNotFound,
	} {
		t.Run(mode, func(t *testing.T) {
			ms := newMockStore()
			srv := NewWithRuntime("127.0.0.1:0", ms, make([]byte, 32), nil, false, "http://127.0.0.1:14321",
				slog.New(slog.DiscardHandler), RuntimeOptions{AuthMode: mode, CloseFirstRegistration: true})
			response := httptest.NewRecorder()
			srv.httpServer.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/auth/register",
				strings.NewReader(`{"email":"first@example.com","password":"long-enough-password"}`)))
			if response.Code != want {
				t.Fatalf("status = %d: %s", response.Code, response.Body)
			}
			if users, _ := ms.CountUsers(context.Background()); users != 0 {
				t.Fatalf("users = %d", users)
			}
		})
	}
}
