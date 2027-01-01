package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	Initialized    bool   `json:"initialized"`
	NeedsFirstUser bool   `json:"needs_first_user"`
	Closed         string `json:"first_registration_closed"`
}

// getStatus reads the public status and requires HTTP 200.
func getStatus(t *testing.T, srv *Server) *httptest.ResponseRecorder {
	t.Helper()
	response := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", response.Code, response.Body)
	}
	return response
}

func readStatus(t *testing.T, srv *Server) statusBody {
	t.Helper()
	var body statusBody
	if err := json.Unmarshal(getStatus(t, srv).Body.Bytes(), &body); err != nil {
		t.Fatal(err)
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
			// The shared mock has one owner, so give these rows a count of zero.
			srv := NewWithRuntime("127.0.0.1:0", &ownerCountStore{Store: newMockStore()}, make([]byte, 32), nil, tc.initialized, "http://127.0.0.1:14321",
				slog.New(slog.DiscardHandler), RuntimeOptions{AuthMode: tc.mode, CloseFirstRegistration: tc.setting})
			status := readStatus(t, srv)
			if status.Closed != tc.want || status.NeedsFirstUser == tc.initialized {
				t.Fatalf("status = %+v, want closed %q", status, tc.want)
			}
		})
	}
}

// A second replica can make the first owner after this server started.
func TestStatusRefreshesOwner(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenStore(store.StoreConfig{SQLitePath: filepath.Join(t.TempDir(), "db.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	srv := NewWithRuntime("127.0.0.1:0", db, make([]byte, 32), notify.New(nil), false, "http://127.0.0.1:14321",
		slog.New(slog.DiscardHandler), RuntimeOptions{AuthMode: "legacy", CloseFirstRegistration: true})
	user, err := db.CreateUser(ctx, "owner@example.com", []byte("h"), []byte("s"), "owner", 1, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ActivateUser(ctx, user.ID); err != nil {
		t.Fatal(err)
	}

	response := getStatus(t, srv)
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	_, closed := body["first_registration_closed"]
	if body["initialized"] != true || body["needs_first_user"] != false || closed {
		t.Fatalf("status = %d: %s", response.Code, response.Body)
	}
}

type ownerCountStore struct {
	Store
	count int
	calls atomic.Int32
	err   error
}

func (o *ownerCountStore) CountAllOwners(context.Context) (int, error) {
	o.calls.Add(1)
	return o.count, o.err
}

// Status and the protected routes share one throttled owner check.
func TestStatusOwnerThrottle(t *testing.T) {
	for name, failure := range map[string]error{"no owner": nil, "count error": errors.New("read failed")} {
		t.Run(name, func(t *testing.T) {
			// A count with an error must not count as an owner.
			counting := &ownerCountStore{Store: newMockStore(), err: failure}
			if failure != nil {
				counting.count = 1
			}
			limit, _ := ratelimit.LoadFromEnv()
			srv := NewWithRuntime("127.0.0.1:0", counting, make([]byte, 32), notify.New(nil), false, "http://127.0.0.1:14321",
				slog.New(slog.DiscardHandler), RuntimeOptions{AuthMode: "legacy", RateLimit: limit, CloseFirstRegistration: true})
			get := func(path string) *httptest.ResponseRecorder {
				response := httptest.NewRecorder()
				srv.httpServer.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
				return response
			}
			check := func(initialized bool, protected int, calls int32) {
				t.Helper()
				var body map[string]any
				if err := json.Unmarshal(getStatus(t, srv).Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				// The closed notice stays until the replica finds an owner.
				_, closed := body["first_registration_closed"]
				if body["initialized"] != initialized || body["needs_first_user"] != !initialized || closed == initialized {
					t.Fatalf("status = %v, want initialized %v", body, initialized)
				}
				response := get("/v1/auth/me")
				if response.Code != protected || (protected == http.StatusServiceUnavailable) != strings.Contains(response.Body.String(), "not_initialized") {
					t.Fatalf("protected = %d: %s", response.Code, response.Body)
				}
				if got := counting.calls.Load(); got != calls {
					t.Fatalf("CountAllOwners calls = %d, want %d", got, calls)
				}
			}
			// A fixed clock makes the age of the last check exact. It is far from
			// the real time, so a check that ignores it fails.
			now := time.Unix(1_000_000, 0)
			srv.now = func() time.Time { return now }
			check(false, http.StatusServiceUnavailable, 1)
			counting.count, counting.err = 1, nil
			check(false, http.StatusServiceUnavailable, 1)
			// Only the clock moves, so the age comes from the time the server saved.
			now = now.Add(1999 * time.Millisecond)
			check(false, http.StatusServiceUnavailable, 1)
			now = now.Add(time.Millisecond)
			// The owner now exists, so authentication refuses the request.
			check(true, http.StatusUnauthorized, 2)
			now = now.Add(2000 * time.Millisecond)
			check(true, http.StatusUnauthorized, 2)
		})
	}

	// Only one of the requests that arrive together can claim the interval.
	// A lost claim is a race, so one round is not enough to find it.
	t.Run("concurrent requests", func(t *testing.T) {
		counting := &ownerCountStore{Store: newMockStore()}
		srv := NewWithRuntime("127.0.0.1:0", counting, make([]byte, 32), notify.New(nil), false, "http://127.0.0.1:14321",
			slog.New(slog.DiscardHandler), RuntimeOptions{AuthMode: "legacy"})
		for round := int32(1); round <= 5000; round++ {
			srv.lastInitCheck.Store(0)
			var ready atomic.Int32
			var done sync.WaitGroup
			for range 4 {
				done.Go(func() {
					// Spin, so that the requests start at the same time.
					for ready.Add(1); ready.Load() < 4; {
						runtime.Gosched()
					}
					srv.ownerExists(context.Background())
				})
			}
			done.Wait()
			if got := counting.calls.Load(); got != round {
				t.Fatalf("CountAllOwners calls = %d after %d intervals", got, round)
			}
		}
	})

	t.Run("local registration", func(t *testing.T) {
		// The count stays at zero, so only the registration can set the flag.
		limit, _ := ratelimit.LoadFromEnv()
		srv := NewWithRuntime("127.0.0.1:0", &ownerCountStore{Store: newMockStore()}, make([]byte, 32), notify.New(nil), false,
			"http://127.0.0.1:14321", slog.New(slog.DiscardHandler), RuntimeOptions{AuthMode: "legacy", RateLimit: limit})
		response := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/auth/register",
			strings.NewReader(`{"email":"first@example.com","password":"long-enough-password"}`)))
		if response.Code != http.StatusCreated {
			t.Fatalf("register = %d: %s", response.Code, response.Body)
		}
		if status := readStatus(t, srv); !status.Initialized {
			t.Fatalf("status = %+v", status)
		}
	})

	t.Run("initialized at start", func(t *testing.T) {
		counting := &ownerCountStore{Store: newMockStore()}
		srv := NewWithRuntime("127.0.0.1:0", counting, make([]byte, 32), notify.New(nil), true, "http://127.0.0.1:14321",
			slog.New(slog.DiscardHandler), RuntimeOptions{AuthMode: "legacy"})
		if status := readStatus(t, srv); !status.Initialized || counting.calls.Load() != 0 {
			t.Fatalf("status = %+v, calls = %d", status, counting.calls.Load())
		}
	})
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

// The owner check must not depend on the client that starts it.
func TestOwnerCheckSurvivesCanceledRequest(t *testing.T) {
	cases := map[string]struct {
		path                string
		owner, managed      bool
		firstCode, nextCode int
		message             string
	}{
		"status, owner":     {path: "/v1/status", owner: true, firstCode: 200, nextCode: 200},
		"catalog, owner":    {path: "/v1/service-catalog", owner: true, firstCode: 200, nextCode: 200},
		"catalog, no owner": {path: "/v1/service-catalog", firstCode: 503, nextCode: 503, message: "No owner account exists. Run 'agent-vault auth register' to create the first account."},
		"catalog, managed":  {path: "/v1/service-catalog", managed: true, firstCode: 503, nextCode: 503, message: "No owner account exists. " + firstRegistrationClosed},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			db, err := store.OpenStore(store.StoreConfig{SQLitePath: filepath.Join(t.TempDir(), "db.sqlite")})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			limit, _ := ratelimit.LoadFromEnv()
			srv := NewWithRuntime("127.0.0.1:0", db, make([]byte, 32), notify.New(nil), false, "http://127.0.0.1:14321",
				slog.New(slog.DiscardHandler), RuntimeOptions{AuthMode: "legacy", RateLimit: limit})
			now := time.Unix(1_000_000, 0)
			srv.now = func() time.Time { return now }
			if tc.owner {
				user, err := db.CreateUser(ctx, "owner@example.com", []byte("h"), []byte("s"), "owner", 1, 1, 1)
				if err != nil {
					t.Fatal(err)
				}
				if err := db.ActivateUser(ctx, user.ID); err != nil {
					t.Fatal(err)
				}
			}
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
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			get := func(ctx context.Context, want int) {
				t.Helper()
				response := httptest.NewRecorder()
				srv.httpServer.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, tc.path, nil).WithContext(ctx))
				if response.Code != want || !strings.Contains(response.Body.String(), tc.message) {
					t.Errorf("%s = %d: %.200s", tc.path, response.Code, response.Body)
				}
			}
			get(canceled, tc.firstCode)
			now = now.Add(1999 * time.Millisecond)
			get(ctx, tc.nextCode)
			status := readStatus(t, srv)
			if status.Initialized != tc.owner || status.NeedsFirstUser == tc.owner || (status.Closed != "") != tc.managed {
				t.Errorf("status = %+v", status)
			}
		})
	}
}

type contextStore struct {
	Store
	contexts []context.Context
}

func (c *contextStore) CountAllOwners(ctx context.Context) (int, error) {
	c.contexts = append(c.contexts, ctx)
	return 0, nil
}

func (c *contextStore) ListManagedResources(ctx context.Context) ([]store.ManagedResource, error) {
	c.contexts = append(c.contexts, ctx)
	return nil, nil
}

// A database that does not answer must not hold the check open.
func TestOwnerCheckHasADeadline(t *testing.T) {
	recording := &contextStore{Store: newMockStore()}
	srv := NewWithRuntime("127.0.0.1:0", recording, make([]byte, 32), notify.New(nil), false, "http://127.0.0.1:14321",
		slog.New(slog.DiscardHandler), RuntimeOptions{AuthMode: "legacy"})
	srv.ownerExists(context.Background())
	latest := time.Now().Add(2 * time.Second)
	if len(recording.contexts) != 2 {
		t.Fatalf("store calls = %d, want 2", len(recording.contexts))
	}
	for i, ctx := range recording.contexts {
		if deadline, ok := ctx.Deadline(); !ok || deadline.After(latest) {
			t.Errorf("call %d: deadline = %v %v, want at most %v", i, deadline, ok, latest)
		}
	}
}
