package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Infisical/agent-vault/internal/fleetconfig"
	"github.com/Infisical/agent-vault/internal/fleetplan"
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
