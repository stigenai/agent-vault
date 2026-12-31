package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/Infisical/agent-vault/internal/auth"
	"github.com/Infisical/agent-vault/internal/keywrap"
	"github.com/Infisical/agent-vault/internal/keywrap/agerecovery"
	"github.com/Infisical/agent-vault/internal/store"
	"github.com/spf13/cobra"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"google.golang.org/grpc"
)

func TestPerformKeyRecoveryPromotesAndAuditsAtomically(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "recovery.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	original, verification, err := auth.SetupPasswordless()
	if err != nil {
		t.Fatal(err)
	}
	defer original.Wipe()
	if err := db.SetMasterKeyRecord(ctx, verificationToStoreRecord(verification)); err != nil {
		t.Fatal(err)
	}
	binding, err := keywrap.EnsureInstanceBinding(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	oldPrimary := &commandTestWrapper{identity: keywrap.Identity{Provider: "test-kms", KeyID: "failed-key"}}
	if _, err := keywrap.EnsurePrimary(ctx, db, oldPrimary, original.Key(), binding, serverStartActor); err != nil {
		t.Fatal(err)
	}
	ageIdentity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := agerecovery.New(ageIdentity.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keywrap.EnsureAdditional(ctx, db, recovery, original.Key(), binding, serverStartActor); err != nil {
		t.Fatal(err)
	}
	spiffeID := "spiffe://cluster.example/ns/operators/sa/recovery"
	bootstrap, err := db.BootstrapSPIFFEOwners(ctx, []string{spiffeID})
	if err != nil || !bootstrap.Applied {
		t.Fatalf("bootstrap owner = %#v, %v", bootstrap, err)
	}
	actor, err := db.GetAgentBySPIFFEID(ctx, spiffeID)
	if err != nil {
		t.Fatal(err)
	}
	newPrimary := &commandTestWrapper{identity: keywrap.Identity{Provider: "test-kms", KeyID: "replacement-key"}}
	wrongIdentity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if err := performKeyRecovery(ctx, db, recovery, newPrimary, []byte(wrongIdentity.String()), actor, spiffeID); err == nil {
		t.Fatal("wrong recovery identity succeeded")
	}
	primary, err := db.GetPrimaryDEKWrapping(ctx)
	if err != nil || primary.KeyID != "failed-key" {
		t.Fatalf("failed recovery changed primary = %#v, %v", primary, err)
	}
	events, err := ownerEvents(ctx, db)
	if err != nil || len(events) != 0 {
		t.Fatalf("failed recovery wrote audit success = %#v, %v", events, err)
	}
	if err := db.UpdateAgentRole(ctx, actor.ID, "member"); err != nil {
		t.Fatal(err)
	}
	if err := performKeyRecovery(ctx, db, recovery, newPrimary, []byte(ageIdentity.String()), actor, spiffeID); err == nil {
		t.Fatal("stale owner authorization was accepted by promotion transaction")
	}
	if err := db.UpdateAgentRole(ctx, actor.ID, "owner"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "identity.txt")
	headers := "# created: 2026-01-01T00:00:00Z\n# public key: " + ageIdentity.Recipient().String() + "\n"
	key := ageIdentity.String() + "\n"
	readFile := func(content string) []byte {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		text, err := readRecoveryIdentity(&cobra.Command{}, path)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	baselineEvents, err := db.ListKeyRecoveryEvents(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	newPrimary.wrapCalls.Store(0)
	for _, input := range []struct{ name, content string }{
		{"comments only", headers},
		{"two identities", headers + key + wrongIdentity.String() + "\n"},
	} {
		t.Run(input.name, func(t *testing.T) {
			if err := performKeyRecovery(ctx, db, recovery, newPrimary, readFile(input.content), actor, spiffeID); err == nil {
				t.Fatal("invalid identity file was accepted")
			}
			primary, err := db.GetPrimaryDEKWrapping(ctx)
			if err != nil || primary.KeyID != "failed-key" {
				t.Fatal("failed recovery did not preserve the primary")
			}
			events, err := db.ListKeyRecoveryEvents(ctx, 10)
			if err != nil || len(events) != len(baselineEvents) || newPrimary.wrapCalls.Load() != 0 {
				t.Fatal("failed recovery called the replacement wrapper or wrote an audit event")
			}
		})
	}
	if err := performKeyRecovery(ctx, db, recovery, newPrimary, readFile(headers+key), actor, spiffeID); err != nil {
		t.Fatal(err)
	}
	primary, err = db.GetPrimaryDEKWrapping(ctx)
	if err != nil || primary.KeyID != "replacement-key" {
		t.Fatalf("primary = %#v, %v", primary, err)
	}
	events, err = ownerEvents(ctx, db)
	if err != nil || len(events) != 1 {
		t.Fatalf("events = %#v, %v", events, err)
	}
	event := events[0]
	if event.ActorSPIFFEID != spiffeID || event.ActorID != actor.ID ||
		event.RecoveryProvider != "age-x25519" || event.NewPrimaryKeyID != "replacement-key" {
		t.Fatalf("event = %#v", event)
	}
	if bytes.Contains([]byte(event.RecoveryKeyID+event.NewPrimaryKeyID), original.Key()) {
		t.Fatal("audit metadata contained DEK bytes")
	}
}

func TestPerformKeyRecoveryRejectsNonOwnerBeforeUnwrap(t *testing.T) {
	actor := &store.Agent{ID: "member", SPIFFEID: "spiffe://example/member", Role: "member", Status: "active"}
	err := performKeyRecovery(context.Background(), nil, nil, nil, []byte("identity"), actor, actor.SPIFFEID)
	if err == nil || err.Error() != "key recovery requires an active SPIFFE instance owner" {
		t.Fatalf("unexpected error = %v", err)
	}
}

func TestReadRecoveryIdentityRequiresPrivateFileOrStdin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.txt")
	if err := os.WriteFile(path, []byte("AGE-SECRET-KEY-test"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	identity, err := readRecoveryIdentity(cmd, path)
	if err != nil || string(identity) != "AGE-SECRET-KEY-test" {
		t.Fatalf("private file = %q, %v", identity, err)
	}
	// #nosec G302 -- deliberately make the fixture unsafe to verify rejection.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readRecoveryIdentity(cmd, path); err == nil {
		t.Fatal("group/world-readable recovery identity was accepted")
	}
	cmd.SetIn(strings.NewReader("AGE-SECRET-KEY-stdin"))
	identity, err = readRecoveryIdentity(cmd, "-")
	if err != nil || string(identity) != "AGE-SECRET-KEY-stdin" {
		t.Fatalf("stdin identity = %q, %v", identity, err)
	}
}

func TestOpenRecoveryRuntimeTrustDomain(t *testing.T) {
	// The environment must not override the config file. Setenv restores each value.
	for _, name := range []string{
		"DATABASE_URL", "AGENT_VAULT_SQLITE_PATH",
		"AGENT_VAULT_AUTH_MODE", "AGENT_VAULT_AUTH_WORKLOAD_API", "AGENT_VAULT_AUTH_TRUST_DOMAINS",
	} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	const (
		owner   = "spiffe://sub.cluster.example/ns/operators/sa/recovery"
		revoked = "spiffe://sub.cluster.example/ns/operators/sa/revoked"
		member  = "spiffe://sub.cluster.example/ns/operators/sa/member"
		unknown = "spiffe://sub.cluster.example/ns/operators/sa/unknown"

		domainError = "key recovery requires a SPIFFE ID in a trust domain listed in auth.trust_domains"
		ownerError  = "key recovery requires the current SPIFFE ID to be an active instance owner"
	)
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "recovery.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.BootstrapSPIFFEOwners(ctx, []string{owner, revoked, member}); err != nil {
		t.Fatal(err)
	}
	ownerAgent, err := db.GetAgentBySPIFFEID(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	revokedAgent, err := db.GetAgentBySPIFFEID(ctx, revoked)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RevokeAgent(ctx, revokedAgent.ID); err != nil {
		t.Fatal(err)
	}
	memberAgent, err := db.GetAgentBySPIFFEID(ctx, member)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAgentRole(ctx, memberAgent.ID, "member"); err != nil {
		t.Fatal(err)
	}

	// Each denial uses a list that differs from the success list only as stated.
	const parentOnly = `"spiffe://cluster.example"`
	const both = `"spiffe://other.example", "spiffe://sub.cluster.example"`
	for _, tc := range []struct {
		name, id, domains, wantErr string
	}{
		{"subdomain of an allowed domain", owner, parentOnly, domainError},
		{"domain second in the list", owner, both, ""},
		{"unknown path", unknown, both, ownerError},
		{"revoked owner", revoked, both, ownerError},
		{"active member", member, both, ownerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket := serveFakeWorkloadAPI(t, tc.id)
			configPath := filepath.Join(t.TempDir(), "server.toml")
			body := "schema_version = 1\n[server]\nexternal_address = \"https://vault.cluster.example\"\n" +
				"[database]\nsqlite_path = \"" + dbPath + "\"\n" +
				"[auth]\nmode = \"hybrid\"\nworkload_api = \"unix://" + socket + "\"\n" +
				"trust_domains = [" + tc.domains + "]\n"
			if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			runtime, err := openRecoveryRuntime(ctx, configPath)
			defer runtime.close()
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr || runtime != nil {
					t.Fatalf("runtime = %v, error = %v; want nil, %q", runtime != nil, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if runtime.spiffeID != tc.id || runtime.actor.ID != ownerAgent.ID || runtime.actor.SPIFFEID != tc.id || runtime.actor.Role != "owner" {
				t.Fatalf("spiffeID = %q, actor = %#v", runtime.spiffeID, runtime.actor)
			}
		})
	}
}

type fakeWorkloadAPI struct {
	workload.UnimplementedSpiffeWorkloadAPIServer
	svid *workload.X509SVID
}

func (f fakeWorkloadAPI) FetchX509SVID(_ *workload.X509SVIDRequest, stream workload.SpiffeWorkloadAPI_FetchX509SVIDServer) error {
	if err := stream.Send(&workload.X509SVIDResponse{Svids: []*workload.X509SVID{f.svid}}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

// serveFakeWorkloadAPI serves a self-signed SVID for rawID and returns the socket path.
func serveFakeWorkloadAPI(t *testing.T, rawID string) string {
	t.Helper()
	id := spiffeid.RequireFromString(rawID)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		URIs: []*url.URL{id.TrustDomain().ID().URL()},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		URIs: []*url.URL{id.URL()}, KeyUsage: x509.KeyUsageDigitalSignature,
	}, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	// A short directory: a Unix socket path has a length limit.
	dir, err := os.MkdirTemp("", "wl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(server, fakeWorkloadAPI{svid: &workload.X509SVID{
		SpiffeId: rawID, X509Svid: leafDER, X509SvidKey: keyDER, Bundle: caDER,
	}})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return socket
}
