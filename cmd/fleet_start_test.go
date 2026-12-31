//go:build unix

package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	runtimeconfig "github.com/Infisical/agent-vault/internal/config"
	"github.com/Infisical/agent-vault/internal/keywrap"
	"github.com/Infisical/agent-vault/internal/store"
	"github.com/Infisical/agent-vault/internal/substrate"
	"github.com/Infisical/agent-vault/internal/substrate/credproviderpb"
	"github.com/Infisical/agent-vault/internal/workloadidentity"
)

const (
	fleetStartArgsEnv = "AV_TEST_SERVER_ARGS"
	fleetStartActor   = "spiffe://substrate-actor.local/actor/space/task"
	fleetStartValue   = "s3cret-import-value"
	// fleetStartWrapperEnv makes the child process use a test key provider:
	// "up" works, "down" fails.
	fleetStartWrapperEnv = "AV_TEST_KEY_PROVIDER"
)

// TestFleetStartServerProcess is not a test. It runs the server command in a
// child process for the tests in this file.
func TestFleetStartServerProcess(t *testing.T) {
	args := os.Getenv(fleetStartArgsEnv)
	if args == "" {
		t.Skip("child process helper")
	}
	if state := os.Getenv(fleetStartWrapperEnv); state != "" {
		buildKeyWrappers = func(_ context.Context, configs []runtimeconfig.KeyWrapperConfig, _ *workloadidentity.Source, _ []string) (map[string]keywrap.KeyWrapper, error) {
			wrapper := newEncryptedFaultWrapper("aws-kms", "test-key", 7)
			wrapper.setFault(state == "down", false)
			return map[string]keywrap.KeyWrapper{configs[0].Name: wrapper}, nil
		}
	}
	rootCmd.SetArgs(strings.Split(args, "\n"))
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fleetStartServer struct {
	httpAddr, grpcAddr, proxyAddr string
	output                        *lockedBuffer
	done                          chan error
	cmd                           *exec.Cmd
}

type fleetStartFixture struct {
	dir, fleetPath string
	databaseURL    string
	keyProvider    string // "", "up" or "down"
	settingOff     bool   // start without fleet.apply_on_start and with an empty password variable
	serverBundle   string
	clientCA       string
	clientTLS      *tls.Config
}

func newFleetStartFixture(t *testing.T) *fleetStartFixture {
	t.Helper()
	dir := t.TempDir()
	f := &fleetStartFixture{dir: dir, fleetPath: filepath.Join(dir, "fleet.toml")}

	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leaf := func(serial int64, template x509.Certificate) []byte {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		template.SerialNumber = big.NewInt(serial)
		template.NotBefore, template.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, &template, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, _ := x509.MarshalECPrivateKey(key)
		return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	}
	server := leaf(2, x509.Certificate{
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	gateway, _ := url.Parse(substrate.DefaultGatewayIdentity)
	client := leaf(3, x509.Certificate{
		URIs: []*url.URL{gateway}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	f.serverBundle = f.write(t, "server.pem", server)
	f.clientCA = f.write(t, "ca.pem", caPEM)
	pair, err := tls.X509KeyPair(client, client)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	f.clientTLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pool}
	return f
}

func (f *fleetStartFixture) write(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil { //nolint:gosec // test directory
		t.Fatal(err)
	}
	return path
}

func (f *fleetStartFixture) writeFleet(t *testing.T, importPath, instanceRole string) {
	t.Helper()
	f.write(t, "fleet.toml", []byte(fmt.Sprintf(`schema_version = 1
manager = "start-test"

[[agents]]
name = "worker"
spiffe_id = %q
role = %q

[[vaults]]
name = "app"

[[vaults.grants]]
agent = "worker"
role = "proxy"

[[vaults.imports]]
name = "API_KEY"
from = "file://%s"
`, fleetStartActor, instanceRole, importPath)))
}

func freeAddress(t *testing.T) (string, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String(), l.Addr().(*net.TCPAddr).Port
}

func (f *fleetStartFixture) encryptionConfig() string {
	if f.keyProvider == "" {
		return ""
	}
	return `
[encryption]
primary_wrapper = "primary"

[[encryption.wrappers]]
name = "primary"
kind = "aws-kms"
[encryption.wrappers.aws_kms]
key_arn = "arn:aws:kms:us-east-1:000000000000:key/test"
region = "us-east-1"
`
}

func (s *fleetStartServer) waitFailure(t *testing.T) {
	t.Helper()
	select {
	case err := <-s.done:
		s.done <- err
		if err == nil {
			t.Fatalf("exit status 0\n%s", s.output)
		}
	case <-time.After(90 * time.Second):
		t.Fatalf("server did not exit\n%s", s.output)
	}
}

// keyState reports what the database holds of the data key.
func keyState(t *testing.T, f *fleetStartFixture) (hasRecord, hasKeyCopy bool, wrappings int) {
	t.Helper()
	db, err := store.OpenStore(store.StoreConfig{SQLitePath: filepath.Join(f.dir, "db.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	record, err := db.GetMasterKeyRecord(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rows, err := db.(store.DEKWrappingStore).ListDEKWrappings(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if record == nil {
		return false, false, len(rows)
	}
	return true, record.DEKPlaintext != nil || record.DEKCiphertext != nil, len(rows)
}

var ownerHint = regexp.MustCompile(`No owner account exists\..*create the owner at the prompt\.`)

// An empty database, no master password and no terminal: the key provider
// wraps the new data key.
func TestFleetApplyOnStartWithKeyProvider(t *testing.T) {
	f := newFleetStartFixture(t)
	f.writeFleet(t, f.write(t, "value", []byte(fleetStartValue)), "no-access")

	f.keyProvider = "down"
	f.start(t, "").waitFailure(t)
	if hasRecord, _, wrappings := keyState(t, f); hasRecord || wrappings != 0 {
		t.Fatalf("after a failed provider: record=%v wrappings=%d", hasRecord, wrappings)
	}

	f.keyProvider = "up"
	for range 2 {
		s := f.start(t, "")
		s.waitReady(t)
		if got := s.fetch(t, f); got != fleetStartValue {
			t.Fatalf("FetchSecret = %q", got)
		}
		// The "no owner" hint names the password options. It is not a question.
		if strings.Contains(ownerHint.ReplaceAllString(s.output.String(), ""), "password") {
			t.Fatalf("server asked for a password\n%s", s.output)
		}
		s.stop()
		if hasRecord, hasKeyCopy, wrappings := keyState(t, f); !hasRecord || hasKeyCopy || wrappings != 1 {
			t.Fatalf("record=%v keyCopy=%v wrappings=%d", hasRecord, hasKeyCopy, wrappings)
		}
	}
}

// With no key provider, the start still fails and makes no data key.
func TestStartWithNoProviderAndNoTerminalMakesNoKey(t *testing.T) {
	f := newFleetStartFixture(t)
	f.writeFleet(t, f.write(t, "value", []byte(fleetStartValue)), "no-access")
	s := f.start(t, "")
	s.waitFailure(t)
	if !strings.Contains(s.output.String(), "password input") {
		t.Fatalf("unexpected failure\n%s", s.output)
	}
	if hasRecord, _, _ := keyState(t, f); hasRecord {
		t.Fatal("a data key was made")
	}
}

// start runs "agent-vault server" in a child process. stdin is the master
// password input; extra are more server arguments.
func (f *fleetStartFixture) start(t *testing.T, stdin string, extra ...string) *fleetStartServer {
	t.Helper()
	s := &fleetStartServer{output: &lockedBuffer{}, done: make(chan error, 1)}
	var httpPort, proxyPort int
	s.httpAddr, httpPort = freeAddress(t)
	s.proxyAddr, proxyPort = freeAddress(t)
	s.grpcAddr, _ = freeAddress(t)
	database := fmt.Sprintf("sqlite_path = %q", filepath.Join(f.dir, "db.sqlite"))
	if f.databaseURL != "" {
		database = `url = "env://AV_TEST_DATABASE"`
	}
	fleetSetting := f.fleetPath
	if f.settingOff {
		fleetSetting = ""
	}
	configPath := f.write(t, "server-"+strconv.Itoa(httpPort)+".toml", []byte(fmt.Sprintf(`schema_version = 1

[server]
port = %d
proxy_port = %d

[database]
%s

[telemetry]
enabled = false

[fleet]
apply_on_start = %q

[substrate_provider]
listen_address = %q
server_cred_bundle = %q
client_ca_file = %q
`, httpPort, proxyPort, database, fleetSetting, s.grpcAddr, f.serverBundle, f.clientCA)+f.encryptionConfig()))

	args := append([]string{"server", "--config", configPath}, extra...)
	s.cmd = exec.Command(os.Args[0], "-test.run=^TestFleetStartServerProcess$") //nolint:gosec // the test binary
	// A clean environment: no AGENT_VAULT_* or database setting from the host.
	s.cmd.Env = []string{
		"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"),
		fleetStartArgsEnv + "=" + strings.Join(args, "\n"), "AV_TEST_DATABASE=" + f.databaseURL,
		fleetStartWrapperEnv + "=" + f.keyProvider,
	}
	if f.settingOff {
		s.cmd.Env = append(s.cmd.Env, "AGENT_VAULT_MASTER_PASSWORD=")
	}
	s.cmd.Stdin = strings.NewReader(stdin)
	s.cmd.Stdout, s.cmd.Stderr = s.output, s.output
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { s.done <- s.cmd.Wait() }()
	t.Cleanup(func() { s.stop() })
	return s
}

func (s *fleetStartServer) stop() {
	_ = s.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-s.done:
		s.done <- err
	case <-time.After(20 * time.Second):
		_ = s.cmd.Process.Kill()
	}
}

func (s *fleetStartServer) waitReady(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-s.done:
			s.done <- err
			t.Fatalf("server exited before it was ready: %v\n%s", err, s.output)
		default:
		}
		response, err := http.Get("http://" + s.httpAddr + "/health/ready")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("server not ready\n%s", s.output)
}

func (s *fleetStartServer) fetch(t *testing.T, f *fleetStartFixture) string {
	t.Helper()
	conn, err := grpc.NewClient(s.grpcAddr, grpc.WithTransportCredentials(credentials.NewTLS(f.clientTLS)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	response, err := credproviderpb.NewCredentialProviderClient(conn).FetchSecret(ctx,
		&credproviderpb.FetchSecretRequest{Uri: "ate-secret://agent-vault/app/API_KEY", ActorSpiffeId: fleetStartActor},
		grpc.WaitForReady(true))
	if err != nil {
		t.Fatalf("FetchSecret: %v\n%s", err, s.output)
	}
	return string(response.GetOpaqueBytes())
}

func listening(address string) bool {
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// writePipe releases a server that waits on the import pipe.
func writePipe(t *testing.T, path string, servers ...*fleetStartServer) {
	t.Helper()
	written := make(chan error, 1)
	go func() { written <- os.WriteFile(path, []byte(fleetStartValue), 0o600) }()
	select {
	case err := <-written:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(90 * time.Second):
		t.Fatalf("no server read the import\n%s", servers[0].output)
	}
}

func fleetStartCounts(t *testing.T, f *fleetStartFixture) (users, owners, sessions int) {
	t.Helper()
	path := filepath.Join(f.dir, "db.sqlite")
	db, err := store.OpenStore(store.StoreConfig{SQLitePath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	users, _ = db.CountUsers(context.Background())
	owners, _ = db.CountAllOwners(context.Background())
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	if err := raw.QueryRow("SELECT COUNT(*) FROM sessions").Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	return users, owners, sessions
}

func TestFleetApplyOnStart(t *testing.T) {
	f := newFleetStartFixture(t)
	pipe := filepath.Join(f.dir, "import.pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	f.writeFleet(t, pipe, "no-access")

	// The load waits on the pipe. No client listener is open in that time.
	first := f.start(t, "\n", "--password-stdin")
	time.Sleep(3 * time.Second)
	for _, address := range []string{first.httpAddr, first.grpcAddr, first.proxyAddr} {
		if listening(address) {
			t.Fatalf("%s accepts connections before the fleet load is complete\n%s", address, first.output)
		}
	}
	writePipe(t, pipe, first)
	first.waitReady(t)
	if got := first.fetch(t, f); got != fleetStartValue {
		t.Fatalf("FetchSecret = %q", got)
	}
	if !strings.Contains(first.output.String(), "system:fleet-apply-on-start") {
		t.Fatalf("log does not name the system actor\n%s", first.output)
	}
	first.stop()
	if users, owners, sessions := fleetStartCounts(t, f); users != 0 || owners != 0 || sessions != 0 {
		t.Fatalf("after load: users=%d owners=%d sessions=%d", users, owners, sessions)
	}

	// A second start changes nothing: it does not read the pipe again. It
	// also does not ask for an owner account.
	second := f.start(t, "")
	second.waitReady(t)
	if !strings.Contains(second.output.String(), "applied_operations=0") {
		t.Fatalf("second start changed resources\n%s", second.output)
	}
	if got := second.fetch(t, f); got != fleetStartValue {
		t.Fatalf("FetchSecret after restart = %q", got)
	}

	// With the fleet load, no person claims the instance over HTTP. The loaded
	// values stay, so this is also true after the setting is off.
	refuseFirstRegistration(t, second)
	namesAWayForTheFirstOwner(t, second)
	second.stop()
	f.settingOff = true
	third := f.start(t, "")
	third.waitReady(t)
	refuseFirstRegistration(t, third)
	namesAWayForTheFirstOwner(t, third)
	third.stop()
	if users, _, _ := fleetStartCounts(t, f); users != 0 {
		t.Fatalf("users = %d", users)
	}
}

// The start print and the login error must not name the refused registration.
func namesAWayForTheFirstOwner(t *testing.T, s *fleetStartServer) {
	t.Helper()
	const way = "create the owner at the prompt"
	if out := s.output.String(); strings.Contains(out, "auth register") || !strings.Contains(out, way) {
		t.Fatalf("start print:\n%s", out)
	}
	response, err := http.Post("http://"+s.httpAddr+"/v1/auth/login", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), way) {
		t.Fatalf("login: %d %s", response.StatusCode, body)
	}
}

func refuseFirstRegistration(t *testing.T, s *fleetStartServer) {
	t.Helper()
	response, err := http.Post("http://"+s.httpAddr+"/v1/auth/register", "application/json",
		strings.NewReader(`{"email":"first@example.com","password":"long-enough-password"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "apply_on_start") {
		t.Fatalf("first registration: %d %s", response.StatusCode, body)
	}
	// The web page reads the same refusal before it shows a form.
	page, err := http.Get("http://" + s.httpAddr + "/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = page.Body.Close() }()
	var status struct {
		NeedsFirstUser bool   `json:"needs_first_user"`
		Closed         string `json:"first_registration_closed"`
	}
	if err := json.NewDecoder(page.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if !status.NeedsFirstUser || !strings.Contains(status.Closed, "apply_on_start") {
		t.Fatalf("status: %+v", status)
	}
}

// With no fleet load, the start print depends on the presence of an owner.
func TestStartPrintOwnerHint(t *testing.T) {
	f := newFleetStartFixture(t)
	f.settingOff = true

	open := f.start(t, "")
	open.waitReady(t)
	response, err := http.Post("http://"+open.httpAddr+"/v1/auth/register", "application/json",
		strings.NewReader(`{"email":"first@example.com","password":"long-enough-password"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	open.stop() // the output is complete after the process ends
	if !strings.Contains(open.output.String(), "or visit http://"+open.httpAddr) {
		t.Fatalf("no register hint\n%s", open.output)
	}
	if _, owners, _ := fleetStartCounts(t, f); owners != 1 {
		t.Fatalf("owners = %d, register status %d", owners, response.StatusCode)
	}

	owned := f.start(t, "")
	owned.waitReady(t)
	owned.stop()
	if strings.Contains(owned.output.String(), "owner account") {
		t.Fatalf("owner hint on a server with an owner\n%s", owned.output)
	}
}

func TestFleetApplyOnStartFailuresExit(t *testing.T) {
	cases := map[string]struct {
		write func(t *testing.T, f *fleetStartFixture)
		want  string
	}{
		"missing file": {func(*testing.T, *fleetStartFixture) {}, "fleet.toml"},
		"unknown key": {func(t *testing.T, f *fleetStartFixture) {
			f.write(t, "fleet.toml", []byte("schema_version = 1\nmanager = \"m\"\nvalue = \""+fleetStartValue+"\"\n"))
		}, `unknown key "value"`},
		"missing import": {func(t *testing.T, f *fleetStartFixture) {
			f.writeFleet(t, filepath.Join(f.dir, "absent"), "no-access")
		}, `import "API_KEY" in vault "app"`},
		"stdin import": {func(t *testing.T, f *fleetStartFixture) {
			f.writeFleet(t, "x", "no-access")
			data, _ := os.ReadFile(f.fleetPath)
			f.write(t, "fleet.toml", []byte(strings.Replace(string(data), "file://x", "stdin://", 1)))
		}, `import "API_KEY" in vault "app"`},
		"owner agent": {func(t *testing.T, f *fleetStartFixture) {
			f.writeFleet(t, f.write(t, "value", []byte(fleetStartValue)), "owner")
		}, `agent "worker"`},
		"file too large": {func(t *testing.T, f *fleetStartFixture) {
			f.write(t, "fleet.toml", bytes.Repeat([]byte("#"), maxFleetStartFileBytes+1))
		}, "larger than"},
		"unadopted resource": {func(t *testing.T, f *fleetStartFixture) {
			f.write(t, "fleet.toml", []byte("schema_version = 1\nmanager = \"m\"\n[[vaults]]\nname = \"default\"\n"))
		}, `enable_adoption vault "default"`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFleetStartFixture(t)
			tc.write(t, f)
			s := f.start(t, "\n", "--password-stdin")
			select {
			case err := <-s.done:
				s.done <- err
				if err == nil {
					t.Fatalf("exit status 0\n%s", s.output)
				}
			case <-time.After(90 * time.Second):
				t.Fatalf("server did not exit\n%s", s.output)
			}
			output := s.output.String()
			if !strings.Contains(output, tc.want) {
				t.Fatalf("output does not contain %q\n%s", tc.want, output)
			}
			if strings.Contains(output, fleetStartValue) {
				t.Fatalf("output contains a secret value\n%s", output)
			}
			if _, owners, _ := fleetStartCounts(t, f); owners != 0 {
				t.Fatalf("owners = %d", owners)
			}
		})
	}
}

// Two replicas that start together on one PostgreSQL database must apply the
// file one time.
func TestFleetApplyOnStartPostgresReplicas(t *testing.T) {
	admin := os.Getenv("AGENT_VAULT_TEST_POSTGRES_URL")
	if admin == "" {
		t.Skip("set AGENT_VAULT_TEST_POSTGRES_URL to run PostgreSQL integration tests")
	}
	adminDB, err := sql.Open("pgx", admin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adminDB.Close() })
	name := "av_fleet_start_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if _, err := adminDB.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = adminDB.Exec("DROP DATABASE " + name + " WITH (FORCE)") })
	parsed, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Path = "/" + name

	f := newFleetStartFixture(t)
	f.databaseURL = parsed.String()
	pipe := filepath.Join(f.dir, "import.pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	f.writeFleet(t, pipe, "no-access")
	f.keyProvider = "up"
	replicas := []*fleetStartServer{f.start(t, ""), f.start(t, "")}
	time.Sleep(5 * time.Second) // let both reach the load
	writePipe(t, pipe, replicas...)
	applied := 0
	for _, replica := range replicas {
		replica.waitReady(t)
		if got := replica.fetch(t, f); got != fleetStartValue {
			t.Fatalf("FetchSecret = %q", got)
		}
		if !strings.Contains(replica.output.String(), "applied_operations=0") {
			applied++
		}
	}
	if applied != 1 {
		t.Fatalf("replicas that applied = %d\n%s\n%s", applied, replicas[0].output, replicas[1].output)
	}
}

// The fleet file is opened one time. A pipe must not stop the start.
func TestReadFleetFile(t *testing.T) {
	dir := t.TempDir()
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	small := filepath.Join(dir, "small")
	large := filepath.Join(dir, "large")
	if err := os.WriteFile(small, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(small, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(large, bytes.Repeat([]byte("#"), maxFleetStartFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, ok := range map[string]bool{small: true, link: true, pipe: false, large: false, dir: false} {
		data, err := readFleetFile(path)
		if ok != (err == nil) || ok && string(data) != "x" {
			t.Fatalf("readFleetFile(%s) = %q, %v", filepath.Base(path), data, err)
		}
	}
}
