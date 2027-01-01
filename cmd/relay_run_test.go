package cmd

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestWorkloadRelayEnvExposesOnlyProxyAndCASettings(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/v1/mitm/ca.pem" {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("X-MITM-Port", "14322")
		_, _ = w.Write([]byte("test-ca"))
	}))
	defer server.Close()
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	env, err := workloadRelayEnv([]string{
		"PATH=/bin",
		"AGENT_VAULT_TOKEN=durable-token",
		"AGENT_VAULT_ADDR=https://vault.example",
		"SPIFFE_ENDPOINT_SOCKET=unix:///run/spire.sock",
		"AWS_WEB_IDENTITY_TOKEN_FILE=/var/run/aws-token",
		"OP_CONNECT_TOKEN=provider-token",
		"HTTPS_PROXY=http://old-proxy:3128",
	}, server.URL, "127.0.0.1:32123", caPath)
	if err != nil {
		t.Fatal(err)
	}
	values := make(map[string]string)
	for _, item := range env {
		key, value, _ := strings.Cut(item, "=")
		values[key] = value
	}
	for _, key := range []string{"AGENT_VAULT_TOKEN", "AGENT_VAULT_ADDR", "SPIFFE_ENDPOINT_SOCKET", "AWS_WEB_IDENTITY_TOKEN_FILE", "OP_CONNECT_TOKEN"} {
		if _, ok := values[key]; ok {
			t.Fatalf("sensitive child variable %s remained", key)
		}
	}
	proxyURL, err := url.Parse(values["HTTPS_PROXY"])
	if err != nil {
		t.Fatal(err)
	}
	if proxyURL.Host != "127.0.0.1:32123" || proxyURL.User != nil {
		t.Fatalf("child proxy URL = %q", proxyURL)
	}
	if values["SSL_CERT_FILE"] != caPath {
		t.Fatalf("SSL_CERT_FILE = %q", values["SSL_CERT_FILE"])
	}
	data, err := os.ReadFile(caPath)
	if err != nil || string(data) != "test-ca" {
		t.Fatalf("CA file = %q, %v", data, err)
	}
}

func TestWorkloadRelayShutdown(t *testing.T) {
	serveResults := map[string]error{"normal close": nil, "serve error": errors.New("accept failed")}
	childResults := map[string]error{"child success": nil, "child exit 23": &ExitCodeError{Code: 23}}
	for serveName, serveErr := range serveResults {
		for childName, childErr := range childResults {
			t.Run(serveName+"/"+childName, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					calls := 0
					shutdown := func(ctx context.Context) error {
						calls++
						if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) != 5*time.Second {
							t.Errorf("shutdown deadline = %v, %v, want 5s from now", deadline, ok)
						}
						return nil
					}
					serveDone := make(chan error, 1)
					result := make(chan error, 1)
					go func() {
						result <- func() error {
							defer stopWorkloadRelay(shutdown, serveDone)
							return childErr
						}()
					}()

					synctest.Wait()
					if calls != 1 {
						t.Fatalf("shutdown calls = %d, want 1", calls)
					}
					if len(result) != 0 {
						t.Fatal("cleanup returned before Serve did")
					}
					serveDone <- serveErr
					if got := <-result; got != childErr {
						t.Fatalf("result = %v, want %v", got, childErr)
					}
					if calls != 1 {
						t.Fatalf("shutdown calls = %d after return, want 1", calls)
					}
					if len(serveDone) != 0 {
						t.Fatal("cleanup did not receive the Serve result")
					}
				})
			})
		}
	}
}

func TestRunWorkloadChildPropagatesExitAndCancellation(t *testing.T) {
	err := runWorkloadChild(context.Background(), "/bin/sh", []string{"-c", "exit 23"}, []string{"PATH=/bin:/usr/bin"})
	var exitErr *ExitCodeError
	if !errors.As(err, &exitErr) || exitErr.Code != 23 {
		t.Fatalf("exit error = %#v, want code 23", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ready := filepath.Join(t.TempDir(), "ready")
	go func() {
		defer cancel() // the deadline also cancels, so a broken child cannot hang the test
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(ready); err == nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	// The child makes the ready file only after it sets the trap.
	err = runWorkloadChild(ctx, "/bin/sh", []string{"-c", `trap 'exit 42' TERM; : > "$1"; while :; do sleep 1; done`, "sh", ready}, []string{"PATH=/bin:/usr/bin"})
	if !errors.As(err, &exitErr) || exitErr.Code != 42 {
		t.Fatalf("cancelled child error = %#v, want code 42", err)
	}
}
