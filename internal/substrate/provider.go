// Package substrate makes Agent Vault a Substrate egress credential provider:
// a gRPC CredentialProvider.FetchSecret server the Substrate egress gateway
// dials over mTLS to fill an actor's request header from a vault credential.
// The secret goes to the gateway only; the actor never sees it.
//
// URIs are ate-secret://agent-vault/<vault>/<credential-key>. The caller must
// be the gateway (pinned URI SAN); the actor named in the request must be an
// active Agent Vault agent that holds a grant (any role) on <vault>: the agent
// whose SPIFFE ID equals actor_spiffe_id or, if none, the atespace-wide agent
// spiffe://<domain>/actor/<atespace>/*. Substrate makes one actor per task, so
// the wildcard avoids registering an agent per task.
package substrate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/Infisical/agent-vault/internal/crypto"
	"github.com/Infisical/agent-vault/internal/store"
	"github.com/Infisical/agent-vault/internal/substrate/credproviderpb"
)

const (
	// ProviderName is the ate-secret:// URI host this provider serves.
	ProviderName = "agent-vault"
	// DefaultGatewayIdentity is the Substrate egress gateway's pod identity.
	DefaultGatewayIdentity = "spiffe://cluster.local/ns/ate-system/sa/atenet-egress"
	// DefaultActorTrustDomain is the trust domain Substrate mints actor IDs in.
	DefaultActorTrustDomain = "substrate-actor.local"
)

// Store is the narrow persistence surface FetchSecret needs.
type Store interface {
	GetAgentBySPIFFEID(ctx context.Context, spiffeID string) (*store.Agent, error)
	GetVault(ctx context.Context, name string) (*store.Vault, error)
	GetVaultRole(ctx context.Context, actorID, vaultID string) (string, error)
	GetCredential(ctx context.Context, vaultID, key string) (*store.Credential, error)
	// GetCredentialSource returns sql.ErrNoRows for static credentials.
	GetCredentialSource(ctx context.Context, vaultID, key string) (*store.CredentialSource, error)
}

// SecretRef is a parsed ate-secret://agent-vault/<vault>/<key> URI.
type SecretRef struct {
	Vault string
	Key   string
}

// ParseURI parses and strictly validates an agent-vault credential URI.
func ParseURI(raw string) (SecretRef, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return SecretRef{}, fmt.Errorf("parsing credential URI: %w", err)
	}
	if u.Scheme != "ate-secret" || u.Host != ProviderName || u.User != nil {
		return SecretRef{}, fmt.Errorf("credential URI must be ate-secret://%s/<vault>/<key>", ProviderName)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.EscapedPath() != u.Path {
		return SecretRef{}, fmt.Errorf("credential URI must not carry a query, fragment, or percent-encoding")
	}
	seg := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(seg) != 2 || seg[0] == "" || seg[1] == "" {
		return SecretRef{}, fmt.Errorf("credential URI must be ate-secret://%s/<vault>/<key>", ProviderName)
	}
	return SecretRef{Vault: seg[0], Key: seg[1]}, nil
}

// Provider implements credproviderpb.CredentialProviderServer over the vault store.
type Provider struct {
	credproviderpb.UnimplementedCredentialProviderServer
	store            Store
	encKey           []byte
	actorTrustDomain string
}

// NewProvider builds a provider. encKey is the vault DEK (shared, not copied,
// so the server's shutdown wipe covers it).
func NewProvider(s Store, encKey []byte, actorTrustDomain string) *Provider {
	return &Provider{store: s, encKey: encKey, actorTrustDomain: actorTrustDomain}
}

var errDenied = status.Error(codes.PermissionDenied, "actor is not permitted to resolve this credential")

// FetchSecret authorizes the actor against the vault, then returns the
// decrypted credential. Status codes follow the Substrate contract:
// PermissionDenied/NotFound → 403, Unavailable → retryable 503.
func (p *Provider) FetchSecret(ctx context.Context, req *credproviderpb.FetchSecretRequest) (*credproviderpb.FetchSecretResponse, error) {
	ref, err := ParseURI(req.GetUri())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	actor := req.GetActorSpiffeId()
	if u, err := url.Parse(actor); err != nil || u.Scheme != "spiffe" || u.Host != p.actorTrustDomain {
		slog.WarnContext(ctx, "substrate credential denied: actor outside trust domain", "vault", ref.Vault)
		return nil, errDenied
	}

	agent, err := p.resolveAgent(ctx, actor)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			slog.WarnContext(ctx, "substrate credential denied: actor not registered", "actor", actor, "vault", ref.Vault)
			return nil, errDenied
		}
		return nil, status.Error(codes.Unavailable, "agent lookup failed")
	}
	if agent.Status != "active" || agent.RevokedAt != nil {
		slog.WarnContext(ctx, "substrate credential denied: agent inactive", "actor", actor, "agent", agent.Name, "vault", ref.Vault)
		return nil, errDenied
	}

	// A missing vault and a missing grant both deny, so an actor cannot probe
	// which vaults exist.
	vault, err := p.store.GetVault(ctx, ref.Vault)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.Unavailable, "vault lookup failed")
	}
	if vault == nil {
		slog.WarnContext(ctx, "substrate credential denied: no grant", "actor", actor, "vault", ref.Vault)
		return nil, errDenied
	}
	role, err := p.store.GetVaultRole(ctx, agent.ID, vault.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.Unavailable, "grant lookup failed")
	}
	if role == "" {
		slog.WarnContext(ctx, "substrate credential denied: no grant", "actor", actor, "vault", ref.Vault)
		return nil, errDenied
	}

	// Static and already-connected OAuth values are served as stored; OAuth
	// refresh and dynamic leases are not handled here. Reference-mode values
	// are served from the refresh scheduler's cache, gated by max_staleness
	// exactly as on the proxy path.
	cred, err := p.store.GetCredential(ctx, vault.ID, ref.Key)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, status.Errorf(codes.NotFound, "credential %q not found in vault %q", ref.Key, ref.Vault)
		}
		return nil, status.Error(codes.Unavailable, "credential lookup failed")
	}
	if err := p.requireFreshReference(ctx, vault.ID, ref.Key); err != nil {
		return nil, err
	}
	plaintext, err := crypto.Decrypt(cred.Ciphertext, cred.Nonce, p.encKey)
	if err != nil {
		return nil, status.Error(codes.Internal, "credential could not be decrypted")
	}
	if len(plaintext) == 0 {
		return nil, status.Errorf(codes.NotFound, "credential %q in vault %q has no value", ref.Key, ref.Vault)
	}
	slog.InfoContext(ctx, "substrate credential resolved", "actor", actor, "agent", agent.Name, "vault", ref.Vault, "key", ref.Key)
	return &credproviderpb.FetchSecretResponse{OpaqueBytes: plaintext}, nil
}

// requireFreshReference fails a reference-mode credential whose cached value
// has never been fetched or is older than max_staleness (retryable 503).
func (p *Provider) requireFreshReference(ctx context.Context, vaultID, key string) error {
	source, err := p.store.GetCredentialSource(ctx, vaultID, key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return status.Error(codes.Unavailable, "credential source lookup failed")
	}
	if !store.CredentialSourceUsable(source, time.Now().UTC()) {
		slog.WarnContext(ctx, "substrate credential unavailable: reference cache stale", "key", key, "health", source.Health)
		return status.Error(codes.Unavailable, "credential reference cache is stale or unavailable")
	}
	return nil
}

// resolveAgent returns the agent registered for actor, else the atespace
// wildcard agent. An exact match always wins, even if that agent later fails
// the active or grant checks: those deny rather than fall through to the
// wildcard, which keeps the outcome predictable. Returns sql.ErrNoRows when
// neither exists.
func (p *Provider) resolveAgent(ctx context.Context, actor string) (*store.Agent, error) {
	agent, err := p.store.GetAgentBySPIFFEID(ctx, actor)
	if err == nil {
		if agent.SPIFFEID != actor {
			return nil, sql.ErrNoRows
		}
		return agent, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	wild, ok := p.atespaceWildcard(actor)
	if !ok {
		return nil, sql.ErrNoRows
	}
	agent, err = p.store.GetAgentBySPIFFEID(ctx, wild)
	if err != nil {
		return nil, err
	}
	if agent.SPIFFEID != wild {
		return nil, sql.ErrNoRows
	}
	return agent, nil
}

// atespaceWildcard maps spiffe://<trust-domain>/actor/<atespace>/<name> to
// spiffe://<trust-domain>/actor/<atespace>/*. Any other shape has no wildcard.
func (p *Provider) atespaceWildcard(actor string) (string, bool) {
	prefix := "spiffe://" + p.actorTrustDomain + "/actor/"
	rest, ok := strings.CutPrefix(actor, prefix)
	if !ok {
		return "", false
	}
	seg := strings.Split(rest, "/")
	if len(seg) != 2 || seg[0] == "" || seg[1] == "" || seg[1] == "*" {
		return "", false
	}
	return prefix + seg[0] + "/*", true
}

// TLSFiles names the projected files the provider serves mTLS with.
type TLSFiles struct {
	// ServerCredBundle is a PEM private key + certificate chain (the
	// servicedns.podcert.ate.dev podCertificate projection).
	ServerCredBundle string
	// ClientCAFile is the CA bundle the gateway's client cert must chain to
	// (the podidentity.podcert.ate.dev ClusterTrustBundle projection).
	ClientCAFile string
	// GatewayIdentity is the only client URI SAN admitted.
	GatewayIdentity string
}

// ServerTLSConfig requires a client cert that chains to ClientCAFile and
// carries GatewayIdentity as a URI SAN. Both files are re-read per handshake
// so podCertificate rotation needs no restart.
func ServerTLSConfig(f TLSFiles) (*tls.Config, error) {
	if f.ServerCredBundle == "" || f.ClientCAFile == "" || f.GatewayIdentity == "" {
		return nil, fmt.Errorf("server cred bundle, client CA file, and gateway identity are required")
	}
	if _, err := loadPool(f.ClientCAFile); err != nil {
		return nil, err
	}
	getCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		b, err := os.ReadFile(f.ServerCredBundle)
		if err != nil {
			return nil, err
		}
		c, err := tls.X509KeyPair(b, b)
		return &c, err
	}
	// Fail at startup, not silently on every handshake.
	if _, err := getCert(nil); err != nil {
		return nil, fmt.Errorf("server cred bundle: %w", err)
	}
	verifySAN := func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("client certificate required")
		}
		for _, u := range cs.PeerCertificates[0].URIs {
			if u.String() == f.GatewayIdentity {
				return nil
			}
		}
		return fmt.Errorf("client identity %v is not the gateway %q", cs.PeerCertificates[0].URIs, f.GatewayIdentity)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			pool, err := loadPool(f.ClientCAFile)
			if err != nil {
				return nil, err
			}
			return &tls.Config{
				MinVersion:       tls.VersionTLS13,
				GetCertificate:   getCert,
				ClientAuth:       tls.RequireAndVerifyClientCert,
				ClientCAs:        pool,
				VerifyConnection: verifySAN,
			}, nil
		},
	}, nil
}

func loadPool(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading client CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("client CA file %s has no certificates", path)
	}
	return pool, nil
}

// NewGRPCServer returns a gRPC server serving p over tlsCfg.
func NewGRPCServer(p *Provider, tlsCfg *tls.Config) *grpc.Server {
	// WaitForHandlers: Stop must not return while a handler still reads the
	// DEK the server is about to wipe.
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsCfg)), grpc.WaitForHandlers(true))
	credproviderpb.RegisterCredentialProviderServer(gs, p)
	// Substrate v1 renamed the service. The messages did not change.
	v1 := credproviderpb.CredentialProvider_ServiceDesc
	v1.ServiceName = "substrate.credprovider.v1.CredentialProvider"
	gs.RegisterService(&v1, p)
	return gs
}
