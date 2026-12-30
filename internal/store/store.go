package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrNotFirstUser is returned by RegisterFirstUser when users already exist.
var ErrNotFirstUser = errors.New("users already exist; not first user")

const (
	ManagedResourceVault      = "vault"
	ManagedResourceAgent      = "agent"
	ManagedResourceGrant      = "grant"
	ManagedResourceService    = "service"
	ManagedResourceCredential = "credential"
)

// ManagedResourceKey uses stable database IDs where available. ScopeID is
// empty for instance resources, the vault ID for scoped resources, and
// ResourceID is a vault/agent ID or a scoped service/credential identity.
type ManagedResourceKey struct {
	Kind       string
	ScopeID    string
	ResourceID string
}

// ManagedResource records declarative ownership and its optimistic revision.
// Rows exist only for resources adopted by a manager; absence means unmanaged
// at revision zero.
type ManagedResource struct {
	ManagedResourceKey
	Manager   string
	Revision  int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ManagedResourceConflict is safe to return through reconciliation APIs. It
// contains resource identities and ownership metadata, never resource specs or
// credential values.
type ManagedResourceConflict struct {
	Key              ManagedResourceKey
	ExpectedManager  string
	ExpectedRevision int64
	ActualManager    string
	ActualRevision   int64
}

func (e *ManagedResourceConflict) Error() string {
	return fmt.Sprintf("managed %s %q revision conflict: expected manager %q revision %d, found manager %q revision %d",
		e.Key.Kind, e.Key.ResourceID, e.ExpectedManager, e.ExpectedRevision, e.ActualManager, e.ActualRevision)
}

// DefaultVault is the name of the automatically-seeded vault.
const DefaultVault = "default"

// Vault represents a logical grouping of credentials.
type Vault struct {
	ID        string
	Name      string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// VaultGrant represents an actor's (user or agent) access to a vault with a specific role.
type VaultGrant struct {
	ActorID   string
	ActorType string // "user" or "agent"
	VaultID   string
	VaultName string // populated via JOIN on reads (optional)
	Role      string // "proxy", "member", or "admin"
	CreatedAt time.Time
}

// Credential represents an encrypted credential within a vault.
// Ciphertext and Nonce are opaque bytes, encryption is handled
// by the caller, not the store.
type Credential struct {
	ID         string
	VaultID    string
	Key        string
	Type       string // "static" (default) or "oauth"
	Ciphertext []byte
	Nonce      []byte
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// CredentialOAuth stores the OAuth configuration and refresh state for
// an OAuth-type credential. The access token lives in credentials.ciphertext;
// this table stores everything needed to refresh it.
type CredentialOAuth struct {
	VaultID            string
	CredentialKey      string
	AuthorizationURL   string // empty = token upload mode
	TokenURL           string
	ClientID           string
	ClientSecretCT     []byte // nil for public clients
	ClientSecretNonce  []byte
	Scopes             string
	ScopeSeparator     string
	DisablePKCE        bool
	TokenAuthMethod    string // "client_secret_post" or "client_secret_basic"
	RefreshTokenCT     []byte
	RefreshTokenNonce  []byte
	TokenExpiresAt     *time.Time
	ConnectedAt        *time.Time
	LastRefreshedAt    *time.Time
	LastRefreshError   string
	LastRefreshErrorAt *time.Time
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// CredentialOAuthState holds a CSRF state + PKCE verifier for an
// in-flight OAuth consent redirect.
type CredentialOAuthState struct {
	ID            string
	StateHash     string
	CodeVerifier  string
	VaultID       string
	CredentialKey string
	RedirectURL   string
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// OAuthCredentialConfig bridges the handler layer to the store for
// ApplyProposal — carries the OAuth provider config for a credential
// slot being created or updated.
type OAuthCredentialConfig struct {
	Key               string
	AuthorizationURL  string
	TokenURL          string
	ClientID          string
	ClientSecretCT    []byte
	ClientSecretNonce []byte
	Scopes            string
	ScopeSeparator    string
	DisablePKCE       bool
	TokenAuthMethod   string
}

// MasterKeyRecord holds the KEK/DEK key-wrapping artifacts.
// The sentinel is always encrypted with the DEK for verification.
// In password-protected mode: DEKCiphertext/DEKNonce hold the KEK-wrapped DEK.
// In passwordless mode: DEKPlaintext holds the unwrapped DEK.
type MasterKeyRecord struct {
	Sentinel      []byte // sentinel ciphertext (encrypted with DEK)
	SentinelNonce []byte // sentinel GCM nonce
	DEKCiphertext []byte // wrapped DEK (nil in passwordless mode)
	DEKNonce      []byte // DEK wrapping nonce (nil in passwordless mode)
	DEKPlaintext  []byte // unwrapped DEK (nil when password-protected)
	Salt          []byte // KDF salt (nil in passwordless mode)
	KDFTime       *uint32
	KDFMemory     *uint32
	KDFThreads    *uint8
	CreatedAt     time.Time
}

const (
	DEKWrappingPrimary = "primary"
	DEKWrappingActive  = "active"
	DEKWrappingRetired = "retired"
)

// DEKWrappingRecord stores ciphertext plus deliberately narrow public provider
// identity. Provider credentials and plaintext DEKs have no representation in
// this record.
type DEKWrappingRecord struct {
	ID         string
	Provider   string
	KeyID      string
	KeyVersion string
	WrappedDEK []byte
	Status     string
	VerifiedAt time.Time
	CreatedAt  time.Time
	RetiredAt  *time.Time
}

type DEKWrappingStore interface {
	InsertDEKWrapping(ctx context.Context, record *DEKWrappingRecord) error
	ListDEKWrappings(ctx context.Context, includeRetired bool) ([]DEKWrappingRecord, error)
	GetPrimaryDEKWrapping(ctx context.Context) (*DEKWrappingRecord, error)
}

type KeyWrappingStore interface {
	DEKWrappingStore
	GetMasterKeyRecord(context.Context) (*MasterKeyRecord, error)
	GetOrCreateSetting(context.Context, string, string) (string, error)
	PromoteDEKWrapping(context.Context, string, bool) error
	PutDEKWrapping(ctx context.Context, record *DEKWrappingRecord, primary bool, actor string) error
	TruncateWAL(context.Context) error
}

// KeyRecoveryEvent is deliberately limited to public routing and actor
// metadata. It never contains a DEK, wrapping ciphertext, identity text, or
// provider response.
type KeyRecoveryEvent struct {
	ID                   string
	ActorID              string
	ActorSPIFFEID        string
	RecoveryWrappingID   string
	RecoveryProvider     string
	RecoveryKeyID        string
	NewPrimaryWrappingID string
	NewPrimaryProvider   string
	NewPrimaryKeyID      string
	NewPrimaryKeyVersion string
	CreatedAt            time.Time
}

type KeyRecoveryStore interface {
	KeyWrappingStore
	PromoteDEKWrappingWithRecoveryAudit(context.Context, string, KeyRecoveryEvent) error
	ListKeyRecoveryEvents(context.Context, int) ([]KeyRecoveryEvent, error)
	RecordKeyRecoveryEvent(context.Context, KeyRecoveryEvent) error
	RemovePasswordDEKWrapping(context.Context, string, KeyRecoveryEvent) (bool, error)
	ScrubDeletedData(context.Context) error
}

// Session represents an authenticated session.
// User sessions: VaultID may be set (scoped) or empty (global login).
// Agent tokens: VaultID is empty; vault resolved per-request via X-Vault header.
type Session struct {
	ID        string
	UserID    string     // non-empty for user login sessions, empty for agent tokens
	VaultID   string     // empty for global/agent tokens, non-empty for user scoped sessions
	AgentID   string     // non-empty for agent tokens
	VaultRole string     // set for user scoped sessions; empty for agent tokens (resolved per-request)
	ExpiresAt *time.Time // nil = never expires
	CreatedAt time.Time

	// User-session sliding-expiry fields. Populated by CreateUserSession;
	// left zero for scoped sessions and agent tokens.
	PublicID      string        // short opaque handle for revoke endpoint; empty for scoped/agent
	LastUsedAt    *time.Time    // last time the token was successfully resolved
	IdleTTL       time.Duration // 0 = no idle expiry (agent tokens, legacy rows)
	DeviceLabel   string        // user-visible label, e.g. hostname
	LastIP        string
	LastUserAgent string

	// Scoped-session metadata (populated only for vault-scoped tokens; left
	// empty on user login sessions and agent tokens). Label is a
	// user-supplied tag shown in the Tokens UI; CreatedByActorID/Type
	// record the actor that minted the token.
	Label              string
	CreatedByActorID   string
	CreatedByActorType string
}

// IsExpired reports whether the session is past its absolute expiry or its
// idle window. Single source of truth for expiry checks across the server
// (requireAuth) and proxy ingress (brokercore.SessionResolver).
func (s *Session) IsExpired(now time.Time) bool {
	if s.ExpiresAt != nil && now.After(*s.ExpiresAt) {
		return true
	}
	if s.IdleTTL > 0 && s.LastUsedAt != nil && now.Sub(*s.LastUsedAt) > s.IdleTTL {
		return true
	}
	return false
}

// CreateUserSessionParams carries all the fields persisted on a fresh
// user-login session. Captured as a struct so login and password-change
// call sites stay aligned without positional drift.
type CreateUserSessionParams struct {
	UserID        string
	ExpiresAt     time.Time
	IdleTTL       time.Duration
	DeviceLabel   string
	LastIP        string
	LastUserAgent string
}

// CreateScopedSessionParams carries the fields persisted on a vault-scoped
// session token. ExpiresAt is optional (nil = never expires); Label and
// the CreatedBy fields are optional metadata for the Tokens UI.
type CreateScopedSessionParams struct {
	VaultID            string
	VaultRole          string
	ExpiresAt          *time.Time
	Label              string
	CreatedByActorID   string
	CreatedByActorType string // "user" or "agent"
}

// User represents a human user account.
type User struct {
	ID           string
	Email        string
	PasswordHash []byte
	PasswordSalt []byte
	KDFTime      uint32 // Argon2id time parameter used when password was hashed
	KDFMemory    uint32 // Argon2id memory parameter (KiB) used when password was hashed
	KDFThreads   uint8  // Argon2id threads parameter used when password was hashed
	Role         string // "owner", "member", or "no-access"
	IsActive     bool   // false until email is verified (first user is auto-active)
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// BrokerConfig holds the brokering services for a vault.
type BrokerConfig struct {
	ID           string
	VaultID      string
	ServicesJSON string // JSON-encoded []broker.Service
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Proposal represents a proposed set of changes (services + credential slots)
// created by an agent, pending human approval.
type Proposal struct {
	ID                     int // sequential per vault (1, 2, 3, ...)
	VaultID                string
	SessionID              string
	Status                 string
	ServicesJSON           string
	CredentialsJSON        string
	Message                string
	UserMessage            string // human-facing explanation shown on the browser approval page
	ReviewNote             string
	ReviewedAt             *string
	ApprovalToken          string     // random token for browser-based approval URL
	ApprovalTokenExpiresAt *time.Time // expiry for the approval token (default 24h)
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

// EncryptedCredential holds an encrypted credential value (ciphertext + nonce).
type EncryptedCredential struct {
	Ciphertext []byte
	Nonce      []byte
}

// EncryptedKV pairs a credential key with its AES-256-GCM ciphertext+nonce.
type EncryptedKV struct {
	Key        string
	Ciphertext []byte
	Nonce      []byte
}

const (
	CredentialSourceModeReference = "reference"

	CredentialSourceAWSSecretsManager = "aws-secrets-manager"
	CredentialSourceOpenBaoKV2        = "openbao-kv-v2"
	CredentialSourceOnePassword       = "onepassword-connect"
	CredentialSourceInfisical         = "infisical"
	CredentialSourceGitHubApp         = "github-app"
	CredentialSourceSPIFFEJWTSVID     = "spiffe-jwt-svid"

	// MaxSPIFFEJWTSVIDStalenessSeconds caps max_staleness for JWT-SVID
	// sources. The provider only returns tokens with at least this much
	// lifetime left, so a cached token is never served after it expires.
	MaxSPIFFEJWTSVIDStalenessSeconds = 60

	CredentialSourceHealthPending = "pending"
	CredentialSourceHealthOK      = "ok"
	CredentialSourceHealthError   = "error"
	CredentialSourceHealthStale   = "stale"
)

// CredentialSource contains only reference and refresh metadata. The current
// encrypted last-known-good value remains in credentials.ciphertext/nonce.
// Local and one-time imported credentials deliberately have no source row.
type CredentialSource struct {
	VaultID                string
	CredentialKey          string
	Mode                   string
	Kind                   string
	ProviderName           string
	Reference              string
	RefreshIntervalSeconds int
	MaxStalenessSeconds    int
	ProviderVersion        string
	Health                 string
	LastErrorCode          string
	CacheUpdatedAt         *time.Time
	LastRefreshAt          *time.Time
	LastSuccessAt          *time.Time
	NextRefreshAt          *time.Time
	RefreshFailures        int
	ClaimOwner             string
	ClaimUntil             *time.Time
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

type CredentialSourceStore interface {
	SetCredentialSource(context.Context, CredentialSource) (*CredentialSource, error)
	GetCredentialSource(context.Context, string, string) (*CredentialSource, error)
	ListCredentialSources(context.Context, string) ([]CredentialSource, error)
	DeleteCredentialSource(context.Context, string, string) error
}

type CredentialRefreshStore interface {
	CredentialSourceStore
	ClaimCredentialSources(context.Context, string, time.Time, time.Duration, int) ([]CredentialSource, error)
	CompleteCredentialRefresh(context.Context, CredentialRefreshCompletion) (bool, error)
	FailCredentialRefresh(context.Context, CredentialRefreshFailure) (bool, error)
}

type CredentialRefreshCompletion struct {
	VaultID         string
	CredentialKey   string
	ClaimOwner      string
	ProviderVersion string
	Ciphertext      []byte
	Nonce           []byte
	ValueChanged    bool
	RefreshedAt     time.Time
	NextRefreshAt   time.Time
}

type CredentialRefreshFailure struct {
	VaultID       string
	CredentialKey string
	ClaimOwner    string
	ErrorCode     string
	Health        string
	AttemptedAt   time.Time
	NextRefreshAt time.Time
}

var ErrCredentialStale = errors.New("credential reference cache is stale or unavailable")

func CredentialSourceUsable(source *CredentialSource, now time.Time) bool {
	if source == nil || source.LastSuccessAt == nil || source.CacheUpdatedAt == nil {
		return false
	}
	if source.MaxStalenessSeconds == 0 {
		return source.Kind == CredentialSourceInfisical && strings.HasPrefix(source.ProviderName, "legacy-infisical-")
	}
	return now.Before(source.LastSuccessAt.Add(time.Duration(source.MaxStalenessSeconds)*time.Second)) ||
		now.Equal(source.LastSuccessAt.Add(time.Duration(source.MaxStalenessSeconds)*time.Second))
}

// Wire-protocol values for VaultCredentialStore.Kind. KindBuiltin is the
// API sentinel for "no external store" and is never persisted.
const (
	CredentialStoreBuiltin   = "builtin"
	CredentialStoreInfisical = "infisical"
)

// Wire-protocol values for VaultCredentialStore.LastSyncStatus.
const (
	SyncStatusOK    = "ok"
	SyncStatusError = "error"
)

// VaultCredentialStore is the per-vault external-source row; absence means built-in.
type VaultCredentialStore struct {
	VaultID             string
	Kind                string // CredentialStoreInfisical
	ConfigJSON          string // per-kind config blob
	PollIntervalSeconds int
	LastSyncedAt        *time.Time
	LastSyncStatus      string // SyncStatus*
	LastSyncError       string
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// DynamicSecretLease tracks an Infisical dynamic-secret lease so it can be
// revoked on disconnect/shutdown and swept on restart. Holds no secret
// material, only what revoke needs.
type DynamicSecretLease struct {
	LeaseID           string
	VaultID           string
	DynamicSecretName string
	ProjectID         string
	Environment       string
	SecretPath        string
	ExpireAt          *time.Time
	CreatedAt         time.Time
}

// CreateExternalVaultParams carries inputs to CreateExternalVault. The
// creator is persisted as an admin vault_grants row in the same transaction.
type CreateExternalVaultParams struct {
	Name                string
	Kind                string
	ConfigJSON          string
	PollIntervalSeconds int
	Credentials         []EncryptedKV
	CreatorActorID      string
	CreatorActorType    string // "user" or "agent"
}

// SetVaultExternalStoreParams carries inputs to SetVaultExternalStore, used to
// connect an existing vault to an external store (built-in → external switch).
type SetVaultExternalStoreParams struct {
	VaultID             string
	Kind                string
	ConfigJSON          string
	PollIntervalSeconds int
	Credentials         []EncryptedKV
}

// RequestLog is a persisted record of a single proxied request. Secret-free
// by construction: no header values, no bodies, no query strings — only
// metadata already safe to log (see internal/brokercore/logging.go).
type RequestLog struct {
	ID             int64
	VaultID        string
	ActorType      string // brokercore.ActorType{User,Agent} or ""
	ActorID        string
	Ingress        string // brokercore.Ingress{Explicit,MITM}
	Method         string
	Host           string
	Path           string
	MatchedService string
	CredentialKeys []string
	Status         int
	LatencyMs      int64
	ErrorCode      string
	AuthScheme     string
	AuthHeader     string
	CreatedAt      time.Time
}

// ListRequestLogsOpts controls the ListRequestLogs query.
// Exactly one of Before or After may be set (both zero returns the newest page).
// VaultID == nil means "all vaults" — reserved for a future owner-only endpoint.
type ListRequestLogsOpts struct {
	VaultID        *string
	Ingress        string // "", "explicit", "mitm"
	StatusBucket   string // "", "2xx", "3xx", "4xx", "5xx", "err"
	MatchedService string
	Before         int64 // rows with id < Before (pagination going back)
	After          int64 // rows with id > After (polling for new rows)
	Limit          int   // capped at 200 by handler; store trusts caller
}

// UnmatchedHost is a hostname seen in proxy traffic that did not match
// any configured service and resulted in an auth failure (401/403) or
// proxy denial (no_match). Returned by ListUnmatchedHosts.
type UnmatchedHost struct {
	Host         string
	RequestCount int
	LastSeen     time.Time
	AuthScheme   string
	AuthHeader   string
}

// Agent represents a named, instance-level agent entity.
// Agents have multi-vault access via VaultGrant records and an instance-level role.
type Agent struct {
	ID        string
	Name      string
	SPIFFEID  string // exact workload identity; empty for legacy token-only agents
	Role      string // "owner", "member", or "no-access" (instance-level role, like users)
	Status    string // "active" or "revoked"
	CreatedBy string // user ID of the creator
	Vaults    []VaultGrant
	CreatedAt time.Time
	UpdatedAt time.Time
	RevokedAt *time.Time
}

// AgentVaultGrantSpec is a vault ID + vault role pair used when creating an agent.
type AgentVaultGrantSpec struct {
	VaultID string
	Role    string
}

// SPIFFEOwnerBootstrap records the immutable result of the one-time SPIFFE
// owner bootstrap claim.
type SPIFFEOwnerBootstrap struct {
	Applied       bool
	ConfiguredIDs []string
	OwnerCount    int
	SPIFFEOwners  int
}

// AuthMigrationInventory is secret-free state used to gate a staged move from
// legacy bearer/password authentication to SPIFFE-only authentication.
// Persisted sessions include user logins, vault-scoped tokens, and agent
// tokens; SPIFFE authentication does not create session rows.
type AuthMigrationInventory struct {
	Users                   int
	ActiveAgents            int
	UnboundActiveAgentNames []string
	PersistedUserSessions   int
	PersistedAgentSessions  int
	PersistedScopedSessions int
	ActiveSPIFFEOwners      int
}

func (i AuthMigrationInventory) PersistedSessions() int {
	return i.PersistedUserSessions + i.PersistedAgentSessions + i.PersistedScopedSessions
}

// AuthMigrationStore provides the two deliberately explicit operations used
// by the authentication migration API. Revocation deletes persisted sessions
// only; it does not delete users, agents, SPIFFE bindings, or vault grants.
type AuthMigrationStore interface {
	InspectAuthMigration(context.Context) (AuthMigrationInventory, error)
	RevokeLegacySessions(context.Context) (int64, error)
}

// UserInvite represents an instance-level invitation for a new user.
// Invites bring users into the instance, with optional vault pre-assignment.
type UserInvite struct {
	ID         int
	Token      string // only populated on creation (not stored in DB)
	Email      string
	Role       string // "owner", "member", or "no-access" — instance role for the invited user
	Status     string // pending, accepted, expired, revoked
	CreatedBy  string // user ID of the inviter
	CreatedAt  time.Time
	ExpiresAt  time.Time
	AcceptedAt *time.Time
	Vaults     []UserInviteVault // pre-assigned vault access
}

// UserInviteVault represents a pre-assigned vault grant on a user invite.
type UserInviteVault struct {
	VaultID   string
	VaultName string // populated via JOIN on reads
	VaultRole string // "admin" or "member"
}

// EmailVerification holds a verification code for self-signup email confirmation.
type EmailVerification struct {
	ID        int
	Email     string
	Code      string
	Status    string // "pending", "verified", "expired"
	CreatedAt time.Time
	ExpiresAt time.Time
}

// PasswordReset holds a reset code for the forgot-password flow.
type PasswordReset struct {
	ID        int
	Email     string
	Code      string
	Status    string // "pending", "used", "expired"
	CreatedAt time.Time
	ExpiresAt time.Time
}

// CAState holds the persisted CA root certificate and encrypted private key.
type CAState struct {
	RootCert     []byte
	RootKeyCT    []byte
	RootKeyNonce []byte
	Source       string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Store is the persistence interface for Agent Vault.
// All methods are safe for concurrent use.
type Store interface {
	// Declarative ownership. An absent row means unmanaged revision zero.
	GetManagedResource(ctx context.Context, key ManagedResourceKey) (*ManagedResource, error)
	ListManagedResources(ctx context.Context) ([]ManagedResource, error)
	CompareAndSwapManagedResource(ctx context.Context, key ManagedResourceKey, manager string, expectedRevision int64) (*ManagedResource, error)
	ReleaseManagedResource(ctx context.Context, key ManagedResourceKey, manager string, expectedRevision int64) error

	// Vaults
	CreateVault(ctx context.Context, name string) (*Vault, error)
	GetVault(ctx context.Context, name string) (*Vault, error)
	GetVaultByID(ctx context.Context, id string) (*Vault, error)
	ListVaults(ctx context.Context) ([]Vault, error)
	DeleteVault(ctx context.Context, name string) error
	RenameVault(ctx context.Context, oldName string, newName string) error

	// Credentials
	SetCredential(ctx context.Context, vaultID, key string, ciphertext, nonce []byte) (*Credential, error)
	GetCredential(ctx context.Context, vaultID, key string) (*Credential, error)
	ListCredentials(ctx context.Context, vaultID string) ([]Credential, error)
	DeleteCredential(ctx context.Context, vaultID, key string) error
	SetCredentialSource(ctx context.Context, source CredentialSource) (*CredentialSource, error)
	ListCredentialSources(ctx context.Context, vaultID string) ([]CredentialSource, error)
	DeleteCredentialSource(ctx context.Context, vaultID, credentialKey string) error

	// OAuth credentials
	GetCredentialOAuth(ctx context.Context, vaultID, key string) (*CredentialOAuth, error)
	SetCredentialOAuth(ctx context.Context, oauth *CredentialOAuth) error
	UpdateCredentialOAuthTokens(ctx context.Context, vaultID, key string, accessCT, accessNonce, refreshCT, refreshNonce []byte, expiresAt *time.Time) error
	UpdateCredentialOAuthError(ctx context.Context, vaultID, key string, errMsg string) error

	// OAuth states (CSRF + PKCE for consent flow)
	CreateCredentialOAuthState(ctx context.Context, state *CredentialOAuthState) error
	GetCredentialOAuthStateByHash(ctx context.Context, stateHash string) (*CredentialOAuthState, error)
	DeleteCredentialOAuthState(ctx context.Context, id string) error
	ExpireCredentialOAuthStates(ctx context.Context, before time.Time) (int, error)

	// Users
	CreateUser(ctx context.Context, email string, passwordHash, passwordSalt []byte, role string, kdfTime uint32, kdfMemory uint32, kdfThreads uint8) (*User, error)
	GetUserByEmail(ctx context.Context, email string) (*User, error)
	GetUserByID(ctx context.Context, id string) (*User, error)
	GetUserEmailByID(ctx context.Context, id string) (string, error)
	ListUsers(ctx context.Context) ([]User, error)
	UpdateUserRole(ctx context.Context, userID, role string) error
	UpdateUserPassword(ctx context.Context, userID string, passwordHash, passwordSalt []byte, kdfTime uint32, kdfMemory uint32, kdfThreads uint8) error
	DeleteUser(ctx context.Context, userID string) error
	CountUsers(ctx context.Context) (int, error)
	CountOwners(ctx context.Context) (int, error)
	RegisterFirstUser(ctx context.Context, email string, passwordHash, passwordSalt []byte, defaultVaultID string, kdfTime uint32, kdfMemory uint32, kdfThreads uint8) (*User, error)
	RegisterFirstUserUnmanaged(ctx context.Context, email string, passwordHash, passwordSalt []byte, defaultVaultID string, kdfTime uint32, kdfMemory uint32, kdfThreads uint8) (*User, error)

	// Vault grants (unified: actor_id + actor_type)
	GrantVaultRole(ctx context.Context, actorID, actorType, vaultID, role string) error
	RevokeVaultAccess(ctx context.Context, actorID, vaultID string) error
	ListActorGrants(ctx context.Context, actorID string) ([]VaultGrant, error)
	HasVaultAccess(ctx context.Context, actorID, vaultID string) (bool, error)
	GetVaultRole(ctx context.Context, actorID, vaultID string) (string, error)
	CountVaultAdmins(ctx context.Context, vaultID string) (int, error)
	ListVaultMembers(ctx context.Context, vaultID string) ([]VaultGrant, error)
	ListVaultMembersByType(ctx context.Context, vaultID, actorType string) ([]VaultGrant, error)

	// User activation
	ActivateUser(ctx context.Context, userID string) error

	// Session cleanup
	DeleteUserSessions(ctx context.Context, userID string) error

	// Sessions
	CreateUserSession(ctx context.Context, p CreateUserSessionParams) (*Session, error)
	CreateScopedSession(ctx context.Context, p CreateScopedSessionParams) (*Session, error)
	GetSession(ctx context.Context, id string) (*Session, error)
	DeleteSession(ctx context.Context, id string) error
	// ListScopedSessionsByVault returns active vault-scoped tokens for the
	// vault, most recent first. Used by the Tokens tab.
	ListScopedSessionsByVault(ctx context.Context, vaultID string) ([]Session, error)
	// RevokeScopedSession deletes one scoped session by (vaultID, publicID).
	// Vault scoping prevents cross-vault revocation.
	RevokeScopedSession(ctx context.Context, vaultID, publicID string) error
	// TouchSession bumps last_used_at for the given raw token and
	// refreshes last_ip + last_user_agent (empty values leave the
	// existing column unchanged). Throttled internally so per-request
	// calls collapse to one write per minute. Returns no error when the
	// session is missing (best-effort).
	TouchSession(ctx context.Context, rawToken, ip, userAgent string) error
	// ListUserSessions returns every non-expired user session for userID
	// (ordered most-recent activity first). Used by the auth-sessions UI.
	ListUserSessions(ctx context.Context, userID string) ([]Session, error)
	// RevokeUserSession deletes a session matching both userID
	// and publicID. Scoping by userID prevents cross-account revocation.
	RevokeUserSession(ctx context.Context, userID, publicID string) error

	// Broker configs
	SetBrokerConfig(ctx context.Context, vaultID string, servicesJSON string) (*BrokerConfig, error)
	GetBrokerConfig(ctx context.Context, vaultID string) (*BrokerConfig, error)

	// Master key
	GetMasterKeyRecord(ctx context.Context) (*MasterKeyRecord, error)
	SetMasterKeyRecord(ctx context.Context, record *MasterKeyRecord) error
	UpdateMasterKeyRecord(ctx context.Context, record *MasterKeyRecord) error
	UpdateMasterKeyRecordWithoutProvider(ctx context.Context, record *MasterKeyRecord) error

	// Proposals
	CreateProposal(ctx context.Context, vaultID, sessionID, servicesJSON, credentialsJSON, message, userMessage string, credentials map[string]EncryptedCredential) (*Proposal, error)
	GetProposal(ctx context.Context, vaultID string, id int) (*Proposal, error)
	GetProposalByApprovalToken(ctx context.Context, token string) (*Proposal, error)
	ListProposals(ctx context.Context, vaultID, status string) ([]Proposal, error)
	UpdateProposalStatus(ctx context.Context, vaultID string, id int, status, reviewNote string) error
	CountPendingProposals(ctx context.Context, vaultID string) (int, error)
	ExpirePendingProposals(ctx context.Context, before time.Time) (int, error)
	GetProposalCredentials(ctx context.Context, vaultID string, proposalID int) (map[string]EncryptedCredential, error)
	ApplyProposal(ctx context.Context, vaultID string, proposalID int, mergedServicesJSON string, credentials map[string]EncryptedCredential, deleteCredentialKeys []string, oauthConfigs []OAuthCredentialConfig) error

	// User invites (instance-level)
	CreateUserInvite(ctx context.Context, email, createdBy, role string, expiresAt time.Time, vaults []UserInviteVault) (*UserInvite, error)
	GetUserInviteByToken(ctx context.Context, token string) (*UserInvite, error)
	GetPendingUserInviteByEmail(ctx context.Context, email string) (*UserInvite, error)
	ListUserInvites(ctx context.Context, status string) ([]UserInvite, error)
	ListUserInvitesByVault(ctx context.Context, vaultID, status string) ([]UserInvite, error)
	AcceptUserInvite(ctx context.Context, token string) error
	RevokeUserInvite(ctx context.Context, token string) error
	UpdateUserInviteVaults(ctx context.Context, token string, vaults []UserInviteVault) error
	CountPendingUserInvites(ctx context.Context) (int, error)

	// Email verification
	CreateEmailVerification(ctx context.Context, email, code string, expiresAt time.Time) (*EmailVerification, error)
	GetPendingEmailVerification(ctx context.Context, email, code string) (*EmailVerification, error)
	MarkEmailVerificationUsed(ctx context.Context, id int) error
	CountPendingEmailVerifications(ctx context.Context, email string) (int, error)

	// Password resets
	CreatePasswordReset(ctx context.Context, email, code string, expiresAt time.Time) (*PasswordReset, error)
	GetPendingPasswordReset(ctx context.Context, email, code string) (*PasswordReset, error)
	MarkPasswordResetUsed(ctx context.Context, id int) error
	CountPendingPasswordResets(ctx context.Context, email string) (int, error)
	ExpirePendingPasswordResets(ctx context.Context, before time.Time) (int, error)

	// Agents
	CreateAgent(ctx context.Context, name, createdBy, role string) (*Agent, error)
	// CreateAgentWithGrantsAndToken creates an agent, its vault grants, and its
	// first agent token in a single transaction so partial failures cannot strand
	// an agent row without a token or with half-applied grants.
	CreateAgentWithGrantsAndToken(ctx context.Context, name, spiffeID, createdBy, role string, vaultGrants []AgentVaultGrantSpec, tokenExpiresAt *time.Time) (*Agent, *Session, error)
	GetAgentByID(ctx context.Context, id string) (*Agent, error)
	GetAgentBySPIFFEID(ctx context.Context, spiffeID string) (*Agent, error)
	GetAgentNameByID(ctx context.Context, id string) (string, error)
	GetAgentByName(ctx context.Context, name string) (*Agent, error)
	ListAgents(ctx context.Context, vaultID string) ([]Agent, error)
	ListAllAgents(ctx context.Context) ([]Agent, error)
	UpdateAgentSPIFFEID(ctx context.Context, agentID, spiffeID string) error
	RevokeAgent(ctx context.Context, id string) error
	DeleteAgent(ctx context.Context, id string) error
	RenameAgent(ctx context.Context, id string, newName string) error
	UpdateAgentRole(ctx context.Context, agentID, role string) error
	CountAgentTokens(ctx context.Context, agentID string) (int, error)
	GetLatestAgentTokenExpiry(ctx context.Context, agentID string) (*time.Time, error)
	DeleteAgentTokens(ctx context.Context, agentID string) error
	// RotateAgentToken deletes the agent's existing tokens and mints a new one
	// in a single transaction so the agent is never stranded without a token.
	RotateAgentToken(ctx context.Context, agentID string, tokenExpiresAt *time.Time) (*Session, error)
	CreateAgentToken(ctx context.Context, agentID string, expiresAt *time.Time) (*Session, error)
	CountAllOwners(ctx context.Context) (int, error)
	BootstrapSPIFFEOwners(ctx context.Context, spiffeIDs []string) (SPIFFEOwnerBootstrap, error)

	// Instance settings
	GetSetting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
	GetAllSettings(ctx context.Context) (map[string]string, error)

	// Vault settings (per-vault key/value)
	GetVaultSetting(ctx context.Context, vaultID, key string) (string, error)
	SetVaultSetting(ctx context.Context, vaultID, key, value string) error
	DeleteVaultSetting(ctx context.Context, vaultID, key string) error

	// External credential stores (per vault)
	CreateExternalVault(ctx context.Context, p CreateExternalVaultParams) (*Vault, error)
	GetVaultCredentialStore(ctx context.Context, vaultID string) (*VaultCredentialStore, error)
	ListVaultCredentialStores(ctx context.Context) ([]VaultCredentialStore, error)
	UpdateVaultCredentialStoreHealth(ctx context.Context, vaultID, status, errMsg string, syncedAt time.Time) error
	// ReplaceVaultCredentialsForSync rewrites credentials only while the
	// external-store row still matches configJSON; applied=false means the vault
	// was disconnected or reconfigured mid-sync and nothing was written.
	ReplaceVaultCredentialsForSync(ctx context.Context, vaultID, configJSON string, items []EncryptedKV) (applied bool, err error)
	// SetVaultExternalStore connects an existing vault to an external store:
	// it upserts the credential-store row and replaces the vault's credentials
	// in one transaction (built-in → external switch), returning the new row.
	SetVaultExternalStore(ctx context.Context, p SetVaultExternalStoreParams) (*VaultCredentialStore, error)
	// DeleteVaultCredentialStore removes the external-store row so polling stops;
	// the vault's already-synced credentials are left in place as built-in
	// credentials (external → built-in switch).
	DeleteVaultCredentialStore(ctx context.Context, vaultID string) error

	// Dynamic-secret lease tracking (Infisical). Lease metadata only — never
	// the leased credential values.
	InsertDynamicSecretLease(ctx context.Context, lease DynamicSecretLease) error
	DeleteDynamicSecretLease(ctx context.Context, leaseID string) error
	ListDynamicSecretLeases(ctx context.Context) ([]DynamicSecretLease, error)

	// Request logs
	InsertRequestLogs(ctx context.Context, rows []RequestLog) error
	ListRequestLogs(ctx context.Context, opts ListRequestLogsOpts) ([]RequestLog, error)
	ListUnmatchedHosts(ctx context.Context, vaultID string) ([]UnmatchedHost, error)
	DeleteOldRequestLogs(ctx context.Context, before time.Time) (int64, error)
	TrimRequestLogsToCap(ctx context.Context, vaultID string, cap int64) (int64, error)
	VaultIDsWithLogs(ctx context.Context) ([]string, error)

	// CA state (persistent CA root for Postgres HA deployments)
	GetCAState(ctx context.Context) (*CAState, error)
	SetCAState(ctx context.Context, state *CAState) error

	// LockVault acquires an exclusive advisory lock for the given vault.
	// The returned function releases the lock. Callers MUST defer the
	// release. SQLite uses an in-memory per-vault mutex; Postgres uses
	// pg_advisory_lock on a pinned connection.
	LockVault(ctx context.Context, vaultID string) (unlock func(), err error)

	// Lifecycle
	Close() error
	Ping(ctx context.Context) error
	DialectName() string
}

// DefaultDBPath returns the default path for the SQLite database file (~/.agent-vault/agent-vault.db).
// It creates the ~/.agent-vault/ directory with 0700 permissions if it does not exist.
func DefaultDBPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".agent-vault")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "agent-vault.db"), nil
}
