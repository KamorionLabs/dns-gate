// Package config loads and validates the dns-gate configuration.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/KamorionLabs/dns-gate/internal/glob"
	"github.com/KamorionLabs/dns-gate/internal/propagation"
	"github.com/KamorionLabs/dns-gate/internal/scope"
)

// Config is the root configuration document.
type Config struct {
	Listen            Listen           `yaml:"listen"`
	Providers         []Provider       `yaml:"providers"`
	Zones             []string         `yaml:"zones"`
	CheckOnWrite      *bool            `yaml:"check_on_write"`
	ReconcileInterval Duration         `yaml:"reconcile_interval"`
	Limits            Limits           `yaml:"limits"`
	Lock              Lock             `yaml:"lock"`
	Store             Store            `yaml:"store"`
	Issuers           []Issuer         `yaml:"issuers"`
	VirtualKeys       []VirtualKey     `yaml:"virtual_keys"`
	Roles             map[string]Role  `yaml:"roles"`
	Bindings          []Binding        `yaml:"bindings"`
	Protected         []Protected      `yaml:"protected"`
	UI                UI               `yaml:"ui"`
	Groups            map[string]Group `yaml:"groups"`
	Teams             map[string]Team  `yaml:"teams"`
	Ownership         Ownership        `yaml:"ownership"`
	Policy            Policy           `yaml:"policy"`
	MCP               MCP              `yaml:"mcp"`
	ACME              ACME             `yaml:"acme"`
	Propagation       Propagation      `yaml:"propagation"`
	Audit             Audit            `yaml:"audit"`
	OAuth             OAuth            `yaml:"oauth"`

	Hash     string    `yaml:"-"` // sha256 of the file
	LoadedAt time.Time `yaml:"-"`
	// Warnings are the problems the configuration is still accepted with
	// (teams referenced but not declared, during the migration to the
	// teams block).
	Warnings []string `yaml:"-"`
}

// Provider kinds.
const (
	KindEuroDNS    = "eurodns"
	KindRoute53    = "route53"
	KindOVH        = "ovh"
	KindScaleway   = "scaleway"
	KindInfomaniak = "infomaniak"
	KindAzure      = "azure"
)

// Kinds are the provider kinds, in documentation order.
var Kinds = []string{KindEuroDNS, KindRoute53, KindOVH, KindScaleway, KindInfomaniak, KindAzure}

// Provider is one upstream DNS account. Each zone is served by exactly one
// provider: the one whose zones filter matches it and, when several match,
// whose account lists it.
type Provider struct {
	ID      string         `yaml:"id"`
	Kind    string         `yaml:"kind"` // one of Kinds
	Zones   ProviderZones  `yaml:"zones"`
	EuroDNS *EuroDNSConfig `yaml:"eurodns"`
	Route53 *Route53Config `yaml:"route53"`
	// The blocks below are optional: every setting has a default or comes
	// from the environment.
	OVH        *OVHConfig        `yaml:"ovh"`
	Scaleway   *ScalewayConfig   `yaml:"scaleway"`
	Infomaniak *InfomaniakConfig `yaml:"infomaniak"`
	Azure      *AzureConfig      `yaml:"azure"`
}

// OVHConfig configures an OVHcloud account. Secrets are never read from the
// file. The account authenticates either with an application
// (application_key or OVH_<ID>_APPLICATION_KEY, OVH_<ID>_APPLICATION_SECRET,
// OVH_<ID>_CONSUMER_KEY) or with a service account (client_id or
// OVH_<ID>_CLIENT_ID, OVH_<ID>_CLIENT_SECRET); every variable also exists
// without _<ID> and with _FILE.
type OVHConfig struct {
	Endpoint       string `yaml:"endpoint"` // ovh-eu (default), ovh-ca, ovh-us
	ApplicationKey string `yaml:"application_key"`
	ClientID       string `yaml:"client_id"`
	MaxRetries     *int   `yaml:"max_retries"`

	ApplicationSecret string `yaml:"-"`
	ConsumerKey       string `yaml:"-"`
	ClientSecret      string `yaml:"-"`
}

// ScalewayConfig configures a Scaleway API key. Its secret key comes from
// SCALEWAY_<ID>_SECRET_KEY, SCALEWAY_SECRET_KEY or SCW_SECRET_KEY (or their
// _FILE variants).
type ScalewayConfig struct {
	ProjectID      string `yaml:"project_id"`
	OrganizationID string `yaml:"organization_id"`
	MaxRetries     *int   `yaml:"max_retries"`

	SecretKey string `yaml:"-"`
}

// InfomaniakConfig configures an Infomaniak API token, read from
// INFOMANIAK_<ID>_TOKEN or INFOMANIAK_TOKEN (or their _FILE variants).
type InfomaniakConfig struct {
	// Zones, when set, are the zones served: the account is not listed.
	Zones      []string `yaml:"zones"`
	Rate       Rate     `yaml:"rate"` // only every is used
	MaxRetries *int     `yaml:"max_retries"`

	Token string `yaml:"-"`
}

// AzureConfig configures an Azure subscription for Azure DNS. The identity
// is a client secret (AZURE_<ID>_CLIENT_SECRET or AZURE_CLIENT_SECRET, or
// their _FILE variants), a federated token file (federated_token_file or
// AZURE_FEDERATED_TOKEN_FILE) or the managed identity of the host.
// tenant_id and client_id default to AZURE_TENANT_ID and AZURE_CLIENT_ID.
type AzureConfig struct {
	SubscriptionID     string `yaml:"subscription_id"`
	ResourceGroup      string `yaml:"resource_group"`
	TenantID           string `yaml:"tenant_id"`
	ClientID           string `yaml:"client_id"`
	FederatedTokenFile string `yaml:"federated_token_file"`
	ManagedIdentity    bool   `yaml:"managed_identity"`
	MaxRetries         *int   `yaml:"max_retries"`

	ClientSecret string `yaml:"-"`
}

// ProviderZones selects the zones of the account the gate serves. The
// account is listed every Refresh: listed zones that are not managed by the
// policy are visible read-only and can be brought under management.
type ProviderZones struct {
	Include []string `yaml:"include"` // zone globs, default ["*"]
	Exclude []string `yaml:"exclude"` // zone globs, win over include
	// Folders, when set, keeps only the zones of the account whose folder
	// matches one of these folder globs (EuroDNS providers only). A zone of
	// such a provider is served only once the listing has seen it in a
	// selected folder.
	Folders []string `yaml:"folders"`
	// FolderExpiry is the number of refresh periods the folders of the last
	// successful listing are trusted while listings fail (EuroDNS, default
	// 3): past it, folder rules match no zone of the provider.
	FolderExpiry int      `yaml:"folder_expiry"`
	Refresh      Duration `yaml:"refresh"` // listing period, default 1h, minimum 5m
}

// DefaultFolderExpiry is the default providers[].zones.folder_expiry.
const DefaultFolderExpiry = 3

// FolderMaxAge is how long the folders of a listing are trusted.
func (z ProviderZones) FolderMaxAge() time.Duration {
	return time.Duration(z.FolderExpiry) * z.Refresh.D()
}

// Matches reports whether the zone filter of the provider selects zone.
func (p Provider) Matches(zone string) bool {
	zone = normZone(zone)
	return glob.Any(p.Zones.Include, zone) && !glob.Any(p.Zones.Exclude, zone)
}

// EuroDNSConfig configures a EuroDNS account. The API key is never read
// from the file: it comes from EURODNS_<ID>_API_KEY or EURODNS_API_KEY (or
// their _FILE variants), the app id from eurodns.app_id, EURODNS_<ID>_APP_ID
// or EURODNS_APP_ID; <ID> is the provider id in upper case, every other
// character than letters and digits replaced by "_".
type EuroDNSConfig struct {
	BaseURL    string `yaml:"base_url"`
	AppID      string `yaml:"app_id"`
	Rate       Rate   `yaml:"rate"`
	MaxRetries *int   `yaml:"max_retries"`
	// ZoneProfiles opens the zone profiles of the account through the gate
	// (dns.zone.profile); off by default.
	ZoneProfiles bool `yaml:"zone_profiles"`

	APIKey string `yaml:"-"`
}

// Route53Config configures an AWS account for Route53. Credentials come
// from the default AWS chain (IRSA, instance role, environment), optionally
// assuming a role in the target account.
type Route53Config struct {
	Region        string `yaml:"region"`
	AssumeRoleARN string `yaml:"assume_role_arn"`
	ExternalID    string `yaml:"external_id"`
	// HostedZones pins zone names to hosted zone ids (needed when a name has
	// several hosted zones, or to skip listing the account).
	HostedZones    map[string]string `yaml:"hosted_zones"`
	IncludePrivate bool              `yaml:"include_private"`
}

func normZone(z string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(z)), ".") }

// Group is a named set of subject matchers (an Entra app role or group
// object id, a GitHub repository, explicit users).
type Group struct {
	Description string    `yaml:"description"`
	Members     []Subject `yaml:"members"`
}

// Team is the unit of RRset ownership: the people and pipelines of a
// project, declared together. A binding naming the team without groups or
// subjects of its own grants its role to the members of the team.
type Team struct {
	Description string      `yaml:"description"`
	Members     TeamMembers `yaml:"members"`
}

// TeamMembers are the groups and the subject matchers of a team.
type TeamMembers struct {
	Groups   []string  `yaml:"groups"`
	Subjects []Subject `yaml:"subjects"`
}

// Ownership tunes the RRset ownership rules.
type Ownership struct {
	// TombstoneTTL is how long a deleted RRset stays reserved for the team
	// that owned it: only that team may create it again meanwhile, other
	// teams go through a transfer. Default 7 days, "0s" disables it.
	TombstoneTTL *Duration `yaml:"tombstone_ttl"`
	// TransferTTL is how long a transfer request waits for its approval
	// (default 7 days).
	TransferTTL Duration `yaml:"transfer_ttl"`
	// RequireSecondApprover makes ownership transfers and renames need the
	// approval of a second person, as policy.require_approval does for
	// policy revisions. Default false: the requester may approve its own
	// request (audited as self-approved), every other check applying.
	RequireSecondApprover bool `yaml:"require_second_approver"`
	// MachineApprovers lets pipelines and virtual keys approve transfers
	// and renames, and lets transfers requested by identities the person
	// claims do not identify be approved: it weakens the two-person rule.
	// By default only humans approve, after a recent login.
	MachineApprovers bool `yaml:"machine_approvers"`
	// PersonClaims identify the person behind a token across issuers: the
	// requester and the approver of a transfer must share none of their
	// values, compared case-insensitively whatever the claim ("tid+oid"
	// joins claims). Default tid+oid, email, preferred_username, upn.
	PersonClaims []string `yaml:"person_claims"`
	// PersonIssuers, when set (recommended), are the issuers whose human
	// subjects alone may request and approve transfers and renames, e.g.
	// the SAML or OIDC issuer of the UI login; the subject id then also
	// identifies the person.
	PersonIssuers []string `yaml:"person_issuers"`
}

// DefaultPersonClaims are the default ownership.person_claims.
var DefaultPersonClaims = []string{"tid+oid", "email", "preferred_username", "upn"}

// Default ownership durations.
const (
	DefaultTombstoneTTL = 7 * 24 * time.Hour
	DefaultTransferTTL  = 7 * 24 * time.Hour
)

// TombstoneTTL returns ownership.tombstone_ttl with its default.
func (c *Config) TombstoneTTL() time.Duration {
	if c.Ownership.TombstoneTTL == nil {
		return DefaultTombstoneTTL
	}
	return c.Ownership.TombstoneTTL.D()
}

// HumanIssuers returns the names of the issuers that can yield human
// subjects, sorted: category human, a category_map value human, the issuer
// of the UI login (sessions are human) and the SAML login.
func (c *Config) HumanIssuers() []string {
	set := map[string]bool{}
	for _, is := range c.AllIssuers() {
		if is.Self {
			continue
		}
		human := is.Category == "human" || is.SAML || (c.UI.Enabled && c.UI.SAML == nil && is.Name == c.UI.Issuer)
		for _, cat := range is.CategoryMap {
			human = human || cat == "human"
		}
		if human {
			set[is.Name] = true
		}
	}
	return sortedNames(set)
}

// TeamsDeclared reports whether the configuration has a teams block. Team
// references are then strict: every team a binding, virtual key or
// delegation names must be declared, in the base file or the managed layer.
// Without the block, the referenced teams are declared automatically with a
// warning (migration).
func (c *Config) TeamsDeclared() bool { return c.Teams != nil }

// Policy configures the managed (UI-editable) policy layer.
type Policy struct {
	Editable        bool     `yaml:"editable"`
	RequireApproval *bool    `yaml:"require_approval"`
	EditMaxAge      Duration `yaml:"edit_max_age"`
	RequireAMR      []string `yaml:"require_amr"`
	Bounds          Bounds   `yaml:"bounds"`
	// Delegations let base-trusted subjects (typically the CI pipeline that
	// creates other pipelines) manage their own roles and bindings in the
	// managed layer, within limits, without approval.
	Delegations []Delegation `yaml:"delegations"`
}

// Delegation grants the subjects it matches the right to create, change and
// delete, through the delegation API, managed roles and bindings they own,
// within Allow. Delegated changes are activated without approval.
type Delegation struct {
	Name        string          `yaml:"name"`
	Description string          `yaml:"description"`
	Subjects    []Subject       `yaml:"subjects"`
	Allow       DelegationAllow `yaml:"allow"`
}

// DelegationAllow bounds the objects of a delegation, inside policy.bounds.
type DelegationAllow struct {
	// Zones are the zone globs delegated role rules may target.
	Zones []string `yaml:"zones"`
	// Folders are the folder globs delegated role rules may target.
	Folders []string `yaml:"folders"`
	// Actions delegated role rules may grant.
	Actions []string `yaml:"actions"`
	// Records, when set, forces delegated role rules to name hosts and/or
	// types covered by these patterns.
	Records *RecordScope `yaml:"records"`
	// BindingSubjects are the matchers a delegated binding may target: each
	// subject of a delegated binding must be covered by one of them.
	BindingSubjects []Subject `yaml:"binding_subjects"`
	// Teams a delegated binding may act for.
	Teams DelegationTeams `yaml:"teams"`
	// Roles are existing (base or managed) roles a delegated binding may
	// grant, besides the roles of the delegation itself.
	Roles []string `yaml:"roles"`
	// Groups a delegated binding may target, besides its subjects.
	Groups []string `yaml:"groups"`
	// MaxObjects caps the roles plus bindings of the delegation (default 100).
	MaxObjects int `yaml:"max_objects"`
}

// DelegationTeams lists the teams a delegated binding may use. FromSubject
// is the "team from the subject" rule: a binding either derives its team
// with exactly this team_from, or names the team this rule derives from its
// (single-valued, wildcard-free) subjects. Names are team globs a binding may
// set as a fixed team.
type DelegationTeams struct {
	FromSubject *TeamFrom `yaml:"from_subject"`
	Names       []string  `yaml:"names"`
}

// DefaultDelegationMaxObjects is the default cap of objects per delegation.
const DefaultDelegationMaxObjects = 100

// ACME bounds the state of the ACME DNS-01 endpoints (/acme).
type ACME struct {
	// MaxRegistrations caps the acme-dns registrations (and httpreq value
	// ledgers) of one API key or token subject (default 100).
	MaxRegistrations int `yaml:"max_registrations"`
	// RegistrationIdle: registrations of token subjects and httpreq ledgers
	// unused for this long are purged (default 720h).
	RegistrationIdle Duration `yaml:"registration_idle"`
	// MaxValues caps the values of one challenge TXT RRset (default 20).
	MaxValues int `yaml:"max_values"`
	// MaxValuesPerAuthor caps the values one API key or token subject has
	// in a challenge RRset (default 4, at most MaxValues).
	MaxValuesPerAuthor int `yaml:"max_values_per_author"`
}

// Propagation configures the DNS propagation check of an RRset: its
// authoritative name servers and public resolvers are asked over UDP and
// TCP port 53 (outbound). Cache, rate limit and in-flight cap are per
// process (per replica, per Lambda instance).
type Propagation struct {
	// Enabled serves the check (default true, false on AWS Lambda).
	Enabled *bool `yaml:"enabled"`
	// Resolvers replace the default list of public resolvers.
	Resolvers []PropagationResolver `yaml:"resolvers"`
	// AllowPrivateResolvers accepts resolvers at private, loopback,
	// link-local or other special-purpose addresses: such a resolver may
	// answer internal (split-horizon) names to whoever can check.
	AllowPrivateResolvers bool `yaml:"allow_private_resolvers"`
	// MaxInFlight bounds the checks running at once in one process
	// (default 3, 503 beyond).
	MaxInFlight int `yaml:"max_in_flight"`
	// QueryTimeout bounds one query (default 1.5s), Timeout a whole check
	// (default 4s, at most 5s).
	QueryTimeout Duration `yaml:"query_timeout"`
	Timeout      Duration `yaml:"timeout"`
	// Concurrency is the number of servers one check asks at once
	// (default 16).
	Concurrency int `yaml:"concurrency"`
	// CacheTTL is how long a result is reused for the same RRset content
	// (default 10s).
	CacheTTL Duration `yaml:"cache_ttl"`
	// RequestsPerMinute bounds the checks of one subject not served from
	// the cache (default 30).
	RequestsPerMinute int `yaml:"requests_per_minute"`
}

// On reports whether the propagation check is served.
func (p Propagation) On() bool { return p.Enabled == nil || *p.Enabled }

// PropagationResolver is a public resolver asked by the propagation check.
type PropagationResolver struct {
	Name string `yaml:"name"`
	// Address is an IP address, with an optional port ("192.0.2.53",
	// "[2001:db8::53]:5353").
	Address  string `yaml:"address"`
	Location string `yaml:"location"`
	Country  string `yaml:"country"`
	Region   string `yaml:"region"`
	// Filtering marks a resolver that blocks names by policy (malware,
	// phishing): its negative answers are flagged.
	Filtering bool `yaml:"filtering"`
}

// MCP configures the Model Context Protocol endpoint (/mcp).
type MCP struct {
	Enabled           bool     `yaml:"enabled"`
	AllowWrites       bool     `yaml:"allow_writes"`
	PlanTTL           Duration `yaml:"plan_ttl"`
	RequestsPerMinute int      `yaml:"requests_per_minute"` // per subject
	PublicURL         string   `yaml:"public_url"`          // base URL advertised in the resource metadata
}

// Bounds limit what the managed layer may grant.
type Bounds struct {
	Zones []string `yaml:"zones"`
	// Folders are the folder globs managed rules may target.
	Folders []string `yaml:"folders"`
	Actions []string `yaml:"actions"`
}

// UI configures the read-only web UI and its OIDC login (authorization code
// with PKCE). The client secret and session key come from the environment.
type UI struct {
	Enabled     bool     `yaml:"enabled"`
	Issuer      string   `yaml:"issuer"` // name of a configured issuer
	ClientID    string   `yaml:"client_id"`
	RedirectURL string   `yaml:"redirect_url"`
	Scopes      []string `yaml:"scopes"`
	SessionTTL  Duration `yaml:"session_ttl"`
	// CLIScope is the OAuth scope a command-line tool requests to call the
	// gate (shown on the Connect page). Default for an Entra v2 issuer:
	// api://<client_id>/.default.
	CLIScope string `yaml:"cli_scope"`
	// SAML replaces the OIDC login with a SAML 2.0 login.
	SAML *UISAML `yaml:"saml"`
	// Locale is the language of the web console: en (default) or fr.
	Locale string `yaml:"locale"`
	// Theme is the look of the web console: ledger (default) or kamorion.
	Theme string `yaml:"theme"`
	// InstanceName is shown next to the product name in the console header
	// (the customer or environment the gate serves). Optional.
	InstanceName string `yaml:"instance_name"`

	ClientSecret string `yaml:"-"` // DNS_GATE_UI_CLIENT_SECRET(_FILE), optional (public client)
	SessionKey   []byte `yaml:"-"` // DNS_GATE_SESSION_KEY(_FILE), 32 bytes, hex or base64
}

// Listen configures the HTTP server.
type Listen struct {
	Address        string   `yaml:"address"`
	TrustedProxies []string `yaml:"trusted_proxies"` // CIDRs allowed to set X-Forwarded-For
}

// Rate is the client-side limiter towards EuroDNS (10 req / 10 s per IP).
type Rate struct {
	Every Duration `yaml:"every"`
	Burst int      `yaml:"burst"`
}

// Limits are request-level guards.
type Limits struct {
	MaxBodyBytes         int64 `yaml:"max_body_bytes"`
	MaxChangesPerRequest int   `yaml:"max_changes_per_request"`
	// EphemeralLifetimeFactor bounds an ephemeral RRset to its creation
	// plus this many ephemeral TTLs (default 4).
	EphemeralLifetimeFactor int `yaml:"ephemeral_lifetime_factor"`
}

// Lock configures the per-zone write lease.
type Lock struct {
	TTL  Duration `yaml:"ttl"`
	Wait Duration `yaml:"wait"`
}

// Audit configures the audit lines written to stdout (the store always
// keeps the native event).
type Audit struct {
	Format    string `yaml:"format"`     // native (default) | ecs | ocsf
	HashChain bool   `yaml:"hash_chain"` // instance_id, seq, prev_hash, hash_alg and hash on every line
	// HashChainKey makes the chain an HMAC-SHA256: DNS_GATE_AUDIT_CHAIN_KEY
	// (or _FILE), 32 bytes, hex or base64. Never in the file.
	HashChainKey []byte `yaml:"-"`
}

// EnvAuditChainKey holds audit.hash_chain_key.
const EnvAuditChainKey = "DNS_GATE_AUDIT_CHAIN_KEY"

// Audit formats.
const (
	AuditNative = "native"
	AuditECS    = "ecs"
	AuditOCSF   = "ocsf"
)

// Store selects the ownership and audit backend.
type Store struct {
	Type           string   `yaml:"type"` // memory | sqlite | postgres | dynamodb
	AuditRetention Duration `yaml:"audit_retention"`
	SQLite         SQLite   `yaml:"sqlite"`
	Postgres       Postgres `yaml:"postgres"`
	DynamoDB       DynamoDB `yaml:"dynamodb"`
}

// SQLite backend settings (single replica, persistent volume).
type SQLite struct {
	Path string `yaml:"path"`
}

// Postgres backend settings. The DSN carries credentials: it is read from
// DNS_GATE_POSTGRES_DSN or DNS_GATE_POSTGRES_DSN_FILE only.
type Postgres struct {
	MaxConns int `yaml:"max_conns"`

	DSN string `yaml:"-"`
}

// DynamoDB backend settings.
type DynamoDB struct {
	Table    string `yaml:"table"`
	Region   string `yaml:"region"`
	Endpoint string `yaml:"endpoint"`
}

// Issuer is a trusted OIDC token issuer.
type Issuer struct {
	Name        string                `yaml:"name"`
	Issuer      string                `yaml:"issuer"`
	JWKSURL     string                `yaml:"jwks_url"` // empty: OIDC discovery
	Audiences   []string              `yaml:"audiences"`
	BoundClaims map[string]StringList `yaml:"bound_claims"`
	TeamClaim   string                `yaml:"team_claim"`
	// TeamClaimPrefix is prepended to every team_claim value: the teams of
	// the claim form the family <prefix>* of this issuer. Required once a
	// teams block exists.
	TeamClaimPrefix string `yaml:"team_claim_prefix"`
	NameClaim       string `yaml:"name_claim"` // display name claim (default: the subject)
	// EmailTrusted tells whether the email claim of this issuer identifies
	// a person for the two-person rule of transfers (default true; an
	// email_verified claim set to false always excludes it). For the email
	// of GET /api/v1/me, false never returns it, true returns EmailClaim
	// without a verification claim, unset requires EmailVerifiedClaim.
	EmailTrusted *bool `yaml:"email_trusted"`
	// EmailClaim is the claim holding the email of GET /api/v1/me
	// (default email).
	EmailClaim string `yaml:"email_claim"`
	// EmailVerifiedClaim is the claim that must be true for GET /api/v1/me
	// to return the email (default email_verified; Entra ID: xms_edov).
	EmailVerifiedClaim string `yaml:"email_verified_claim"`
	Category           string `yaml:"category"` // human | pipeline (default pipeline)

	// SubjectClaim is the claim used as subject id (default "sub").
	// SubjectTemplate builds a composite id instead, e.g. "{{tid}}/{{oid}}".
	SubjectClaim    string `yaml:"subject_claim"`
	SubjectTemplate string `yaml:"subject_template"`
	// CategoryClaim and CategoryMap derive the category from a claim
	// (e.g. Entra idtyp: {app: pipeline, user: human}); unmapped values
	// fall back to Category.
	CategoryClaim string            `yaml:"category_claim"`
	CategoryMap   map[string]string `yaml:"category_map"`
	Algorithms    []string          `yaml:"algorithms"`
	ClockSkew     Duration          `yaml:"clock_skew"`

	// Self makes this issuer the gate itself: the gate signs tokens for
	// signed-in users (POST /api/v1/tokens, the Claude Desktop extension)
	// with the key of DNS_GATE_TOKEN_SIGNING_KEY. Issuer is the public
	// origin of the gate; the tokens are bound as the issuer of the session
	// they come from, so this issuer is never named in bindings.
	Self bool `yaml:"self"`
	// TokenTTL is the lifetime of gate-issued tokens (default 1h). It also
	// caps the tokens of the token exchange.
	TokenTTL Duration `yaml:"token_ttl"`
	// TokenExchange lets the tokens of this issuer be exchanged for gate
	// tokens (POST /api/v1/token-exchange, RFC 8693); needs a gate issuer.
	TokenExchange bool `yaml:"token_exchange"`
	// MaxExchangedTTL caps the lifetime of the gate tokens exchanged for
	// tokens of this issuer (default 15m).
	MaxExchangedTTL Duration `yaml:"max_exchanged_ttl"`
	// DelegatedClients are the applications whose tokens of this issuer
	// act for a user with capped rights, recognized by the azp (v2) or
	// appid (v1) claim of the token.
	DelegatedClients []DelegatedClient `yaml:"delegated_clients"`
	// RequireKnownClient refuses the tokens whose azp or appid claim
	// matches no delegated client.
	RequireKnownClient bool   `yaml:"require_known_client"`
	SigningKey         []byte `yaml:"-"`
	// SAML marks the subject issuer of the SAML login (AllIssuers).
	SAML bool `yaml:"-"`
}

// DelegatedClient is an application acting for the users of an issuer:
// its tokens hold the rights of the user capped by Scopes, Zones and
// Surfaces. A token matches when its client id, the azp claim or, without
// azp, the appid claim, is one of ClientIDs, AZP or AppID (aliases),
// ignoring case.
type DelegatedClient struct {
	ID        string     `yaml:"id"`
	Name      string     `yaml:"name"`
	ClientIDs StringList `yaml:"client_ids"`
	AZP       StringList `yaml:"azp"`
	AppID     StringList `yaml:"appid"`
	Scopes    []string   `yaml:"scopes"`
	Zones     []string   `yaml:"zones"`
	Surfaces  []string   `yaml:"surfaces"`
}

// VirtualKey is a gate-issued key for clients that only speak the EuroDNS
// X-APP-ID / X-API-KEY scheme (ACME clients, legacy tools).
type VirtualKey struct {
	ID           string     `yaml:"id"`
	AppID        string     `yaml:"app_id"`
	KeySHA256    string     `yaml:"key_sha256"`
	Roles        []string   `yaml:"roles"`
	Teams        []string   `yaml:"teams"`
	ExpiresAt    *time.Time `yaml:"expires_at"`
	AllowedCIDRs []string   `yaml:"allowed_cidrs"`
}

// Role is a named set of rules.
type Role struct {
	Rules                []Rule   `yaml:"rules"`
	RebaseOnSave         bool     `yaml:"rebase_on_save"`
	EphemeralTTL         Duration `yaml:"ephemeral_ttl"`
	MaxChangesPerRequest int      `yaml:"max_changes_per_request"` // 0: global default, -1: unlimited
}

// Rule grants actions on zones, optionally restricted to some records. It
// applies to the zones matching Zones and to the zones whose provider folder
// matches Folders (EuroDNS folders, "/ES" or "/ES/**").
type Rule struct {
	Zones   []string     `yaml:"zones"`
	Folders []string     `yaml:"folders"`
	Actions []string     `yaml:"actions"`
	Records *RecordScope `yaml:"records"`
}

// RecordScope restricts a rule to hosts (relative to the zone, "@" = apex)
// and record types.
type RecordScope struct {
	Hosts []string `yaml:"hosts"`
	Types []string `yaml:"types"`
}

// Binding grants a role to subjects, acting for a team (the owner of the
// RRsets they create). TeamFrom derives the team from a claim of each
// subject instead of a fixed Team.
type Binding struct {
	Role     string    `yaml:"role"`
	Team     string    `yaml:"team"`
	TeamFrom *TeamFrom `yaml:"team_from"`
	Groups   []string  `yaml:"groups"`
	Subjects []Subject `yaml:"subjects"`
}

// TeamFrom derives a team from a string claim: Regex (anchored, exactly one
// capture group) is matched against the claim and the team is Prefix
// followed by the lowercased capture.
type TeamFrom struct {
	Claim  string `yaml:"claim"`
	Regex  string `yaml:"regex"`
	Prefix string `yaml:"prefix"`
}

// Subject matches tokens of an issuer whose claims match all globs.
type Subject struct {
	Issuer string                `yaml:"issuer"`
	Claims map[string]StringList `yaml:"claims"`
}

// Protected lists records no role may write or adopt.
type Protected struct {
	Zones []string `yaml:"zones"`
	Hosts []string `yaml:"hosts"`
	Types []string `yaml:"types"`
}

// DefaultMaxExchangedTTL caps the lifetime of exchanged gate tokens.
const DefaultMaxExchangedTTL = 15 * time.Minute

// ReservedIssuers are issuer names of subjects the gate makes itself: API
// keys, virtual keys and the gate's own actors ("gate:reconciler"). No
// token issuer may use them; the gate issuer (self: true) may be named
// "gate", its tokens being bound as their original issuer.
var ReservedIssuers = map[string]bool{"api-key": true, "virtual-key": true, "gate": true}

// Known actions.
var knownActions = map[string]bool{
	"dns.read":              true,
	"dns.record.write":      true,
	"dns.record.adopt":      true,
	"dns.forward.write":     true,
	"dns.zone.admin":        true,
	"dns.zone.profile":      true,
	"ui.read":               true,
	"policy.read":           true,
	"policy.propose":        true,
	"policy.approve":        true,
	"domain.read":           true,
	"gate.apikey.manage":    true,
	"gate.oauth.manage":     true,
	"dns.ownership.approve": true,
}

var asymmetricAlgs = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"EdDSA": true,
}

// DefaultAlgorithms are accepted when an issuer does not list any.
var DefaultAlgorithms = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}

var (
	fqdnLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	nameRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)
	sha256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Load reads a file, applies environment overrides and validates.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data, os.Getenv)
}

// Parse decodes YAML strictly (unknown fields refused), applies environment
// overrides through getenv and validates.
func Parse(data []byte, getenv func(string) string) (*Config, error) {
	var c Config
	sum := sha256.Sum256(data)
	c.Hash = hex.EncodeToString(sum[:])
	c.LoadedAt = time.Now().UTC()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.applyEnv(getenv); err != nil {
		return nil, err
	}
	c.defaults()
	if getenv(EnvLambdaRuntime) != "" && c.Propagation.Enabled == nil {
		off := false
		c.Propagation.Enabled = &off
	}
	err := c.Validate()
	if getenv(EnvLambdaRuntime) != "" && c.Store.Type != "dynamodb" {
		err = errors.Join(err, fmt.Errorf("store.type: %q is not supported on AWS Lambda, dynamodb required", c.Store.Type))
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyEnv(getenv func(string) string) error {
	legacy := func(name string) string {
		if v := getenv(name); v != "" {
			return v
		}
		if rest, ok := strings.CutPrefix(name, "DNS_GATE_"); ok {
			return getenv("EURODNS_GATE_" + rest)
		}
		return ""
	}
	read := func(name string) (string, error) {
		if v := legacy(name); v != "" {
			return v, nil
		}
		if f := legacy(name + "_FILE"); f != "" {
			b, err := os.ReadFile(f)
			if err != nil {
				return "", fmt.Errorf("config: %s_FILE: %w", name, err)
			}
			return strings.TrimSpace(string(b)), nil
		}
		return "", nil
	}
	for i := range c.Providers {
		p := &c.Providers[i]
		if p.Kind != KindEuroDNS || p.EuroDNS == nil {
			continue
		}
		prefix := "EURODNS_" + envName(p.ID) + "_"
		for _, f := range []struct {
			name string
			dst  *string
		}{{"APP_ID", &p.EuroDNS.AppID}, {"API_KEY", &p.EuroDNS.APIKey}} {
			v, err := read(prefix + f.name)
			if err != nil {
				return err
			}
			if v == "" {
				if v, err = read("EURODNS_" + f.name); err != nil {
					return err
				}
			}
			if v != "" {
				*f.dst = v
			}
		}
	}
	if err := c.applyProviderEnv(read, getenv); err != nil {
		return err
	}
	var err error
	if c.Store.Postgres.DSN, err = read("DNS_GATE_POSTGRES_DSN"); err != nil {
		return err
	}
	if c.UI.ClientSecret, err = read("DNS_GATE_UI_CLIENT_SECRET"); err != nil {
		return err
	}
	ak, err := read(EnvAuditChainKey)
	if err != nil {
		return err
	}
	if ak != "" {
		if c.Audit.HashChainKey, err = decodeKey(ak); err != nil {
			return fmt.Errorf("config: %s: %w", EnvAuditChainKey, err)
		}
	}
	k, err := read("DNS_GATE_SESSION_KEY")
	if err != nil {
		return err
	}
	if k != "" {
		if c.UI.SessionKey, err = decodeKey(k); err != nil {
			return fmt.Errorf("config: DNS_GATE_SESSION_KEY: %w", err)
		}
	}
	if err := c.applyOAuthEnv(read); err != nil {
		return err
	}
	return c.applySAMLEnv(read)
}

// applyProviderEnv reads the credentials of the OVH, Scaleway, Infomaniak
// and Azure providers: <PREFIX>_<ID>_<NAME> first, then each fallback name,
// each also as a _FILE variable.
func (c *Config) applyProviderEnv(read func(string) (string, error), getenv func(string) string) error {
	set := func(dst *string, names ...string) error {
		for _, n := range names {
			v, err := read(n)
			if err != nil {
				return err
			}
			if v != "" {
				*dst = v
				return nil
			}
		}
		return nil
	}
	for i := range c.Providers {
		p := &c.Providers[i]
		id := envName(p.ID)
		var err error
		switch strings.ToLower(strings.TrimSpace(p.Kind)) {
		case KindOVH:
			if p.OVH == nil {
				p.OVH = &OVHConfig{}
			}
			o := p.OVH
			for _, f := range []struct {
				name string
				dst  *string
			}{
				{"APPLICATION_KEY", &o.ApplicationKey}, {"APPLICATION_SECRET", &o.ApplicationSecret},
				{"CONSUMER_KEY", &o.ConsumerKey}, {"CLIENT_ID", &o.ClientID}, {"CLIENT_SECRET", &o.ClientSecret},
			} {
				err = errors.Join(err, set(f.dst, "OVH_"+id+"_"+f.name, "OVH_"+f.name))
			}
		case KindScaleway:
			if p.Scaleway == nil {
				p.Scaleway = &ScalewayConfig{}
			}
			err = set(&p.Scaleway.SecretKey, "SCALEWAY_"+id+"_SECRET_KEY", "SCALEWAY_SECRET_KEY", "SCW_SECRET_KEY")
		case KindInfomaniak:
			if p.Infomaniak == nil {
				p.Infomaniak = &InfomaniakConfig{}
			}
			err = set(&p.Infomaniak.Token, "INFOMANIAK_"+id+"_TOKEN", "INFOMANIAK_TOKEN")
		case KindAzure:
			if p.Azure == nil {
				p.Azure = &AzureConfig{}
			}
			a := p.Azure
			err = set(&a.ClientSecret, "AZURE_"+id+"_CLIENT_SECRET", "AZURE_CLIENT_SECRET")
			for _, f := range []struct {
				name string
				dst  *string
			}{
				{"AZURE_TENANT_ID", &a.TenantID}, {"AZURE_CLIENT_ID", &a.ClientID},
				{"AZURE_SUBSCRIPTION_ID", &a.SubscriptionID}, {"AZURE_FEDERATED_TOKEN_FILE", &a.FederatedTokenFile},
			} {
				if *f.dst == "" {
					*f.dst = getenv(f.name)
				}
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) defaults() {
	if c.Listen.Address == "" {
		c.Listen.Address = ":8080"
	}
	for i := range c.Providers {
		p := &c.Providers[i]
		p.ID, p.Kind = strings.TrimSpace(p.ID), strings.ToLower(strings.TrimSpace(p.Kind))
		if len(p.Zones.Include) == 0 {
			p.Zones.Include = []string{"*"}
		}
		for _, l := range [][]string{p.Zones.Include, p.Zones.Exclude} {
			for j := range l {
				l[j] = normZone(l[j])
			}
		}
		if p.Zones.Refresh == 0 {
			p.Zones.Refresh = Duration(time.Hour)
		}
		if p.Zones.FolderExpiry == 0 {
			p.Zones.FolderExpiry = DefaultFolderExpiry
		}
		if e := p.EuroDNS; e != nil {
			if e.BaseURL == "" {
				e.BaseURL = "https://rest-api.eurodns.com"
			}
			if e.Rate.Every == 0 {
				e.Rate.Every = Duration(1100 * time.Millisecond)
			}
			if e.Rate.Burst == 0 {
				e.Rate.Burst = 5
			}
			if e.MaxRetries == nil {
				n := 3
				e.MaxRetries = &n
			}
		}
		if o := p.OVH; o != nil && o.Endpoint == "" {
			o.Endpoint = "ovh-eu"
		}
		if k := p.Infomaniak; k != nil {
			if k.Rate.Every == 0 {
				k.Rate.Every = Duration(time.Second)
			}
			for j := range k.Zones {
				k.Zones[j] = normZone(k.Zones[j])
			}
		}
		if r := p.Route53; r != nil && len(r.HostedZones) > 0 {
			hz := make(map[string]string, len(r.HostedZones))
			for z, id := range r.HostedZones {
				hz[normZone(z)] = strings.TrimSpace(id)
			}
			r.HostedZones = hz
		}
	}
	if c.CheckOnWrite == nil {
		t := true
		c.CheckOnWrite = &t
	}
	if c.ReconcileInterval == 0 {
		c.ReconcileInterval = Duration(15 * time.Minute)
	}
	if c.Limits.MaxBodyBytes == 0 {
		c.Limits.MaxBodyBytes = 1 << 20
	}
	if c.Limits.MaxChangesPerRequest == 0 {
		c.Limits.MaxChangesPerRequest = 20
	}
	if c.Lock.TTL == 0 {
		c.Lock.TTL = Duration(60 * time.Second)
	}
	if c.Lock.Wait == 0 {
		c.Lock.Wait = Duration(30 * time.Second)
	}
	if c.Store.Type == "" {
		c.Store.Type = "memory"
	}
	if c.Store.AuditRetention == 0 {
		c.Store.AuditRetention = Duration(400 * 24 * time.Hour)
	}
	if c.Audit.Format == "" {
		c.Audit.Format = AuditNative
	}
	if c.Store.Postgres.MaxConns == 0 {
		c.Store.Postgres.MaxConns = 5
	}
	if c.Policy.RequireApproval == nil {
		t := true
		c.Policy.RequireApproval = &t
	}
	if c.Policy.EditMaxAge == 0 {
		c.Policy.EditMaxAge = Duration(15 * time.Minute)
	}
	if c.Ownership.TransferTTL == 0 {
		c.Ownership.TransferTTL = Duration(DefaultTransferTTL)
	}
	if c.Ownership.PersonClaims == nil {
		c.Ownership.PersonClaims = DefaultPersonClaims
	}
	for i := range c.Policy.Delegations {
		if c.Policy.Delegations[i].Allow.MaxObjects == 0 {
			c.Policy.Delegations[i].Allow.MaxObjects = DefaultDelegationMaxObjects
		}
	}
	if c.ACME.MaxRegistrations == 0 {
		c.ACME.MaxRegistrations = 100
	}
	if c.ACME.RegistrationIdle == 0 {
		c.ACME.RegistrationIdle = Duration(30 * 24 * time.Hour)
	}
	if c.ACME.MaxValues == 0 {
		c.ACME.MaxValues = 20
	}
	if c.ACME.MaxValuesPerAuthor == 0 {
		c.ACME.MaxValuesPerAuthor = min(4, c.ACME.MaxValues)
	}
	if c.MCP.PlanTTL == 0 {
		c.MCP.PlanTTL = Duration(10 * time.Minute)
	}
	if c.MCP.RequestsPerMinute == 0 {
		c.MCP.RequestsPerMinute = 120
	}
	if c.Propagation.QueryTimeout == 0 {
		c.Propagation.QueryTimeout = Duration(1500 * time.Millisecond)
	}
	if c.Propagation.Timeout == 0 {
		c.Propagation.Timeout = Duration(4 * time.Second)
	}
	if c.Propagation.MaxInFlight == 0 {
		c.Propagation.MaxInFlight = 3
	}
	if c.Propagation.Concurrency == 0 {
		c.Propagation.Concurrency = 16
	}
	if c.Propagation.CacheTTL == 0 {
		c.Propagation.CacheTTL = Duration(10 * time.Second)
	}
	if c.Propagation.RequestsPerMinute == 0 {
		c.Propagation.RequestsPerMinute = 30
	}
	if c.UI.Locale == "" {
		c.UI.Locale = "en"
	}
	if c.UI.Theme == "" {
		c.UI.Theme = "ledger"
	}
	if c.UI.SessionTTL == 0 {
		c.UI.SessionTTL = Duration(8 * time.Hour)
	}
	if len(c.UI.Scopes) == 0 {
		c.UI.Scopes = []string{"openid", "profile", "email"}
	}
	if c.UI.CLIScope == "" && c.UI.ClientID != "" {
		for _, is := range c.Issuers {
			if _, entra := EntraV2Tenant(is.Issuer); entra && is.Name == c.UI.Issuer {
				c.UI.CLIScope = "api://" + c.UI.ClientID + "/.default"
			}
		}
	}
	for i := range c.Zones {
		c.Zones[i] = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.Zones[i])), ".")
	}
	c.samlDefaults()
	c.oauthDefaults()
	for i := range c.Issuers {
		if len(c.Issuers[i].Algorithms) == 0 {
			c.Issuers[i].Algorithms = DefaultAlgorithms
		}
		if c.Issuers[i].Category == "" {
			c.Issuers[i].Category = "pipeline"
		}
		for j := range c.Issuers[i].DelegatedClients {
			dc := &c.Issuers[i].DelegatedClients[j]
			if len(dc.Surfaces) == 0 {
				dc.Surfaces = []string{scope.SurfaceAPI}
			}
			if dc.Name == "" {
				dc.Name = dc.ID
			}
		}
		if c.Issuers[i].SubjectClaim == "" && c.Issuers[i].SubjectTemplate == "" {
			c.Issuers[i].SubjectClaim = "sub"
		}
		if c.Issuers[i].JWKSURL == "" {
			if tid, ok := entraV1Tenant(c.Issuers[i].Issuer); ok {
				// Entra v1 issuers have no discovery document of their own;
				// v1 and v2 tokens are signed with the same tenant keys.
				c.Issuers[i].JWKSURL = "https://login.microsoftonline.com/" + tid + "/discovery/v2.0/keys"
			}
		}
		if c.Issuers[i].ClockSkew == 0 {
			c.Issuers[i].ClockSkew = Duration(60 * time.Second)
		}
		if c.Issuers[i].TokenExchange && c.Issuers[i].MaxExchangedTTL == 0 {
			c.Issuers[i].MaxExchangedTTL = Duration(DefaultMaxExchangedTTL)
		}
	}
}

// Validate checks the whole document and reports every error found.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if _, err := netip.ParseAddrPort(normalizeListen(c.Listen.Address)); err != nil {
		add("listen.address: %v", err)
	}
	for _, p := range c.Listen.TrustedProxies {
		if _, err := netip.ParsePrefix(p); err != nil {
			add("listen.trusted_proxies: %q: %v", p, err)
		}
	}
	c.validateProviders(add)
	seenZone := map[string]bool{}
	for _, z := range c.Zones {
		if !ValidFQDN(z) {
			add("zones: %q is not a valid domain name", z)
		}
		if seenZone[z] {
			add("zones: %q listed twice", z)
		}
		seenZone[z] = true
		if len(c.Providers) > 0 && len(c.ProvidersFor(z)) == 0 {
			add("zones: %q is selected by no provider (providers[].zones include/exclude)", z)
		}
	}

	switch c.Store.Type {
	case "memory":
	case "sqlite":
		if c.Store.SQLite.Path == "" {
			add("store.sqlite.path: required")
		}
	case "postgres":
		if c.Store.Postgres.DSN == "" {
			add("store.postgres: DSN missing (DNS_GATE_POSTGRES_DSN or DNS_GATE_POSTGRES_DSN_FILE)")
		}
		if c.Store.Postgres.MaxConns < 1 || c.Store.Postgres.MaxConns > 100 {
			add("store.postgres.max_conns: must be between 1 and 100")
		}
	case "dynamodb":
		if c.Store.DynamoDB.Table == "" {
			add("store.dynamodb.table: required")
		}
	default:
		add("store.type: %q (expected memory, sqlite, postgres or dynamodb)", c.Store.Type)
	}
	if c.Store.AuditRetention.D() < 24*time.Hour {
		add("store.audit_retention: must be >= 24h")
	}
	switch c.Audit.Format {
	case AuditNative, AuditECS, AuditOCSF:
	default:
		add("audit.format: %q (expected native, ecs or ocsf)", c.Audit.Format)
	}
	if len(c.Audit.HashChainKey) > 0 && !c.Audit.HashChain {
		add("%s is set but audit.hash_chain is false", EnvAuditChainKey)
	}
	if c.Lock.TTL.D() <= 0 || c.Lock.Wait.D() < 0 {
		add("lock: ttl must be > 0 and wait >= 0")
	}
	if c.ReconcileInterval.D() < time.Minute {
		add("reconcile_interval: must be >= 1m (EuroDNS rate limit)")
	}
	if c.Limits.MaxBodyBytes < 1024 {
		add("limits.max_body_bytes: must be >= 1024")
	}
	if c.Limits.MaxChangesPerRequest < 1 {
		add("limits.max_changes_per_request: must be >= 1")
	}
	if c.Limits.EphemeralLifetimeFactor < 0 || c.Limits.EphemeralLifetimeFactor > 100 {
		add("limits.ephemeral_lifetime_factor: must be between 1 and 100 (0: default 4)")
	}

	issuers := map[string]bool{}
	selfName := ""
	for i, is := range c.Issuers {
		at := fmt.Sprintf("issuers[%d]", i)
		if !nameRe.MatchString(is.Name) {
			add("%s.name: %q must be a lowercase identifier", at, is.Name)
		}
		if issuers[is.Name] {
			add("%s.name: %q duplicated", at, is.Name)
		}
		if ReservedIssuers[is.Name] && !(is.Self && is.Name == "gate") {
			add("%s.name: %q is reserved for subjects of the gate itself", at, is.Name)
		}
		issuers[is.Name] = true
		if u, err := url.Parse(is.Issuer); err != nil || u.Scheme != "https" || u.Host == "" {
			if !(err == nil && u.Scheme == "http" && isLoopback(u.Hostname())) {
				add("%s.issuer: https URL required, got %q", at, is.Issuer)
			}
		}
		if is.JWKSURL != "" {
			if u, err := url.Parse(is.JWKSURL); err != nil || u.Host == "" || (u.Scheme != "https" && !isLoopback(u.Hostname())) {
				add("%s.jwks_url: https URL required", at)
			}
		}
		if len(is.Audiences) == 0 {
			add("%s.audiences: at least one audience is required", at)
		}
		for _, a := range is.Algorithms {
			if !asymmetricAlgs[a] {
				add("%s.algorithms: %q not allowed (asymmetric algorithms only)", at, a)
			}
		}
		if err := validateEntra(is); err != nil {
			add("%s: %v", at, err)
		}
		if is.Self {
			if selfName != "" {
				add("%s.self: only one gate issuer is allowed", at)
			}
			selfName = is.Name
			for _, e := range validateSelfIssuer(at, is) {
				add("%s", e)
			}
		} else if is.TokenTTL != 0 {
			add("%s.token_ttl: only for the gate issuer (self: true)", at)
		}
		if is.TokenExchange && is.Self {
			add("%s.token_exchange: gate tokens are never exchanged", at)
		}
		if is.MaxExchangedTTL != 0 && (!is.TokenExchange || is.MaxExchangedTTL.D() < time.Minute || is.MaxExchangedTTL.D() > 24*time.Hour) {
			add("%s.max_exchanged_ttl: between 1m and 24h, with token_exchange only", at)
		}
		if is.SubjectClaim != "" && is.SubjectTemplate != "" {
			add("%s: subject_claim and subject_template are exclusive", at)
		}
		if is.SubjectTemplate != "" {
			if err := ValidateSubjectTemplate(is.SubjectTemplate); err != nil {
				add("%s.subject_template: %v", at, err)
			}
		}
		if is.TeamClaimPrefix != "" && (is.TeamClaim == "" || !teamPrefixRe.MatchString(is.TeamClaimPrefix)) {
			add("%s.team_claim_prefix: %q needs team_claim and up to 32 characters [a-z0-9._-], starting with a letter or digit", at, is.TeamClaimPrefix)
		}
		if len(is.CategoryMap) > 0 && is.CategoryClaim == "" {
			add("%s.category_map: category_claim required", at)
		}
		for _, f := range [][2]string{{"email_claim", is.EmailClaim}, {"email_verified_claim", is.EmailVerifiedClaim}} {
			switch {
			case f[1] != "" && is.Self:
				add("%s.%s: not used by the gate issuer (its tokens use the issuer of the session)", at, f[0])
			case f[1] != "" && !claimNameRe.MatchString(f[1]):
				add("%s.%s: %q is not a claim name", at, f[0], f[1])
			}
		}
		for v, cat := range is.CategoryMap {
			if cat != "human" && cat != "pipeline" {
				add("%s.category_map.%s: %q (expected human or pipeline)", at, v, cat)
			}
		}
		if is.Category != "human" && is.Category != "pipeline" {
			add("%s.category: %q (expected human or pipeline)", at, is.Category)
		}
		if is.ClockSkew.D() < 0 || is.ClockSkew.D() > 5*time.Minute {
			add("%s.clock_skew: must be between 0 and 5m", at)
		}
		for _, e := range validateDelegatedClients(at, is) {
			add("%s", e)
		}
	}
	for i, is := range c.Issuers {
		if is.TokenExchange && !is.Self && selfName == "" {
			add("issuers[%d].token_exchange: needs a gate issuer (an issuer with self: true) to sign the exchanged tokens", i)
		}
	}
	if c.UI.SAML != nil {
		for _, e := range validateSAML(c, issuers) {
			add("%s", e)
		}
		issuers[c.UI.SAML.Issuer] = true
	}
	delete(issuers, selfName)

	for name, r := range c.Roles {
		at := "roles." + name
		if !nameRe.MatchString(name) {
			add("%s: role name must be a lowercase identifier", at)
		}
		if len(r.Rules) == 0 {
			add("%s.rules: at least one rule is required", at)
		}
		for j, rule := range r.Rules {
			rat := fmt.Sprintf("%s.rules[%d]", at, j)
			if len(rule.Zones) == 0 && len(rule.Folders) == 0 {
				add("%s.zones: zones or folders required", rat)
			}
			for _, f := range rule.Folders {
				if err := glob.ValidFolderPattern(f); err != nil {
					add("%s.folders: %q: %v", rat, f, err)
				}
			}
			if len(rule.Actions) == 0 {
				add("%s.actions: required", rat)
			}
			for _, a := range rule.Actions {
				if !knownActions[a] {
					add("%s.actions: unknown action %q", rat, a)
				}
			}
			if rule.Records != nil && len(rule.Records.Hosts) == 0 && len(rule.Records.Types) == 0 {
				add("%s.records: hosts or types required when records is set", rat)
			}
		}
		if r.EphemeralTTL.D() < 0 {
			add("%s.ephemeral_ttl: must be >= 0", at)
		}
		if r.MaxChangesPerRequest < -1 {
			add("%s.max_changes_per_request: must be -1 (unlimited), 0 (default) or > 0", at)
		}
	}

	teamRe := nameRe
	ref := c.teamRefChecker(add)
	for _, name := range sortedNames(c.Teams) {
		t := c.Teams[name]
		at := "teams." + name
		if !nameRe.MatchString(name) {
			add("%s: team name must be a lowercase identifier", at)
		}
		if len(t.Description) > 500 {
			add("%s.description: at most 500 characters", at)
		}
		for j, g := range t.Members.Groups {
			if _, ok := c.Groups[g]; !ok {
				add("%s.members.groups[%d]: unknown group %q", at, j, g)
			}
		}
		for j, m := range t.Members.Subjects {
			if !issuers[m.Issuer] {
				add("%s.members.subjects[%d].issuer: unknown issuer %q", at, j, m.Issuer)
			}
			if len(m.Claims) == 0 {
				add("%s.members.subjects[%d].claims: at least one claim is required", at, j)
			}
		}
	}
	for i, b := range c.Bindings {
		at := fmt.Sprintf("bindings[%d]", i)
		if _, ok := c.Roles[b.Role]; !ok {
			add("%s.role: unknown role %q", at, b.Role)
		}
		if b.Team != "" && !teamRe.MatchString(b.Team) {
			add("%s.team: %q must be a lowercase identifier", at, b.Team)
		}
		if b.TeamFrom != nil {
			if b.Team != "" {
				add("%s: team and team_from are exclusive", at)
			}
			if err := ValidateTeamFrom(b.TeamFrom.Claim, b.TeamFrom.Regex, b.TeamFrom.Prefix); err != nil {
				add("%s.team_from: %v", at, err)
			}
		}
		if len(b.Subjects) == 0 && len(b.Groups) == 0 {
			switch {
			case b.TeamFrom != nil:
				add("%s: groups or subjects required with team_from", at)
			case b.Team == "" || !c.teamHasMembers(b.Team):
				add("%s: groups or subjects required (or a team declared with members)", at)
			}
		}
		if b.Team != "" {
			ref(at+".team", b.Team)
		}
		for j, g := range b.Groups {
			if _, ok := c.Groups[g]; !ok {
				add("%s.groups[%d]: unknown group %q", at, j, g)
			}
		}
		for j, s := range b.Subjects {
			if !issuers[s.Issuer] {
				add("%s.subjects[%d].issuer: unknown issuer %q", at, j, s.Issuer)
			}
			if len(s.Claims) == 0 {
				add("%s.subjects[%d].claims: at least one claim is required (\"sub\" at least)", at, j)
			}
		}
	}

	for name, g := range c.Groups {
		at := "groups." + name
		if !nameRe.MatchString(name) {
			add("%s: group name must be a lowercase identifier", at)
		}
		if len(g.Members) == 0 {
			add("%s.members: at least one member matcher is required", at)
		}
		for j, m := range g.Members {
			if !issuers[m.Issuer] {
				add("%s.members[%d].issuer: unknown issuer %q", at, j, m.Issuer)
			}
			if len(m.Claims) == 0 {
				add("%s.members[%d].claims: at least one claim is required", at, j)
			}
		}
	}

	if c.Policy.Editable {
		if len(c.Policy.Bounds.Zones) == 0 || len(c.Policy.Bounds.Actions) == 0 {
			add("policy.bounds: zones and actions are required when policy.editable is true")
		}
	}
	for _, f := range c.Policy.Bounds.Folders {
		if err := glob.ValidFolderPattern(f); err != nil {
			add("policy.bounds.folders: %q: %v", f, err)
		}
	}
	for _, z := range c.Policy.Bounds.Zones {
		if strings.Contains(z, "?") {
			add("policy.bounds.zones: %q: only * wildcards are supported", z)
		}
	}
	for _, a := range c.Policy.Bounds.Actions {
		if !knownActions[a] {
			add("policy.bounds.actions: unknown action %q", a)
		}
		if strings.HasPrefix(a, "policy.") {
			add("policy.bounds.actions: %q can only be granted by the base policy", a)
		}
	}
	if c.Policy.EditMaxAge.D() < time.Minute || c.Policy.EditMaxAge.D() > 24*time.Hour {
		add("policy.edit_max_age: must be between 1m and 24h")
	}
	errs = append(errs, validateDelegations(c, issuers)...)
	for i, d := range c.Policy.Delegations {
		for _, n := range d.Allow.Teams.Names {
			if !strings.Contains(n, "*") && teamRe.MatchString(n) {
				ref(fmt.Sprintf("policy.delegations[%d].allow.teams.names", i), n)
			}
		}
	}
	c.validateTeamFamilies(add)
	if t := c.Ownership.TombstoneTTL; t != nil && (t.D() < 0 || t.D() > 365*24*time.Hour) {
		add("ownership.tombstone_ttl: must be between 0s (disabled) and 8760h")
	}
	for i, pc := range c.Ownership.PersonClaims {
		if strings.TrimSpace(pc) == "" || strings.Contains(pc, "++") || strings.HasPrefix(pc, "+") || strings.HasSuffix(pc, "+") {
			add("ownership.person_claims[%d]: %q is not a claim name or a + composite of claim names", i, pc)
		}
	}
	c.Warnings = append(c.Warnings, c.zoneProfileWarnings()...)
	c.Warnings = append(c.Warnings, c.forwardWarnings()...)
	if c.Ownership.RequireSecondApprover && len(c.Ownership.PersonIssuers) == 0 && !c.Ownership.MachineApprovers {
		switch humans := c.HumanIssuers(); len(humans) {
		case 0:
			add("ownership.require_second_approver: no issuer yields human subjects (category human, a category_map to human, the UI login): no transfer could ever be approved")
		case 1:
			c.Ownership.PersonIssuers = humans
			c.Warnings = append(c.Warnings, fmt.Sprintf("ownership.person_issuers: not set, defaults to %s, the only issuer yielding human subjects", humans[0]))
		default:
			add("ownership.person_issuers: required with require_second_approver when several issuers yield human subjects (%s): the same person could approve their own request through another issuer; name the issuer(s) people sign in with", strings.Join(humans, ", "))
		}
	}
	c.Warnings = append(c.Warnings, c.folderWarnings()...)
	if len(c.Ownership.PersonIssuers) > 0 && !c.Ownership.RequireSecondApprover {
		add("ownership.person_issuers: only used with require_second_approver: true")
	}
	if len(c.Ownership.PersonIssuers) > 0 && c.Ownership.MachineApprovers {
		add("ownership: person_issuers and machine_approvers are exclusive (person issuers only admit humans)")
	}
	known := map[string]bool{}
	for _, is := range c.AllIssuers() {
		known[is.Name] = !is.Self
	}
	for i, n := range c.Ownership.PersonIssuers {
		if !known[n] {
			add("ownership.person_issuers[%d]: unknown issuer %q (the gate issuer binds as the issuer of the session: name that one)", i, n)
		}
	}
	if d := c.Ownership.TransferTTL.D(); d < time.Hour || d > 90*24*time.Hour {
		add("ownership.transfer_ttl: must be between 1h and 2160h")
	}

	vkIDs, vkApps := map[string]bool{}, map[string]bool{}
	for i, vk := range c.VirtualKeys {
		at := fmt.Sprintf("virtual_keys[%d]", i)
		if !nameRe.MatchString(vk.ID) {
			add("%s.id: %q must be a lowercase identifier", at, vk.ID)
		}
		if vkIDs[vk.ID] {
			add("%s.id: %q duplicated", at, vk.ID)
		}
		vkIDs[vk.ID] = true
		if vk.AppID == "" {
			add("%s.app_id: required", at)
		}
		if vkApps[vk.AppID] {
			add("%s.app_id: %q duplicated", at, vk.AppID)
		}
		vkApps[vk.AppID] = true
		if !sha256Re.MatchString(vk.KeySHA256) {
			add("%s.key_sha256: lowercase hex sha256 required", at)
		}
		if len(vk.Roles) == 0 {
			add("%s.roles: required", at)
		}
		for _, r := range vk.Roles {
			role, ok := c.Roles[r]
			if !ok {
				add("%s.roles: unknown role %q", at, r)
			}
			for _, rule := range role.Rules {
				for _, a := range rule.Actions {
					if strings.HasPrefix(a, "policy.") {
						add("%s.roles: role %q grants %s; virtual keys cannot hold policy.* actions", at, r, a)
					}
				}
			}
		}
		for _, t := range vk.Teams {
			if !teamRe.MatchString(t) {
				add("%s.teams: %q must be a lowercase identifier", at, t)
				continue
			}
			ref(at+".teams", t)
		}
		for _, p := range vk.AllowedCIDRs {
			if _, err := netip.ParsePrefix(p); err != nil {
				add("%s.allowed_cidrs: %q: %v", at, p, err)
			}
		}
	}

	for i, p := range c.Protected {
		if len(p.Zones) == 0 || len(p.Hosts) == 0 || len(p.Types) == 0 {
			add("protected[%d]: zones, hosts and types are required", i)
		}
	}

	if c.ACME.MaxRegistrations < 1 || c.ACME.MaxRegistrations > 10000 {
		add("acme.max_registrations: must be between 1 and 10000")
	}
	if c.ACME.RegistrationIdle.D() < time.Hour {
		add("acme.registration_idle: must be >= 1h")
	}
	if c.ACME.MaxValues < 2 || c.ACME.MaxValues > 100 {
		add("acme.max_values: must be between 2 and 100")
	}
	if c.ACME.MaxValuesPerAuthor < 2 || c.ACME.MaxValuesPerAuthor > c.ACME.MaxValues {
		add("acme.max_values_per_author: must be between 2 and acme.max_values")
	}
	if c.MCP.PlanTTL.D() < time.Minute || c.MCP.PlanTTL.D() > time.Hour {
		add("mcp.plan_ttl: must be between 1m and 1h")
	}
	if c.MCP.RequestsPerMinute < 1 || c.MCP.RequestsPerMinute > 6000 {
		add("mcp.requests_per_minute: must be between 1 and 6000")
	}
	c.validatePropagation(add)
	if c.MCP.PublicURL != "" {
		if u, err := url.Parse(c.MCP.PublicURL); err != nil || u.Host == "" || u.Path != "" && u.Path != "/" || (u.Scheme != "https" && !isLoopback(u.Hostname())) {
			add("mcp.public_url: https base URL without path required")
		}
	}

	if c.UI.Locale != "en" && c.UI.Locale != "fr" {
		add("ui.locale: en or fr")
	}
	if c.UI.Theme != "ledger" && c.UI.Theme != "kamorion" {
		add("ui.theme: ledger or kamorion")
	}
	if len(c.UI.InstanceName) > 40 || strings.ContainsAny(c.UI.InstanceName, "<>\n") {
		add("ui.instance_name: at most 40 characters, no line break or angle bracket")
	}
	if c.UI.Enabled && c.UI.SAML != nil {
		if len(c.UI.SessionKey) != 32 {
			add("ui: session key missing or not 32 bytes (DNS_GATE_SESSION_KEY or DNS_GATE_SESSION_KEY_FILE)")
		}
		if c.UI.SessionTTL.D() < time.Minute || c.UI.SessionTTL.D() > 24*time.Hour {
			add("ui.session_ttl: must be between 1m and 24h")
		}
	} else if c.UI.Enabled {
		if !issuers[c.UI.Issuer] {
			add("ui.issuer: unknown issuer %q", c.UI.Issuer)
		}
		if c.UI.ClientID == "" {
			add("ui.client_id: required")
		}
		if u, err := url.Parse(c.UI.RedirectURL); err != nil || u.Host == "" || (u.Scheme != "https" && !isLoopback(u.Hostname())) {
			add("ui.redirect_url: https URL required")
		} else if u.Path != "/auth/callback" {
			add("ui.redirect_url: path must be /auth/callback")
		}
		hasOpenID := false
		for _, sc := range c.UI.Scopes {
			hasOpenID = hasOpenID || sc == "openid"
		}
		if !hasOpenID {
			add("ui.scopes: must include openid")
		}
		if len(c.UI.SessionKey) != 32 {
			add("ui: session key missing or not 32 bytes (DNS_GATE_SESSION_KEY or DNS_GATE_SESSION_KEY_FILE)")
		}
		if c.UI.SessionTTL.D() < time.Minute || c.UI.SessionTTL.D() > 24*time.Hour {
			add("ui.session_ttl: must be between 1m and 24h")
		}
	}
	c.validateOAuth(add)
	if c.UI.CLIScope != "" && (len(c.UI.CLIScope) > 512 || !cliScopeRe.MatchString(c.UI.CLIScope)) {
		add("ui.cli_scope: one scope of letters, digits and . _ ~ : / %% - expected, got %q", c.UI.CLIScope)
	}

	return errors.Join(errs...)
}

// zoneProfileWarnings flags the dns.zone.profile grants that have no
// effect: zone profiles are account-wide, the action only counts on zones
// ["*"] without a record scope.
func (c *Config) zoneProfileWarnings() []string {
	var out []string
	for name, r := range c.Roles {
		for j, rule := range r.Rules {
			if containsString(rule.Actions, "dns.zone.profile") && (!glob.Covered(rule.Zones, "*") || rule.Records != nil) {
				out = append(out, fmt.Sprintf("roles.%s.rules[%d].actions: dns.zone.profile has no effect here, it only counts on zones [\"*\"] without records: zone profiles are account-wide", name, j))
			}
		}
	}
	sort.Strings(out)
	granted := false
	for _, r := range c.Roles {
		for _, rule := range r.Rules {
			granted = granted || containsString(rule.Actions, "dns.zone.profile")
		}
	}
	enabled := false
	for _, p := range c.Providers {
		enabled = enabled || (p.EuroDNS != nil && p.EuroDNS.ZoneProfiles)
	}
	if granted && !enabled {
		out = append(out, "roles: dns.zone.profile is granted but no eurodns provider sets zone_profiles: true")
	}
	return out
}

// forwardWarnings flags the dns.forward.write grants scoped by
// records.types without records.hosts: types do not apply to URL forwards,
// so such a rule grants the forwards of every host.
func (c *Config) forwardWarnings() []string {
	var out []string
	for name, r := range c.Roles {
		for j, rule := range r.Rules {
			if containsString(rule.Actions, "dns.forward.write") && rule.Records != nil && len(rule.Records.Types) > 0 && len(rule.Records.Hosts) == 0 {
				out = append(out, fmt.Sprintf("roles.%s.rules[%d]: dns.forward.write with records.types and no records.hosts grants the URL forwards of every host: records.types does not apply to forwards", name, j))
			}
		}
	}
	sort.Strings(out)
	return out
}

// teamHasMembers reports whether team is declared with at least one member.
func (c *Config) teamHasMembers(team string) bool {
	t, ok := c.Teams[team]
	return ok && (len(t.Members.Groups) > 0 || len(t.Members.Subjects) > 0)
}

// teamRefChecker returns the check of a team reference: an error for an
// undeclared team once the teams block exists, otherwise a warning (once per
// team) and the team is declared automatically.
func (c *Config) teamRefChecker(add func(string, ...any)) func(at, team string) {
	c.Warnings = nil
	warned := map[string]bool{}
	return func(at, team string) {
		if _, ok := c.Teams[team]; ok {
			return
		}
		if c.TeamsDeclared() {
			add("%s: team %q is not declared under teams", at, team)
			return
		}
		if !warned[team] {
			warned[team] = true
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s: team %q is not declared under teams; it is declared automatically for now, declare it (validation becomes strict once a teams block exists)", at, team))
		}
	}
}

// TeamFamily is a source of teams derived from claims: Key identifies the
// derivation (the same team_from used by several bindings is one family),
// Prefix starts every team it derives.
type TeamFamily struct {
	Key    string
	Prefix string
	At     string
	// Issuers are the issuers whose subjects the family derives teams for.
	Issuers []string
}

// TeamFromKey identifies a team_from derivation.
func TeamFromKey(claim, regex, prefix string) string {
	return "team_from " + claim + " ~ " + regex + " prefix " + prefix
}

// TeamFamilyList returns the families of the file: bindings[].team_from,
// policy.delegations[].allow.teams.from_subject and issuers[].team_claim.
func (c *Config) TeamFamilyList() []TeamFamily {
	var out []TeamFamily
	for i, b := range c.Bindings {
		if t := b.TeamFrom; t != nil {
			out = append(out, TeamFamily{TeamFromKey(t.Claim, t.Regex, t.Prefix), t.Prefix, fmt.Sprintf("bindings[%d].team_from", i), c.SubjectIssuers(b.Subjects, b.Groups)})
		}
	}
	for i, d := range c.Policy.Delegations {
		if t := d.Allow.Teams.FromSubject; t != nil {
			out = append(out, TeamFamily{TeamFromKey(t.Claim, t.Regex, t.Prefix), t.Prefix, fmt.Sprintf("policy.delegations[%d].allow.teams.from_subject", i), c.SubjectIssuers(d.Allow.BindingSubjects, nil)})
		}
	}
	for _, is := range c.AllIssuers() {
		if is.TeamClaim != "" {
			out = append(out, TeamFamily{"team_claim of issuer " + is.Name, is.TeamClaimPrefix, "issuer " + is.Name + " team_claim_prefix", []string{is.Name}})
		}
	}
	return out
}

// SubjectIssuers returns the issuers of subject matchers and of the members
// of groups of the file, sorted.
func (c *Config) SubjectIssuers(subjects []Subject, groups []string) []string {
	set := map[string]bool{}
	for _, m := range subjects {
		set[m.Issuer] = true
	}
	for _, g := range groups {
		for _, m := range c.Groups[g].Members {
			set[m.Issuer] = true
		}
	}
	return sortedNames(set)
}

// MixedIssuerFamily reports a family (one derivation) that derives teams
// for the subjects of several issuers: the same claim value on two
// issuers would then give two different people or pipelines one team.
func MixedIssuerFamily(fams []TeamFamily) (TeamFamily, []string, bool) {
	byKey := map[string]map[string]bool{}
	first := map[string]TeamFamily{}
	var order []string
	for _, f := range fams {
		if byKey[f.Key] == nil {
			byKey[f.Key], first[f.Key] = map[string]bool{}, f
			order = append(order, f.Key)
		}
		for _, is := range f.Issuers {
			byKey[f.Key][is] = true
		}
	}
	for _, k := range order {
		if len(byKey[k]) > 1 {
			return first[k], sortedNames(byKey[k]), true
		}
	}
	return TeamFamily{}, nil, false
}

// TeamFamilies returns the prefixes of the families of TeamFamilyList.
func (c *Config) TeamFamilies() []string {
	var out []string
	for _, f := range c.TeamFamilyList() {
		out = append(out, f.Prefix)
	}
	return out
}

// OverlappingFamilies reports two families of different derivations whose
// prefixes overlap (one starts with the other): a claim value could then
// produce a team of the other family.
func OverlappingFamilies(fams []TeamFamily) (TeamFamily, TeamFamily, bool) {
	for i, a := range fams {
		for _, b := range fams[i+1:] {
			if a.Key != b.Key && (strings.HasPrefix(a.Prefix, b.Prefix) || strings.HasPrefix(b.Prefix, a.Prefix)) {
				return a, b, true
			}
		}
	}
	return TeamFamily{}, TeamFamily{}, false
}

// InTeamFamily reports whether a team name could be derived by a family
// with one of the prefixes.
func InTeamFamily(prefixes []string, team string) bool {
	for _, p := range prefixes {
		if len(team) > len(p) && strings.HasPrefix(team, p) {
			return true
		}
	}
	return false
}

// validateTeamFamilies keeps derived teams apart from the fixed ones once
// the teams block exists: every family needs a prefix, and no declared or
// fixed team may carry the prefix of a family, so that a claim value can
// never produce the name of a declared team.
func (c *Config) validateTeamFamilies(add func(string, ...any)) {
	if !c.TeamsDeclared() {
		return
	}
	for i, b := range c.Bindings {
		if b.TeamFrom != nil && b.TeamFrom.Prefix == "" {
			add("bindings[%d].team_from.prefix: required once a teams block exists (a derived team must not take the name of a declared team)", i)
		}
	}
	for i, d := range c.Policy.Delegations {
		if fs := d.Allow.Teams.FromSubject; fs != nil && fs.Prefix == "" {
			add("policy.delegations[%d].allow.teams.from_subject.prefix: required once a teams block exists (a derived team must not take the name of a declared team)", i)
		}
	}
	for _, is := range c.AllIssuers() {
		if is.TeamClaim != "" && is.TeamClaimPrefix == "" {
			add("issuer %s: team_claim_prefix is required with team_claim once a teams block exists (the teams of a claim form their own family)", is.Name)
		}
	}
	if f, issuers, ok := MixedIssuerFamily(c.TeamFamilyList()); ok {
		add("%s: the family %s* derives teams from the claims of several issuers (%s): give each issuer its own prefix", f.At, f.Prefix, strings.Join(issuers, ", "))
	}
	if a, b, ok := OverlappingFamilies(c.TeamFamilyList()); ok {
		add("%s: prefix %q overlaps the prefix %q of %s: families of teams derived from claims must not overlap", a.At, a.Prefix, b.Prefix, b.At)
	}
	fams := c.TeamFamilies()
	check := func(at, team string) {
		if InTeamFamily(fams, team) {
			add("%s: team %q carries the prefix of a team derived from claims (team_from or from_subject): choose another name or prefix", at, team)
		}
	}
	for _, name := range sortedNames(c.Teams) {
		check("teams."+name, name)
	}
	for i, b := range c.Bindings {
		if b.Team != "" {
			check(fmt.Sprintf("bindings[%d].team", i), b.Team)
		}
	}
	for i, vk := range c.VirtualKeys {
		for _, t := range vk.Teams {
			check(fmt.Sprintf("virtual_keys[%d].teams", i), t)
		}
	}
	for i, d := range c.Policy.Delegations {
		for _, n := range d.Allow.Teams.Names {
			if !strings.Contains(n, "*") {
				check(fmt.Sprintf("policy.delegations[%d].allow.teams.names", i), n)
			}
		}
	}
}

func sortedNames[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// decodeKey accepts a 32-byte key encoded as hex or base64.
// DecodeKey decodes a 32-byte key given as hex or base64.
func DecodeKey(s string) ([]byte, error) { return decodeKey(s) }

func decodeKey(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("expected 32 bytes encoded as hex or base64")
}

var (
	guidRe        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	placeholderRe = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.:-]+)\s*\}\}`)
	// cliScopeRe keeps the scope safe to paste unquoted in shell snippets.
	cliScopeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~:/%-]*$`)
)

// Placeholders returns the claim names of a subject template.
func Placeholders(tmpl string) []string {
	var out []string
	for _, m := range placeholderRe.FindAllStringSubmatch(tmpl, -1) {
		out = append(out, m[1])
	}
	return out
}

// RenderSubject renders a subject template; every claim must be a non-empty string.
func RenderSubject(tmpl string, claims map[string]any) (string, error) {
	var missing string
	out := placeholderRe.ReplaceAllStringFunc(tmpl, func(m string) string {
		name := placeholderRe.FindStringSubmatch(m)[1]
		v, ok := claims[name].(string)
		if !ok || v == "" {
			missing = name
		}
		return v
	})
	if missing != "" {
		return "", fmt.Errorf("claim %q missing", missing)
	}
	return out, nil
}

// ValidateSubjectTemplate checks a template has placeholders and only
// literal characters that cannot be confused with claim values.
func ValidateSubjectTemplate(tmpl string) error {
	if len(Placeholders(tmpl)) == 0 {
		return errors.New("at least one {{claim}} placeholder is required")
	}
	rest := placeholderRe.ReplaceAllString(tmpl, "")
	if strings.ContainsAny(rest, "{}") || strings.ContainsAny(rest, " \t\n") {
		return errors.New("only {{claim}} placeholders and separators such as / or : are allowed")
	}
	return nil
}

// teamGlobRe is a team name glob of policy.delegations[].allow.teams.names.
var teamGlobRe = regexp.MustCompile(`^[a-z0-9*][a-z0-9._*-]{0,63}$`)

// validateDelegations checks policy.delegations: every limit stays inside
// policy.bounds and never reaches policy.* actions.
func validateDelegations(c *Config, issuers map[string]bool) []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if len(c.Policy.Delegations) > 0 && !c.Policy.Editable {
		add("policy.delegations: requires policy.editable (delegated objects live in the managed layer)")
	}
	matcher := func(at string, m Subject) {
		if !issuers[m.Issuer] {
			add("%s.issuer: unknown issuer %q", at, m.Issuer)
		}
		if len(m.Claims) == 0 {
			add("%s.claims: at least one claim is required", at)
		}
		for name, pats := range m.Claims {
			if len(pats) == 0 {
				add("%s.claims.%s: at least one pattern is required", at, name)
			}
			for _, p := range pats {
				if p == "" || p == "*" {
					add("%s.claims.%s: pattern %q matches anyone", at, name, p)
				}
			}
		}
	}
	seen := map[string]bool{}
	for i, d := range c.Policy.Delegations {
		at := fmt.Sprintf("policy.delegations[%d]", i)
		if !nameRe.MatchString(d.Name) {
			add("%s.name: %q must be a lowercase identifier", at, d.Name)
		}
		if seen[d.Name] {
			add("%s.name: %q duplicated", at, d.Name)
		}
		seen[d.Name] = true
		if len(d.Subjects) == 0 {
			add("%s.subjects: at least one subject is required", at)
		}
		for j, m := range d.Subjects {
			matcher(fmt.Sprintf("%s.subjects[%d]", at, j), m)
		}
		al := d.Allow
		if len(al.Zones) == 0 {
			add("%s.allow.zones: at least one zone glob is required (folder rules stay within it)", at)
		}
		for _, f := range al.Folders {
			if err := glob.ValidFolderPattern(f); err != nil {
				add("%s.allow.folders: %q: %v", at, f, err)
			} else if !glob.FolderCovered(c.Policy.Bounds.Folders, f) {
				add("%s.allow.folders: %q is outside policy.bounds.folders", at, f)
			}
		}
		for _, z := range al.Zones {
			if !glob.Covered(c.Policy.Bounds.Zones, strings.ToLower(z)) {
				add("%s.allow.zones: %q is outside policy.bounds.zones", at, z)
			}
		}
		if len(al.Actions) == 0 {
			add("%s.allow.actions: at least one action is required", at)
		}
		for _, a := range al.Actions {
			switch {
			case strings.HasPrefix(a, "policy."):
				add("%s.allow.actions: %q can only be granted by the base policy", at, a)
			case !knownActions[a]:
				add("%s.allow.actions: unknown action %q", at, a)
			case !containsString(c.Policy.Bounds.Actions, a):
				add("%s.allow.actions: %q is outside policy.bounds.actions", at, a)
			}
		}
		if al.Records != nil && len(al.Records.Hosts) == 0 && len(al.Records.Types) == 0 {
			add("%s.allow.records: hosts or types required when records is set", at)
		}
		if len(al.BindingSubjects) == 0 {
			add("%s.allow.binding_subjects: at least one matcher is required", at)
		}
		for j, m := range al.BindingSubjects {
			matcher(fmt.Sprintf("%s.allow.binding_subjects[%d]", at, j), m)
		}
		if al.Teams.FromSubject == nil && len(al.Teams.Names) == 0 {
			add("%s.allow.teams: from_subject or names is required", at)
		}
		if t := al.Teams.FromSubject; t != nil {
			if err := ValidateTeamFrom(t.Claim, t.Regex, t.Prefix); err != nil {
				add("%s.allow.teams.from_subject: %v", at, err)
			}
		}
		for _, n := range al.Teams.Names {
			if !teamGlobRe.MatchString(n) || n == "*" {
				add("%s.allow.teams.names: %q must be a lowercase team name or glob (not \"*\" alone)", at, n)
			}
		}
		for _, r := range al.Roles {
			if !nameRe.MatchString(r) {
				add("%s.allow.roles: %q must be a lowercase identifier", at, r)
			}
		}
		for _, g := range al.Groups {
			if !nameRe.MatchString(g) {
				add("%s.allow.groups: %q must be a lowercase identifier", at, g)
			}
		}
		if al.MaxObjects < 1 || al.MaxObjects > 1000 {
			add("%s.allow.max_objects: must be between 1 and 1000", at)
		}
	}
	return errs
}

func containsString(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// teamPrefixRe is what may precede a derived team name: the start of a
// lowercase identifier.
var teamPrefixRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// ValidateTeamFrom checks a team derivation: a claim name, an anchored RE2
// expression with exactly one capture group and an optional prefix.
func ValidateTeamFrom(claim, expr, prefix string) error {
	if strings.TrimSpace(claim) == "" {
		return errors.New("claim is required")
	}
	if !strings.HasPrefix(expr, "^") || !strings.HasSuffix(expr, "$") {
		return errors.New("regex must be anchored with ^ and $")
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return fmt.Errorf("regex: %v", err)
	}
	if re.NumSubexp() != 1 {
		return fmt.Errorf("regex must have exactly one capture group, found %d (use (?:...) for the others)", re.NumSubexp())
	}
	if prefix != "" && !teamPrefixRe.MatchString(prefix) {
		return fmt.Errorf("prefix %q must be up to 32 characters [a-z0-9._-], starting with a letter or digit", prefix)
	}
	return nil
}

// MatchIDs returns the client ids of a delegated client (client_ids, azp
// and appid), lowercase, without duplicates.
func (c DelegatedClient) MatchIDs() []string {
	var out []string
	for _, l := range []StringList{c.ClientIDs, c.AZP, c.AppID} {
		for _, v := range l {
			v = strings.ToLower(strings.TrimSpace(v))
			if v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	return out
}

// validateDelegatedClients checks the delegated clients of an issuer.
func validateDelegatedClients(at string, is Issuer) []string {
	var errs []string
	add := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }
	if is.Self && (len(is.DelegatedClients) > 0 || is.RequireKnownClient) {
		add("%s.delegated_clients: not for the gate issuer (self: true)", at)
		return errs
	}
	if is.RequireKnownClient && len(is.DelegatedClients) == 0 {
		add("%s.require_known_client: needs delegated_clients", at)
	}
	ids := map[string]bool{}
	seen := map[string]string{}
	for i, c := range is.DelegatedClients {
		ca := fmt.Sprintf("%s.delegated_clients[%d]", at, i)
		if !nameRe.MatchString(c.ID) {
			add("%s.id: %q must be a lowercase identifier", ca, c.ID)
		}
		if ids[c.ID] {
			add("%s.id: %q duplicated", ca, c.ID)
		}
		ids[c.ID] = true
		if len(c.Name) > 128 {
			add("%s.name: up to 128 characters", ca)
		}
		matchIDs := c.MatchIDs()
		if len(matchIDs) == 0 {
			add("%s: client_ids is required (or its aliases azp, appid)", ca)
		}
		for _, v := range append(append(append([]string{}, c.ClientIDs...), c.AZP...), c.AppID...) {
			if strings.TrimSpace(v) == "" || v != strings.TrimSpace(v) || strings.ContainsAny(v, "*?") {
				add("%s.client_ids: %q must be an exact client id", ca, v)
			}
		}
		for _, v := range matchIDs {
			if other, ok := seen[v]; ok && other != c.ID {
				add("%s.client_ids: %q already matches client %s", ca, v, other)
			}
			seen[v] = c.ID
		}
		if len(c.Scopes) == 0 {
			add("%s.scopes: at least one scope is required (%s)", ca, strings.Join(scope.All, ", "))
		}
		for _, sc := range c.Scopes {
			if !scope.Valid(sc) {
				add("%s.scopes: unknown scope %q (%s)", ca, sc, strings.Join(scope.All, ", "))
			}
		}
		for _, z := range c.Zones {
			if z == "" || z != strings.ToLower(z) || strings.HasSuffix(z, ".") || strings.Contains(z, "?") {
				add("%s.zones: %q must be a lowercase zone glob without trailing dot (* wildcards only)", ca, z)
			}
		}
		for _, sf := range c.Surfaces {
			if !scope.ValidSurface(sf) {
				add("%s.surfaces: unknown surface %q (%s)", ca, sf, strings.Join(scope.Surfaces, ", "))
			}
		}
	}
	return errs
}

// validateEntra enforces fixed-tenant Entra ID issuers and audiences.
func validateEntra(is Issuer) error {
	u, err := url.Parse(is.Issuer)
	if err != nil {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "login.microsoftonline.com":
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) != 2 || parts[1] != "v2.0" || !guidRe.MatchString(strings.ToLower(parts[0])) {
			return fmt.Errorf("Entra issuer must be https://login.microsoftonline.com/<tenant-id>/v2.0 (tenant GUID; common, organizations and consumers are refused), got %q", is.Issuer)
		}
	case "sts.windows.net":
		if _, ok := entraV1Tenant(is.Issuer); !ok {
			return fmt.Errorf("Entra v1 issuer must be https://sts.windows.net/<tenant-id>/, got %q", is.Issuer)
		}
	default:
		return nil
	}
	for _, a := range is.Audiences {
		if !guidRe.MatchString(strings.ToLower(a)) && !strings.HasPrefix(a, "api://") {
			return fmt.Errorf("Entra audience %q must be the application id (GUID) or an api:// URI", a)
		}
	}
	return nil
}

// EntraV2Tenant returns the tenant of an Entra ID v2 issuer
// (https://login.microsoftonline.com/<tenant-id>/v2.0).
func EntraV2Tenant(issuer string) (string, bool) {
	u, err := url.Parse(issuer)
	if err != nil || strings.ToLower(u.Hostname()) != "login.microsoftonline.com" || u.Scheme != "https" {
		return "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 || parts[1] != "v2.0" || !guidRe.MatchString(strings.ToLower(parts[0])) {
		return "", false
	}
	return strings.ToLower(parts[0]), true
}

// EntraTenant returns the tenant of an Entra ID issuer, v1 or v2.
func EntraTenant(issuer string) (string, bool) {
	if tid, ok := EntraV2Tenant(issuer); ok {
		return tid, true
	}
	return entraV1Tenant(issuer)
}

func entraV1Tenant(issuer string) (string, bool) {
	u, err := url.Parse(issuer)
	if err != nil || strings.ToLower(u.Hostname()) != "sts.windows.net" || u.Scheme != "https" {
		return "", false
	}
	tid := strings.ToLower(strings.Trim(u.Path, "/"))
	if !guidRe.MatchString(tid) || !strings.HasSuffix(u.Path, "/") {
		return "", false
	}
	return tid, true
}

// SingleReplicaStore reports whether the store only supports one gate
// replica (in-process locks and state).
func (c *Config) SingleReplicaStore() bool {
	return c.Store.Type == "memory" || c.Store.Type == "sqlite"
}

// RoleNames returns sorted role names.
func (c *Config) RoleNames() []string {
	out := make([]string, 0, len(c.Roles))
	for n := range c.Roles {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ValidFQDN reports whether s is a lowercase domain name with at least two labels.
func ValidFQDN(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !fqdnLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func normalizeListen(a string) string {
	if strings.HasPrefix(a, ":") {
		return "0.0.0.0" + a
	}
	return a
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

var (
	envNameRe   = regexp.MustCompile(`[^A-Z0-9]+`)
	hostedZone  = regexp.MustCompile(`^(/hostedzone/)?[A-Z0-9]{1,32}$`)
	roleARNRe   = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	awsRegionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	uuidRe      = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	// azureGroupRe: letters, digits, "_", "-", ".", "(" and ")", not ending with a dot.
	azureGroupRe = regexp.MustCompile(`^[\w().-]{0,89}[\w()-]$`)
)

// envName is the environment variable fragment of a provider id.
func envName(id string) string {
	return strings.Trim(envNameRe.ReplaceAllString(strings.ToUpper(id), "_"), "_")
}

// folderWarnings reports the folder selectors that cannot match: without a
// EuroDNS provider, or outside the zones.folders filters of every EuroDNS
// provider when they all have one.
func (c *Config) folderWarnings() []string {
	type sel struct{ at, pattern string }
	var sels []sel
	for _, name := range sortedNames(c.Roles) {
		for i, r := range c.Roles[name].Rules {
			for _, f := range r.Folders {
				sels = append(sels, sel{fmt.Sprintf("roles.%s.rules[%d].folders", name, i), f})
			}
		}
	}
	for _, f := range c.Policy.Bounds.Folders {
		sels = append(sels, sel{"policy.bounds.folders", f})
	}
	for i, d := range c.Policy.Delegations {
		for _, f := range d.Allow.Folders {
			sels = append(sels, sel{fmt.Sprintf("policy.delegations[%d].allow.folders", i), f})
		}
	}
	if len(sels) == 0 {
		return nil
	}
	var filters [][]string
	for _, p := range c.Providers {
		if p.Kind == KindEuroDNS {
			filters = append(filters, p.Zones.Folders)
		}
	}
	var out []string
	if len(filters) == 0 {
		return append(out, fmt.Sprintf("%s: no EuroDNS provider, folder selectors never match a zone", sels[0].at))
	}
	for _, s := range sels {
		reachable := false
		for _, f := range filters {
			reachable = reachable || len(f) == 0 || foldersMayIntersect(f, s.pattern)
		}
		if !reachable {
			out = append(out, fmt.Sprintf("%s: %q is outside the zones.folders of every EuroDNS provider, it may never match a zone", s.at, s.pattern))
		}
	}
	return out
}

// foldersMayIntersect reports whether a folder pattern may match a folder
// one of the filter patterns matches.
func foldersMayIntersect(filters []string, p string) bool {
	for _, f := range filters {
		if glob.FolderCovered([]string{f}, p) || glob.FolderCovered([]string{p}, f) || glob.MatchFolder(f, p) || glob.MatchFolder(p, f) {
			return true
		}
	}
	return false
}

// ProvidersFor returns the ids of the providers whose zone filter selects
// zone.
func (c *Config) ProvidersFor(zone string) []string {
	var out []string
	for _, p := range c.Providers {
		if p.Matches(zone) {
			out = append(out, p.ID)
		}
	}
	return out
}

func (c *Config) validatePropagation(add func(string, ...any)) {
	p := c.Propagation
	if p.QueryTimeout.D() < 100*time.Millisecond || p.QueryTimeout.D() > 10*time.Second {
		add("propagation.query_timeout: must be between 100ms and 10s")
	}
	if p.Timeout.D() < p.QueryTimeout.D() || p.Timeout.D() > 5*time.Second {
		add("propagation.timeout: must be between propagation.query_timeout and 5s")
	}
	if p.MaxInFlight < 1 || p.MaxInFlight > 64 {
		add("propagation.max_in_flight: must be between 1 and 64")
	}
	if p.Concurrency < 1 || p.Concurrency > 64 {
		add("propagation.concurrency: must be between 1 and 64")
	}
	if p.CacheTTL.D() < time.Second || p.CacheTTL.D() > 5*time.Minute {
		add("propagation.cache_ttl: must be between 1s and 5m")
	}
	if p.RequestsPerMinute < 1 || p.RequestsPerMinute > 600 {
		add("propagation.requests_per_minute: must be between 1 and 600")
	}
	if len(p.Resolvers) > 64 {
		add("propagation.resolvers: at most 64")
	}
	names := map[string]bool{}
	for i, r := range p.Resolvers {
		at := fmt.Sprintf("propagation.resolvers[%d]", i)
		if strings.TrimSpace(r.Name) == "" {
			add("%s.name: required", at)
		} else if names[r.Name] {
			add("%s.name: %q is used twice", at, r.Name)
		}
		names[r.Name] = true
		addr, err := netip.ParseAddr(r.Address)
		if err != nil {
			ap, err := netip.ParseAddrPort(r.Address)
			if err != nil || ap.Port() == 0 {
				add("%s.address: an IP address with an optional port is required, not a host name", at)
				continue
			}
			addr = ap.Addr()
		}
		if !p.AllowPrivateResolvers && !propagation.PublicAddr(addr) {
			add("%s.address: %s is not a public address (propagation.allow_private_resolvers)", at, addr)
		}
	}
}

func (c *Config) validateProviders(add func(string, ...any)) {
	if len(c.Providers) == 0 {
		add("providers: at least one provider is required")
	}
	ids := map[string]bool{}
	pinned := map[string]string{}
	for i, p := range c.Providers {
		at := fmt.Sprintf("providers[%d]", i)
		if !nameRe.MatchString(p.ID) {
			add("%s.id: %q must be a lowercase identifier", at, p.ID)
		}
		if ids[p.ID] {
			add("%s.id: %q duplicated", at, p.ID)
		}
		ids[p.ID] = true
		for _, l := range []struct {
			name  string
			globs []string
		}{{"include", p.Zones.Include}, {"exclude", p.Zones.Exclude}} {
			for _, g := range l.globs {
				if g == "" || strings.ContainsAny(g, " ?/") {
					add("%s.zones.%s: %q: zone glob with * wildcards expected", at, l.name, g)
				}
			}
		}
		for _, f := range p.Zones.Folders {
			if err := glob.ValidFolderPattern(f); err != nil {
				add("%s.zones.folders: %q: %v", at, f, err)
			}
		}
		if len(p.Zones.Folders) > 0 && p.Kind != KindEuroDNS {
			add("%s.zones.folders: only EuroDNS accounts have folders", at)
		}
		if p.Zones.FolderExpiry < 2 || p.Zones.FolderExpiry > 100 {
			add("%s.zones.folder_expiry: must be between 2 and 100 refresh periods (with 1, folder rules would close at every listing)", at)
		}
		if p.Zones.Refresh.D() < 5*time.Minute {
			add("%s.zones.refresh: must be >= 5m (provider rate limits)", at)
		}
		for _, b := range []struct {
			kind string
			set  bool
		}{
			{KindEuroDNS, p.EuroDNS != nil}, {KindRoute53, p.Route53 != nil}, {KindOVH, p.OVH != nil},
			{KindScaleway, p.Scaleway != nil}, {KindInfomaniak, p.Infomaniak != nil}, {KindAzure, p.Azure != nil},
		} {
			if b.set && b.kind != p.Kind && slices.Contains(Kinds, p.Kind) {
				add("%s.%s: not allowed for kind %s", at, b.kind, p.Kind)
			}
		}
		switch p.Kind {
		case KindEuroDNS:
			if p.EuroDNS == nil {
				add("%s.eurodns: required for kind eurodns", at)
				continue
			}
			validateEuroDNS(at+".eurodns", p.ID, p.EuroDNS, add)
		case KindRoute53:
			if p.Route53 == nil {
				add("%s.route53: required for kind route53", at)
				continue
			}
			validateRoute53(at+".route53", p, add)
			for z := range p.Route53.HostedZones {
				if other, dup := pinned[z]; dup {
					add("%s.route53.hosted_zones: %q is also pinned by provider %s", at, z, other)
				}
				pinned[z] = p.ID
			}
		case KindOVH:
			validateOVH(at+".ovh", p, add)
		case KindScaleway:
			if p.Scaleway == nil || p.Scaleway.SecretKey == "" {
				env := "SCALEWAY_" + envName(p.ID)
				add("%s.scaleway: secret key missing (%s_SECRET_KEY, SCALEWAY_SECRET_KEY or SCW_SECRET_KEY, or their _FILE variants)", at, env)
			}
			if s := p.Scaleway; s != nil {
				for name, v := range map[string]string{"project_id": s.ProjectID, "organization_id": s.OrganizationID} {
					if v != "" && !uuidRe.MatchString(v) {
						add("%s.scaleway.%s: %q is not a UUID", at, name, v)
					}
				}
				validRetries(at+".scaleway", s.MaxRetries, add)
			}
		case KindInfomaniak:
			if p.Infomaniak == nil || p.Infomaniak.Token == "" {
				add("%s.infomaniak: API token missing (INFOMANIAK_%s_TOKEN or INFOMANIAK_TOKEN, or their _FILE variants)", at, envName(p.ID))
			}
			if k := p.Infomaniak; k != nil {
				for _, z := range k.Zones {
					if !ValidFQDN(z) {
						add("%s.infomaniak.zones: %q is not a valid domain name", at, z)
					} else if !p.Matches(z) {
						add("%s.infomaniak.zones: %q is excluded by the zones filter of the provider", at, z)
					}
				}
				if k.Rate.Every.D() < 0 {
					add("%s.infomaniak.rate.every: must be >= 0", at)
				}
				validRetries(at+".infomaniak", k.MaxRetries, add)
			}
		case KindAzure:
			validateAzure(at+".azure", p, add)
		default:
			add("%s.kind: %q (expected %s)", at, p.Kind, strings.Join(Kinds, ", "))
		}
	}
}

func validRetries(at string, n *int, add func(string, ...any)) {
	if n != nil && *n < 0 {
		add("%s.max_retries: must be >= 0", at)
	}
}

var ovhEndpoints = []string{"ovh-ca", "ovh-eu", "ovh-us"}

func validateOVH(at string, p Provider, add func(string, ...any)) {
	o := p.OVH
	if o == nil {
		o = &OVHConfig{}
	}
	env := "OVH_" + envName(p.ID)
	if o.Endpoint != "" && !slices.Contains(ovhEndpoints, o.Endpoint) {
		add("%s.endpoint: %q (expected %s)", at, o.Endpoint, strings.Join(ovhEndpoints, ", "))
	}
	app := o.ApplicationKey != "" || o.ApplicationSecret != "" || o.ConsumerKey != ""
	oauth := o.ClientID != "" || o.ClientSecret != ""
	switch {
	case app && oauth:
		add("%s: an application (application key, secret, consumer key) and a service account (client id, secret) are both configured, keep one", at)
	case app && (o.ApplicationKey == "" || o.ApplicationSecret == "" || o.ConsumerKey == ""):
		add("%s: application credentials incomplete (%s.application_key or %s_APPLICATION_KEY, %s_APPLICATION_SECRET, %s_CONSUMER_KEY)", at, at, env, env, env)
	case oauth && (o.ClientID == "" || o.ClientSecret == ""):
		add("%s: service account incomplete (%s.client_id or %s_CLIENT_ID, %s_CLIENT_SECRET)", at, at, env, env)
	case !app && !oauth:
		add("%s: credentials missing (%s_APPLICATION_KEY, %s_APPLICATION_SECRET and %s_CONSUMER_KEY, or %s_CLIENT_ID and %s_CLIENT_SECRET; also without _%s and as _FILE)", at, env, env, env, env, env, envName(p.ID))
	}
	validRetries(at, o.MaxRetries, add)
}

func validateAzure(at string, p Provider, add func(string, ...any)) {
	a := p.Azure
	if a == nil {
		a = &AzureConfig{}
	}
	if !uuidRe.MatchString(a.SubscriptionID) {
		add("%s.subscription_id: %q is not a subscription id (or AZURE_SUBSCRIPTION_ID)", at, a.SubscriptionID)
	}
	if a.ResourceGroup != "" && !azureGroupRe.MatchString(a.ResourceGroup) {
		add("%s.resource_group: %q is not a resource group name", at, a.ResourceGroup)
	}
	switch {
	case a.ClientSecret != "" || a.FederatedTokenFile != "":
		if a.ManagedIdentity {
			add("%s.managed_identity: not allowed with a client secret or a federated token file", at)
		}
		if a.TenantID == "" || a.ClientID == "" {
			add("%s: tenant_id and client_id are required with a client secret or a federated token file (or AZURE_TENANT_ID, AZURE_CLIENT_ID)", at)
		}
	case !a.ManagedIdentity:
		add("%s: identity missing (AZURE_%s_CLIENT_SECRET or AZURE_CLIENT_SECRET, %s.federated_token_file or AZURE_FEDERATED_TOKEN_FILE, or %s.managed_identity)", at, envName(p.ID), at, at)
	}
	validRetries(at, a.MaxRetries, add)
}

func validateEuroDNS(at, id string, e *EuroDNSConfig, add func(string, ...any)) {
	if u, err := url.Parse(e.BaseURL); err != nil || u.Scheme == "" || u.Host == "" {
		add("%s.base_url: invalid URL %q", at, e.BaseURL)
	} else if u.Scheme != "https" && !isLoopback(u.Hostname()) {
		add("%s.base_url: https required", at)
	}
	env := "EURODNS_" + envName(id)
	if e.AppID == "" {
		add("%s: app id missing (%s.app_id, %s_APP_ID or EURODNS_APP_ID, or their _FILE variants)", at, at, env)
	}
	if e.APIKey == "" {
		add("%s: api key missing (%s_API_KEY or EURODNS_API_KEY, or their _FILE variants)", at, env)
	}
	if e.Rate.Every.D() < 0 || e.Rate.Burst < 1 {
		add("%s.rate: every must be >= 0 and burst >= 1", at)
	}
	if *e.MaxRetries < 0 {
		add("%s.max_retries: must be >= 0", at)
	}
}

func validateRoute53(at string, p Provider, add func(string, ...any)) {
	r := p.Route53
	if r.Region != "" && !awsRegionRe.MatchString(r.Region) {
		add("%s.region: %q is not an AWS region", at, r.Region)
	}
	if r.AssumeRoleARN != "" && !roleARNRe.MatchString(r.AssumeRoleARN) {
		add("%s.assume_role_arn: %q is not an IAM role ARN", at, r.AssumeRoleARN)
	}
	if r.ExternalID != "" && r.AssumeRoleARN == "" {
		add("%s.external_id: requires assume_role_arn", at)
	}
	for z, id := range r.HostedZones {
		if !ValidFQDN(z) {
			add("%s.hosted_zones: %q is not a valid domain name", at, z)
		}
		if !hostedZone.MatchString(id) {
			add("%s.hosted_zones[%s]: %q is not a hosted zone id", at, z, id)
		}
		if !p.Matches(z) {
			add("%s.hosted_zones: %q is excluded by the zones filter of the provider", at, z)
		}
	}
}
