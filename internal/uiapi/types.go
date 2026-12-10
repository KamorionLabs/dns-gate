// Package uiapi defines the read-only JSON API consumed by the web UI
// (and usable with bearer tokens). All routes are under /api/v1 and require
// the ui.read action; they never call a provider synchronously except to fill
// an empty inventory cache.
//
//	GET /api/v1/me                         -> Me
//	GET /api/v1/connect                    -> Connect
//	GET /api/v1/connect/claude-desktop.mcpb -> Claude Desktop extension (zip)
//	GET /api/v1/zones                      -> []ZoneSummary
//	GET /api/v1/zones/{zone}/rrsets        -> ZoneInventory
//	GET /api/v1/audit?zone=&host=&type=&subject=&category=&decision=&since=&until=&limit=&cursor=
//	                                       -> AuditPage
//	POST /api/v1/tokens                    -> gate token of the UI session
//	GET /api/v1/teams                      -> TeamList
//	GET /api/v1/teams/{team}               -> TeamDetail
package uiapi

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/KamorionLabs/dns-gate/internal/dns"
)

// Me describes the logged-in user.
type Me struct {
	Subject  string `json:"subject"`  // issuer:id
	Name     string `json:"name"`     // display name
	Category string `json:"category"` // human | pipeline | key
	// Email is the address the issuer of the caller vouches for, omitted
	// when none (never derived from the name or the subject).
	Email       string       `json:"email,omitempty"`
	Roles       []string     `json:"roles"`
	Teams       []string     `json:"teams"`
	Groups      []string     `json:"groups"`
	Permissions []Permission `json:"permissions"`
	// DefaultTeam is the team the caller writes for unless it names
	// another of its teams (X-DNS-Gate-Team header, team field).
	DefaultTeam string `json:"default_team,omitempty"`
	// Client is the delegated client the caller acts through; Scopes cap
	// its rights, and Permissions are then clipped to them.
	Client *MeClient `json:"client,omitempty"`
	Scopes []string  `json:"scopes,omitempty"`
	// UI is how this instance presents the console (ui.locale, ui.theme,
	// ui.instance_name of the configuration).
	UI MeUI `json:"ui"`
}

// MeUI carries the console settings of the instance.
type MeUI struct {
	Locale       string `json:"locale"`
	Theme        string `json:"theme"`
	InstanceName string `json:"instance_name,omitempty"`
}

// MeClient is the delegated client of the caller.
type MeClient struct {
	ID       string   `json:"id"`
	Name     string   `json:"name,omitempty"`
	Zones    []string `json:"zones"`
	Surfaces []string `json:"surfaces"`
}

// Permission is one effective rule of a role of the subject (base and
// managed layers merged, managed rules clipped to the bounds).
type Permission struct {
	Role    string   `json:"role"`
	Zones   []string `json:"zones"`
	Folders []string `json:"folders,omitempty"`
	// FolderZones, when set, are the zone globs a zone selected through
	// Folders must also match (policy.bounds.zones of a managed rule, the
	// allow.zones of a delegated one).
	FolderZones []string `json:"folder_zones,omitempty"`
	Actions     []string `json:"actions"`
	Hosts       []string `json:"hosts"` // empty: the whole zone
	Types       []string `json:"types"` // empty: any type
}

// Connect is what a client needs to reach the gate (Connect page).
type Connect struct {
	BaseURL  string         `json:"base_url"`
	MCP      ConnectMCP     `json:"mcp"`
	Issuer   *ConnectIssuer `json:"issuer,omitempty"` // UI login issuer, absent without UI
	ClientID string         `json:"client_id,omitempty"`
	CLIScope string         `json:"cli_scope,omitempty"` // scope a CLI requests for a gate token
	// ClaudeDesktopExtensionURL downloads the Claude Desktop extension of the
	// gate; empty without MCP or UI login.
	ClaudeDesktopExtensionURL string `json:"claude_desktop_extension_url"`
	// TokensURL issues gate tokens to the UI session (POST, CSRF); empty
	// without a gate issuer.
	TokensURL string `json:"tokens_url,omitempty"`
}

// ConnectMCP describes the MCP endpoint.
type ConnectMCP struct {
	Enabled     bool   `json:"enabled"`
	URL         string `json:"url"`
	AllowWrites bool   `json:"allow_writes"`
}

// ConnectIssuer describes the OIDC issuer humans sign in with.
type ConnectIssuer struct {
	URL      string `json:"url"`
	Kind     string `json:"kind"`                // entra | oidc | saml (URL: the gate issuer, if any)
	TenantID string `json:"tenant_id,omitempty"` // Entra only
}

// ZoneSummary is one zone: managed, or discovered in a provider account
// and not managed (Unmanaged, read-only). The counts are nil while they are
// unknown: an unmanaged zone is counted once its content has been read.
type ZoneSummary struct {
	Zone     string `json:"zone"`
	Provider string `json:"provider"`
	// Folder is the provider folder of the zone (EuroDNS, "/" at the
	// root), "" when the provider has no folders or the zone is not listed.
	Folder    string `json:"folder,omitempty"`
	Unmanaged bool   `json:"unmanaged,omitempty"`
	// NoZone: the domain is in the provider account but the provider holds
	// no DNS zone for it (a EuroDNS domain registered only, parked or
	// served elsewhere). Known once a read of the zone was refused.
	NoZone       bool       `json:"no_zone,omitempty"`
	RRsets       *int       `json:"rrsets,omitempty"`  // total upstream RRsets
	Managed      *int       `json:"managed,omitempty"` // owned by the gate (active)
	Tainted      *int       `json:"tainted,omitempty"`
	Pending      *int       `json:"pending,omitempty"`
	Foreign      *int       `json:"foreign,omitempty"`
	LastSyncedAt *time.Time `json:"last_synced_at,omitempty"` // last upstream read
	LastWriteAt  *time.Time `json:"last_write_at,omitempty"`  // latest successful gate write, from the journal
}

// Count is a known count of a ZoneSummary.
func Count(n int) *int { return &n }

// Counted reports whether the counts of the zone are known.
func (z ZoneSummary) Counted() bool { return z.RRsets != nil }

// RRset statuses.
const (
	StatusManaged = "managed"
	StatusTainted = "tainted"
	StatusPending = "pending"
	StatusForeign = "foreign" // exists upstream, not owned: read-only for the gate
	StatusMissing = "missing" // owned but gone upstream (drift)
)

// RRset is one RRset with its ownership.
type RRset struct {
	Host   string     `json:"host"`
	Type   string     `json:"type"`
	TTL    int        `json:"ttl"`
	Values []string   `json:"values"`
	Alias  *dns.Alias `json:"alias,omitempty"`
	// Forward is the URL forward of the host (type URLFWD), with no values.
	Forward       *dns.Forward `json:"forward,omitempty"`
	ReadOnly      string       `json:"read_only,omitempty"`
	Hash          string       `json:"hash"`
	Status        string       `json:"status"`
	Protected     bool         `json:"protected"`
	Owner         string       `json:"owner,omitempty"` // team
	CreatedBy     *Actor       `json:"created_by,omitempty"`
	CreatedAt     *time.Time   `json:"created_at,omitempty"`
	UpdatedBy     *Actor       `json:"updated_by,omitempty"`
	UpdatedAt     *time.Time   `json:"updated_at,omitempty"`
	Adopted       bool         `json:"adopted"`
	ExpiresAt     *time.Time   `json:"expires_at,omitempty"`
	LastRequestID string       `json:"last_request_id,omitempty"`
}

// Actor is who did something.
type Actor struct {
	Subject  string `json:"subject"`  // issuer:id
	Name     string `json:"name"`     // display (pipeline name, user email, key id)
	Category string `json:"category"` // human | pipeline | key
}

// ZoneInventory is the RRsets of a zone.
type ZoneInventory struct {
	Zone         string     `json:"zone"`
	Provider     string     `json:"provider,omitempty"`  // id of the provider serving the zone
	Unmanaged    bool       `json:"unmanaged,omitempty"` // discovered, not managed: read-only, no adoption
	LastSyncedAt *time.Time `json:"last_synced_at,omitempty"`
	RRsets       []RRset    `json:"rrsets"`
	// Tombstones are the RRsets of a managed zone deleted recently through
	// the gate and still reserved for their team.
	Tombstones []Tombstone `json:"tombstones,omitempty"`
	// Folder is the provider folder of the zone (EuroDNS, "/" at the root).
	Folder string `json:"folder,omitempty"`
}

// Tombstone reserves a deleted RRset for its team until ExpiresAt: only
// that team may create or adopt it again; others ask for a transfer.
type Tombstone struct {
	Host      string    `json:"host"`
	Type      string    `json:"type"`
	Team      string    `json:"team"`
	DeletedBy *Actor    `json:"deleted_by,omitempty"`
	DeletedAt time.Time `json:"deleted_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AuditEntry is one audit event as shown in the UI.
type AuditEntry struct {
	EventID    string    `json:"event_id,omitempty"`
	Time       time.Time `json:"time"`
	RequestID  string    `json:"request_id"`
	Actor      Actor     `json:"actor"`
	AuthMethod string    `json:"auth_method,omitempty"`
	// Client is the delegated client the actor acted through.
	Client     *AuditClient `json:"client,omitempty"`
	SourceIP   string       `json:"source_ip,omitempty"`
	UserAgent  string       `json:"user_agent,omitempty"`
	Teams      []string     `json:"teams,omitempty"`
	Action     string       `json:"action"`
	Zone       string       `json:"zone,omitempty"`
	Decision   string       `json:"decision"` // allow | deny | error
	Reason     string       `json:"reason,omitempty"`
	Changes    []Change     `json:"changes,omitempty"`
	Provider   string       `json:"provider,omitempty"` // id of the provider of the zone
	SnapshotID SnapshotID   `json:"snapshot_id,omitempty"`
}

// AuditClient is the delegated client of an audit event.
type AuditClient struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// SnapshotID is the provider snapshot taken before a write (EuroDNS). It
// is written as a JSON string and read from a string or, for events
// recorded before the provider-neutral model, a number.
type SnapshotID string

// UnmarshalJSON accepts a string, a number or null.
func (s *SnapshotID) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch x := v.(type) {
	case nil:
		*s = ""
	case string:
		*s = SnapshotID(x)
	case float64:
		*s = SnapshotID(strings.TrimSpace(string(b)))
	default:
		return fmt.Errorf("snapshot id: unexpected JSON %s", b)
	}
	return nil
}

// Change is one RRset change in an audit entry.
type Change struct {
	Op         string       `json:"op"` // create | update | delete | adopt | taint | expire | transfer
	Host       string       `json:"host"`
	Type       string       `json:"type"`
	OldTTL     int          `json:"old_ttl,omitempty"`
	OldValues  []string     `json:"old_values,omitempty"`
	OldAlias   *dns.Alias   `json:"old_alias,omitempty"`
	OldForward *dns.Forward `json:"old_forward,omitempty"`
	NewTTL     int          `json:"new_ttl,omitempty"`
	NewValues  []string     `json:"new_values,omitempty"`
	NewAlias   *dns.Alias   `json:"new_alias,omitempty"`
	NewForward *dns.Forward `json:"new_forward,omitempty"`
	// NewHash is the content hash of the RRset after an applied create or
	// update (apply results only): the expect of a propagation check.
	NewHash string `json:"new_hash,omitempty"`
}

// AuditPage is a page of audit entries, newest first.
type AuditPage struct {
	Entries    []AuditEntry `json:"entries"`
	NextCursor string       `json:"next_cursor,omitempty"`
}
