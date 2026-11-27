// Package config defines and validates the version-1 portable policy.
package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/draste528/clause/internal/strictjson"
	_ "time/tzdata"
)

const MaxBytes = 256 << 10

type Config struct {
	SchemaVersion int        `json:"schema_version" required:"true"`
	ManagedApps   []App      `json:"managed_apps" required:"true"`
	Conditions    Conditions `json:"conditions" required:"true"`
}

type App struct {
	Label     string     `json:"label"`
	Platform  string     `json:"platform" required:"true"`
	SigningID string     `json:"signing_id" required:"true"`
	TeamID    string     `json:"team_id" required:"true"`
	Helpers   []Identity `json:"helpers"`
}

type Identity struct {
	SigningID string `json:"signing_id" required:"true"`
	TeamID    string `json:"team_id" required:"true"`
}

var (
	signingID = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)
	teamID    = regexp.MustCompile(`^[A-Z0-9]{10,16}$`)
	zoneID    = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$`)
)

func (id Identity) Valid() bool {
	return len(id.SigningID) <= 255 && signingID.MatchString(id.SigningID) && teamID.MatchString(id.TeamID)
}

type Conditions struct {
	VPN      VPN      `json:"vpn"`
	PublicIP PublicIP `json:"public_ip"`
	TimeZone TimeZone `json:"time_zone"`
}

type VPN struct {
	Enabled              bool     `json:"enabled" required:"true"`
	Provider             string   `json:"provider"`
	Profiles             []string `json:"profiles"`
	ConnectAutomatically bool     `json:"connect_automatically"`
	AttemptsPerProfile   *int     `json:"attempts_per_profile"`
}

type PublicIP struct {
	Enabled   bool     `json:"enabled" required:"true"`
	IPv4CIDRs []string `json:"ipv4_cidrs"`
	IPv6CIDRs []string `json:"ipv6_cidrs"`
	IPv6Mode  string   `json:"ipv6_mode"`
	ProbeURL  string   `json:"probe_url"`
	LeaseMS   *int64   `json:"lease_ms"`

	v4 []netip.Prefix `json:"-"`
	v6 []netip.Prefix `json:"-"`
}

type TimeZone struct {
	Enabled          bool   `json:"enabled" required:"true"`
	ID               string `json:"id"`
	SetAutomatically bool   `json:"set_automatically"`
}

func Load(path string) (Config, error) {
	data, err := strictjson.ReadFile(path, MaxBytes)
	if err != nil {
		return Config{}, err
	}
	return Parse(data)
}

func Parse(data []byte) (Config, error) {
	var cfg Config
	if len(data) > MaxBytes {
		return Config{}, fmt.Errorf("policy exceeds %d bytes", MaxBytes)
	}
	if err := strictjson.Decode(data, &cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (cfg *Config) validate() error {
	if cfg.SchemaVersion != 1 {
		return fmt.Errorf("schema_version must be 1")
	}
	c := &cfg.Conditions
	if !c.VPN.Enabled && !c.PublicIP.Enabled && !c.TimeZone.Enabled {
		return fmt.Errorf("enable at least one condition")
	}
	seen := make(map[Identity]bool)
	for index, app := range cfg.ManagedApps {
		if app.Platform != "macos" || !safeLabel(app.Label, 120) {
			return fmt.Errorf("managed_apps[%d]: invalid platform or label", index)
		}
		ids := append([]Identity{{SigningID: app.SigningID, TeamID: app.TeamID}}, app.Helpers...)
		for _, id := range ids {
			if !id.Valid() || seen[id] {
				return fmt.Errorf("managed_apps[%d]: invalid or duplicate application or helper identity", index)
			}
			seen[id] = true
		}
	}
	if err := c.VPN.validate(); err != nil {
		return err
	}
	if err := c.PublicIP.validate(c.VPN.Enabled); err != nil {
		return err
	}
	if c.TimeZone.Enabled || c.TimeZone.ID != "" {
		zone, valid := NormalizeZone(c.TimeZone.ID)
		if !valid {
			return fmt.Errorf("time_zone.id must be a valid IANA zone")
		}
		c.TimeZone.ID = zone
	}
	if !c.TimeZone.Enabled && c.TimeZone.SetAutomatically {
		return fmt.Errorf("time_zone.set_automatically requires time_zone.enabled")
	}
	return nil
}

func safeLabel(value string, limit int) bool {
	return len(value) <= limit && strings.TrimSpace(value) == value &&
		strings.IndexFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) == -1
}

func (v *VPN) validate() error {
	if (v.Enabled || v.Provider != "") && v.Provider != "tunnelblick" {
		return fmt.Errorf("vpn.provider must be tunnelblick")
	}
	if (v.Enabled && len(v.Profiles) == 0) || len(v.Profiles) > 32 {
		return fmt.Errorf("vpn.profiles requires 1 to 32 ordered profiles when enabled")
	}
	seen := make(map[string]bool)
	for index, profile := range v.Profiles {
		key := strings.ToLower(profile)
		if profile == "" || !safeLabel(profile, 128) || strings.ContainsAny(profile, "/\\") || seen[key] {
			return fmt.Errorf("vpn.profiles[%d]: invalid or ambiguous profile", index)
		}
		seen[key] = true
	}
	if v.AttemptsPerProfile != nil && (*v.AttemptsPerProfile < 1 || *v.AttemptsPerProfile > 10) {
		return fmt.Errorf("vpn.attempts_per_profile must be between 1 and 10 when supplied")
	}
	if !v.Enabled && v.ConnectAutomatically {
		return fmt.Errorf("vpn.connect_automatically requires vpn.enabled")
	}
	return nil
}

func (p *PublicIP) validate(vpnEnabled bool) error {
	if p.Enabled && !vpnEnabled {
		return fmt.Errorf("public_ip requires vpn to be enabled")
	}
	if p.IPv6Mode == "" {
		p.IPv6Mode = "block"
	}
	if p.IPv6Mode != "block" && p.IPv6Mode != "allowlist" {
		return fmt.Errorf("public_ip.ipv6_mode must be block or allowlist")
	}
	if (p.Enabled && len(p.IPv4CIDRs) == 0) ||
		(p.IPv6Mode == "allowlist" && len(p.IPv6CIDRs) == 0) ||
		(p.IPv6Mode == "block" && len(p.IPv6CIDRs) != 0) {
		return fmt.Errorf("public_ip: supply a nonempty IPv4 allowlist when enabled and IPv6 CIDRs only in allowlist mode")
	}
	var err error
	if p.v4, err = prefixes(p.IPv4CIDRs, true); err != nil {
		return fmt.Errorf("public_ip.ipv4_cidrs: %w", err)
	}
	if p.v6, err = prefixes(p.IPv6CIDRs, false); err != nil {
		return fmt.Errorf("public_ip.ipv6_cidrs: %w", err)
	}
	if p.Enabled || p.ProbeURL != "" {
		u, err := url.Parse(p.ProbeURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			u.Fragment != "" || u.RawQuery != "" || u.ForceQuery {
			return fmt.Errorf("public_ip.probe_url must be HTTPS without credentials, query, or fragment")
		}
	}
	if p.LeaseMS != nil && (*p.LeaseMS < 1 || *p.LeaseMS > 300000) {
		return fmt.Errorf("public_ip.lease_ms must be between 1 and 300000 when supplied")
	}
	return nil
}

func prefixes(values []string, v4 bool) ([]netip.Prefix, error) {
	result := make([]netip.Prefix, 0, len(values))
	seen := make(map[netip.Prefix]bool)
	for index, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Addr().Is4() != v4 || prefix.Addr().Is4In6() ||
			prefix != prefix.Masked() || seen[prefix] {
			return nil, fmt.Errorf("entry %d must be a unique CIDR with the correct family and network address", index)
		}
		result = append(result, prefix)
		seen[prefix] = true
	}
	return result, nil
}

func (v VPN) AttemptLimit() int {
	if v.AttemptsPerProfile == nil {
		return 2
	}
	return *v.AttemptsPerProfile
}

func (p PublicIP) Lease() int64 {
	if p.LeaseMS == nil {
		return 30000
	}
	return *p.LeaseMS
}

func (p PublicIP) Matches(address netip.Addr) bool {
	list := p.v6
	if address.Is4() {
		list = p.v4
	}
	for _, prefix := range list {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

var aliases = map[string]string{
	"Etc/UTC": "UTC", "Etc/UCT": "UTC", "Etc/GMT": "UTC", "GMT": "UTC", "UCT": "UTC", "Zulu": "UTC",
	"US/Eastern": "America/New_York", "US/Central": "America/Chicago",
	"US/Mountain": "America/Denver", "US/Pacific": "America/Los_Angeles",
	"Europe/Kiev": "Europe/Kyiv",
}

func NormalizeZone(value string) (string, bool) {
	if len(value) > 128 || !zoneID.MatchString(value) || value == "Local" || value == "posixrules" ||
		strings.HasPrefix(value, "posix/") || strings.HasPrefix(value, "right/") {
		return "", false
	}
	if canonical, ok := aliases[value]; ok {
		value = canonical
	}
	if _, err := time.LoadLocation(value); err != nil {
		return "", false
	}
	return value, true
}
