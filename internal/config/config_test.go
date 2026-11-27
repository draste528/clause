package config

import (
	"os"
	"strings"
	"testing"
)

func TestValidatePolicies(t *testing.T) {
	example, err := os.ReadFile("../../config/clause.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(example); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ name, old, new, reason string }{
		{"version", `"schema_version": 1`, `"schema_version": 2`, "schema_version"},
		{"wrong field case", `"schema_version"`, `"Schema_Version"`, "unknown field"},
		{"duplicate escaped key", `"schema_version": 1`, `"schema_version": 1,"schema_ve\u0072sion":1`, "duplicate field"},
		{"unknown nested field", `"profiles":`, `"profile_secret":0,"profiles":`, "unknown field"},
		{"null list", `"helpers": []`, `"helpers":null`, "expected slice"},
		{"disabled", `"enabled": true`, `"enabled":false`, "at least one condition"},
		{"provider", `"tunnelblick"`, `"arbitrary"`, "vpn.provider"},
		{"duplicate profile", `"example-backup"`, `"EXAMPLE-PRIMARY"`, "ambiguous profile"},
		{"invalid attempts", `"attempts_per_profile": 2`, `"attempts_per_profile":0`, "attempts_per_profile"},
		{"control character", `"Controlled probe"`, `"Bad\u001b"`, "invalid platform or label"},
		{"duplicate helper", `"helpers": []`, `"helpers":[{"signing_id":"example.clause.probe","team_id":"EXAMPLETEAM"}]`, "duplicate application"},
		{"missing dependency", `"enabled": true,\n      "provider"`, `"enabled":false,"provider"`, "requires vpn"},
		{"empty family", `["192.0.2.0/24"]`, `[]`, "nonempty IPv4"},
		{"malformed CIDR", `"192.0.2.0/24"`, `"192.0.2.0/99"`, "CIDR"},
		{"noncanonical CIDR", `"192.0.2.0/24"`, `"192.0.2.9/24"`, "CIDR"},
		{"wrong CIDR family", `"192.0.2.0/24"`, `"2001:db8::/32"`, "family"},
		{"empty IPv6 allowlist", `"ipv6_mode": "block"`, `"ipv6_mode":"allowlist"`, "IPv6 CIDRs"},
		{"unsupported ipv6 mode", `"ipv6_mode": "block"`, `"ipv6_mode":"permit-all"`, "ipv6_mode"},
		{"credentials in URL", `https://probe.example.invalid/ip`, `https://fixture:synthetic@probe.example.invalid/ip`, "probe_url"},
		{"invalid zone", `"Europe/Berlin"`, `"Not/A_Zone"`, "IANA zone"},
		{"host-dependent zone", `"Europe/Berlin"`, `"Local"`, "IANA zone"},
		{"trailing data", "\n}", "\n}{}", "exactly one"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			old := strings.ReplaceAll(tt.old, `\n`, "\n")
			input := strings.ReplaceAll(string(example), old, tt.new)
			if input == string(example) {
				t.Fatal("fixture did not change")
			}
			if _, err := Parse([]byte(input)); err == nil || !strings.Contains(err.Error(), tt.reason) {
				t.Fatalf("got %v, want %q", err, tt.reason)
			}
		})
	}
	if _, err := Parse(make([]byte, MaxBytes+1)); err == nil {
		t.Fatal("accepted oversized policy")
	}
}

func TestZoneAliases(t *testing.T) {
	for _, name := range []string{"UTC", "Etc/UTC", "GMT"} {
		if got, ok := NormalizeZone(name); !ok || got != "UTC" {
			t.Fatalf("%s normalized to %q (%v)", name, got, ok)
		}
	}
}
