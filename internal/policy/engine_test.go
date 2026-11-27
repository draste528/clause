package policy

import (
	"os"
	"strings"
	"testing"

	"github.com/draste528/clause/internal/config"
)

var managed = config.Identity{SigningID: "example.clause.probe", TeamID: "EXAMPLETEAM"}

func fixture(t *testing.T) config.Config {
	t.Helper()
	cfg, err := config.Load("../../tests/fixtures/retry-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func apply(e *Engine, at int64, kind string, family int, data Observation) Result {
	if kind == "zone" {
		data.Zone, _ = config.NormalizeZone(data.Zone)
	}
	data.Generation = e.generation
	data.Revision = e.revision
	data.ObservedAtMS = at
	return e.Apply(Event{AtMS: at, Kind: kind, Family: family, Observation: &data}, nil)
}

func evaluate(e *Engine, at int64, family int) Result {
	return e.Apply(Event{AtMS: at, Kind: "evaluate", Family: family, App: &managed}, nil)
}

func match(t *testing.T, result Result, verdict, reason string) {
	t.Helper()
	if result.Reason != reason || result.Verdict != verdict {
		t.Fatalf("%s: got %s/%s, want %s/%s", result.Event, result.Verdict, result.Reason, verdict, reason)
	}
}

func TestFamilyEvidenceAndConnectionContinuity(t *testing.T) {
	policy, err := os.ReadFile("../../tests/fixtures/retry-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	withIPv6 := strings.NewReplacer(`"ipv6_mode": "block"`, `"ipv6_mode":"allowlist"`, `"ipv6_cidrs": []`, `"ipv6_cidrs":["2001:db8::/32"]`)
	cfg, err := config.Parse([]byte(withIPv6.Replace(string(policy))))
	if err != nil {
		t.Fatal(err)
	}

	e := New(cfg)
	vpn := Observation{Profile: "example-primary", Connected: true, SessionVerified: true, RouteVerified: true}
	match(t, apply(e, 1, "vpn", 0, Observation{Connected: false}), "", "vpn_disconnected")
	match(t, apply(e, 2, "vpn", 0, Observation{Connected: true, Profile: vpn.Profile}), "", "vpn_unverified")
	match(t, apply(e, 3, "vpn", 0, vpn), "", "condition_met")
	match(t, apply(e, 4, "zone", 0, Observation{Zone: "Unrecognized"}), "", "invalid_zone_evidence")
	match(t, apply(e, 5, "zone", 0, Observation{Zone: "Europe/Berlin"}), "", "condition_met")
	match(t, apply(e, 6, "ip", 4, Observation{Address: "garbage"}), "", "invalid_ip_evidence")
	match(t, apply(e, 7, "ip", 4, Observation{Address: "10.0.0.1"}), "", "nonpublic_ip_evidence")
	match(t, apply(e, 8, "ip", 4, Observation{Address: "192.0.2.20"}), "", "condition_met")
	match(t, evaluate(e, 8, 4), "allow", "all_conditions_met")
	match(t, evaluate(e, 8, 6), "deny", "evidence_pending")
	match(t, apply(e, 9, "ip", 6, Observation{Address: "192.0.2.20"}), "", "ip_family_mismatch")
	match(t, apply(e, 10, "ip", 6, Observation{Address: "2001:db9::7"}), "", "ip_not_allowlisted")
	match(t, apply(e, 11, "ip", 6, Observation{Address: "2001:db8::7"}), "", "condition_met")
	match(t, evaluate(e, 11, 6), "allow", "all_conditions_met")
	vpn.Profile = "example-backup"
	vpn.Revision, vpn.Generation, vpn.ObservedAtMS = 1, 1, 7
	match(t, e.Apply(Event{AtMS: 12, Kind: "vpn", Observation: &vpn}, nil), "", "condition_met")
	match(t, evaluate(e, 12, 4), "deny", "ip_tunnel_unverified")
	match(t, evaluate(e, 12, 6), "deny", "ip_tunnel_unverified")
	delayed := Observation{Revision: 1, Generation: 1, ObservedAtMS: 12, Address: "2001:db8::7"}
	match(t, e.Apply(Event{AtMS: 13, Kind: "ip", Family: 6, Observation: &delayed}, nil), "", "ip_tunnel_unverified")
	match(t, apply(e, 13, "ip", 6, Observation{Address: "2001:db8::7"}), "", "condition_met")
	match(t, evaluate(e, 5012, 6), "allow", "all_conditions_met")
	match(t, evaluate(e, 5013, 6), "deny", "expired_evidence")
}

func TestEvidenceOrderingAndReload(t *testing.T) {
	e := New(fixture(t))
	zone := Observation{Generation: 1, Revision: 1, ObservedAtMS: 5, Zone: "Europe/Berlin"}
	e.Apply(Event{AtMS: 6, Kind: "zone", Observation: &zone}, nil)
	match(t, e.Apply(Event{AtMS: 7, Kind: "zone", Observation: &zone}, nil), "", "out_of_order_evidence")
	zone.ObservedAtMS = 4
	match(t, e.Apply(Event{AtMS: 8, Kind: "zone", Observation: &zone}, nil), "", "out_of_order_evidence")
	zone.ObservedAtMS = 10
	match(t, e.Apply(Event{AtMS: 9, Kind: "zone", Observation: &zone}, nil), "", "invalid_evidence_time")
	zone.ObservedAtMS = 6
	match(t, e.Apply(Event{AtMS: 30006, Kind: "zone", Observation: &zone}, nil), "", "expired_evidence")
	if age := e.Snapshot(30006).IPv4[2].AgeMS; age == nil || *age != 30001 {
		t.Fatalf("expired observation changed evidence age: %v", age)
	}
	e.Apply(Event{AtMS: 30007, Kind: "replace"}, nil)
	blocked := evaluate(e, 30007, 4)
	match(t, blocked, "deny", "invalid_replacement")
	if blocked.Snapshot.Revision != 1 || blocked.Snapshot.ManagedApps != 1 || blocked.AppIndex == nil {
		t.Fatalf("invalid replacement changed managed identity set: %+v", blocked)
	}
	cfg := fixture(t)
	e.Apply(Event{AtMS: 30008, Kind: "replace"}, &cfg)
	match(t, e.Apply(Event{AtMS: 30008, Kind: "zone", Observation: &zone}, nil), "", "obsolete_evidence")
	zone.Generation, zone.Revision = 3, 2
	match(t, e.Apply(Event{AtMS: 30008, Kind: "zone", Observation: &zone}, nil), "", "invalid_evidence_time")
	match(t, evaluate(e, 30009, 4), "deny", "evidence_pending")
}

func TestDisabledConditionAndRetryCancellation(t *testing.T) {
	cfg, err := config.Parse([]byte(`{"schema_version":1,"managed_apps":[{"platform":"macos","signing_id":"example.clause.probe","team_id":"EXAMPLETEAM"}],"conditions":{"time_zone":{"enabled":true,"id":"US/Eastern"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg)
	match(t, apply(e, 1, "vpn", 0, Observation{}), "", "condition_disabled")
	match(t, apply(e, 2, "zone", 0, Observation{Zone: "America/New_York"}), "", "condition_met")
	match(t, evaluate(e, 2, 6), "allow", "all_conditions_met")
	e.Apply(Event{AtMS: 3, Kind: "clock_change"}, nil)
	match(t, evaluate(e, 3, 6), "deny", "evidence_pending")

	cfg = fixture(t)
	e.Apply(Event{AtMS: 4, Kind: "replace"}, &cfg)
	first := e.Apply(Event{AtMS: 5, Kind: "retry_start"}, nil)
	if first.Attempt == nil || first.Attempt.ID != 1 {
		t.Fatalf("missing attempt: %+v", first)
	}
	match(t, e.Apply(Event{AtMS: 10005, Kind: "retry_tick"}, nil), "", "retry_timeout")
	e.Apply(Event{AtMS: 10006, Kind: "replace"}, &cfg)
	next := e.Apply(Event{AtMS: 10007, Kind: "retry_start"}, nil)
	success := true
	match(t, e.Apply(Event{AtMS: 10008, Kind: "retry_result", AttemptID: first.Attempt.ID, Success: &success}, nil), "", "retry_obsolete")
	match(t, e.Apply(Event{AtMS: 10009, Kind: "retry_result", AttemptID: next.Attempt.ID, Success: &success}, nil), "", "retry_succeeded")
	match(t, evaluate(e, 10009, 4), "deny", "evidence_pending")
}

func TestRetryBackoffCap(t *testing.T) {
	cfg := fixture(t)
	attemptLimit := 1
	cfg.Conditions.VPN.AttemptsPerProfile = &attemptLimit
	cfg.Conditions.VPN.Profiles = cfg.Conditions.VPN.Profiles[:1]
	e := New(cfg)
	success := false
	start := e.Apply(Event{Kind: "retry_start"}, nil)
	for cycle := range 9 {
		finishAt := start.Attempt.DeadlineMS - 1
		finish := e.Apply(Event{AtMS: finishAt, Kind: "retry_result", AttemptID: start.Attempt.ID, Success: &success}, nil)
		match(t, finish, "", "retry_exhausted")
		pause := finish.Attempt.NextAtMS - finishAt
		if pause <= 0 || pause > 30000 || (cycle >= 5 && pause != 30000) {
			t.Fatalf("cycle %d: unexpected pause %d", cycle, pause)
		}
		start = e.Apply(Event{AtMS: finish.Attempt.NextAtMS, Kind: "retry_tick"}, nil)
		match(t, start, "", "retry_started")
	}
}
