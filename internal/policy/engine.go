// Package policy evaluates synthetic policy evidence using elapsed time from its caller.
package policy

import (
	"net/netip"
	"slices"

	"github.com/draste528/clause/internal/config"
)

type Status string

const (
	Passed   Status = "passed"
	Failed   Status = "failed"
	Pending  Status = "pending"
	Unknown  Status = "unknown"
	Stale    Status = "stale"
	Disabled Status = "disabled"
)

const conditionLeaseMS = 30000

type Condition struct {
	ID     string `json:"id"`
	State  Status `json:"state"`
	Reason string `json:"reason"`
	AgeMS  *int64 `json:"evidence_age_ms,omitempty"`
}

type Snapshot struct {
	Revision    uint64      `json:"policy_revision"`
	Generation  uint64      `json:"generation"`
	ManagedApps int         `json:"managed_apps"`
	IPv4        []Condition `json:"ipv4"`
	IPv6        []Condition `json:"ipv6"`
}

type Result struct {
	Event          string
	Reason         string
	Condition      string
	Family         int
	Classification string
	AppIndex       *int
	Verdict        string
	Attempt        *Attempt
	Snapshot       Snapshot
}

type sample struct {
	at     int64
	state  Status
	reason string
	epoch  uint64
}

type Engine struct {
	config     config.Config
	managed    map[config.Identity]int
	revision   uint64
	generation uint64
	barrier    int64
	rejected   bool
	vpn        *sample
	ip         [2]*sample
	zone       *sample
	vpnProfile string
	vpnSince   int64
	vpnEpoch   uint64
	retry      retryState
}

func New(cfg config.Config) *Engine {
	engine := &Engine{revision: 1, generation: 1}
	engine.setConfig(cfg)
	return engine
}

func (e *Engine) setConfig(cfg config.Config) {
	e.config = cfg
	e.managed = make(map[config.Identity]int)
	for index, app := range cfg.ManagedApps {
		e.managed[config.Identity{SigningID: app.SigningID, TeamID: app.TeamID}] = index
		for _, helper := range app.Helpers {
			e.managed[helper] = index
		}
	}
}

func (e *Engine) Apply(event Event, replacement *config.Config) Result {
	result := Result{Event: event.Kind, Family: event.Family}
	switch event.Kind {
	case "vpn", "ip", "zone":
		result.Condition, result.Reason = e.observe(event)
	case "replace":
		e.invalidate(event.AtMS)
		e.retry.cancel()
		e.rejected = replacement == nil
		if replacement == nil {
			result.Reason = "invalid_replacement"
		} else {
			e.revision++
			e.setConfig(*replacement)
			result.Reason = "policy_replaced"
		}
	case "route_change", "tunnel_flap", "wake", "clock_change", "zone_change":
		e.invalidate(event.AtMS)
		e.retry.cancel()
		result.Reason = "evidence_invalidated"
	case "evaluate":
		result.Classification, result.Verdict, result.Reason = e.decision(event)
		if result.Classification == "managed" {
			index := e.managed[*event.App]
			result.AppIndex = &index
		}
	case "retry_start", "retry_tick", "retry_result":
		result.Reason, result.Attempt = e.retry.apply(event, e.config.Conditions.VPN, e.rejected)
	}
	result.Snapshot = e.Snapshot(event.AtMS)
	return result
}

func (e *Engine) invalidate(at int64) {
	e.generation++
	e.barrier = at
	e.vpn, e.zone, e.ip = nil, nil, [2]*sample{}
	e.vpnProfile, e.vpnSince = "", 0
}

func (e *Engine) observe(event Event) (string, string) {
	id := event.Kind
	var target **sample
	enabled, lease := false, int64(conditionLeaseMS)
	cfg := e.config.Conditions
	switch id {
	case "vpn":
		target, enabled = &e.vpn, cfg.VPN.Enabled
	case "ip":
		id = "public_ip"
		target, enabled, lease = &e.ip[familyIndex(event.Family)], cfg.PublicIP.Enabled, cfg.PublicIP.Lease()
	case "zone":
		id = "time_zone"
		target, enabled = &e.zone, cfg.TimeZone.Enabled
	}
	switch {
	case !enabled:
		return id, "condition_disabled"
	case e.rejected:
		return id, "invalid_replacement"
	case event.Observation.Revision != e.revision || event.Observation.Generation != e.generation:
		return id, "obsolete_evidence"
	}
	observation := event.Observation
	at := observation.ObservedAtMS
	switch {
	case at < e.barrier || at > event.AtMS:
		return id, "invalid_evidence_time"
	case *target != nil && at <= (*target).at:
		return id, "out_of_order_evidence"
	case event.AtMS-at >= lease:
		return id, "expired_evidence"
	}
	value := sample{at: at, state: Passed, reason: "condition_met"}
	switch event.Kind {
	case "vpn":
		value = e.vpnSample(*observation, value, event.AtMS)
	case "ip":
		if event.Family == 6 && cfg.PublicIP.IPv6Mode == "block" {
			return id, "ipv6_blocked"
		}
		value = e.ipSample(event, value)
	case "zone":
		if observation.Zone == "" {
			value.state, value.reason = Unknown, "invalid_zone_evidence"
		} else if observation.Zone != cfg.TimeZone.ID {
			value.state, value.reason = Failed, "time_zone_mismatch"
		}
	}
	*target = &value
	return id, value.reason
}

func (e *Engine) vpnSample(obs Observation, value sample, now int64) sample {
	switch {
	case !obs.Connected:
		value.state, value.reason = Failed, "vpn_disconnected"
	case !slices.Contains(e.config.Conditions.VPN.Profiles, obs.Profile):
		value.state, value.reason = Failed, "vpn_profile_unapproved"
	case !obs.SessionVerified || !obs.RouteVerified:
		value.state, value.reason = Unknown, "vpn_unverified"
	}
	profile := obs.Profile
	if value.state != Passed {
		profile = ""
	}
	oldExpired := e.vpn != nil && now-e.vpn.at >= conditionLeaseMS
	if profile != e.vpnProfile || oldExpired {
		e.vpnProfile, e.vpnSince = profile, now
		e.vpnEpoch++
	}
	return value
}

func (e *Engine) ipSample(event Event, value sample) sample {
	value.epoch = e.vpnEpoch
	address, err := netip.ParseAddr(event.Observation.Address)
	switch {
	case err != nil || address.Zone() != "" || address.Is4In6():
		value.state, value.reason = Unknown, "invalid_ip_evidence"
	case address.Is4() != (event.Family == 4):
		value.state, value.reason = Failed, "ip_family_mismatch"
	case !address.IsGlobalUnicast() || address.IsPrivate() || sharedIPv4.Contains(address):
		value.state, value.reason = Failed, "nonpublic_ip_evidence"
	case !e.config.Conditions.PublicIP.Matches(address):
		value.state, value.reason = Failed, "ip_not_allowlisted"
	case e.vpn == nil || e.vpn.state != Passed || event.AtMS-e.vpn.at >= conditionLeaseMS || value.at <= e.vpnSince:
		value.state, value.reason = Failed, "ip_tunnel_unverified"
	}
	return value
}

var sharedIPv4 = netip.MustParsePrefix("100.64.0.0/10")

func familyIndex(family int) int {
	if family == 6 {
		return 1
	}
	return 0
}

func (e *Engine) Snapshot(at int64) Snapshot {
	return Snapshot{e.revision, e.generation, len(e.config.ManagedApps), e.conditions(at, 4), e.conditions(at, 6)}
}

func (e *Engine) conditions(at int64, family int) []Condition {
	cfg := e.config.Conditions
	vpn := e.condition("vpn", cfg.VPN.Enabled, e.vpn, at, conditionLeaseMS)
	ip := e.condition("public_ip", cfg.PublicIP.Enabled, e.ip[familyIndex(family)], at, cfg.PublicIP.Lease())
	if cfg.PublicIP.Enabled && !e.rejected {
		switch {
		case family == 6 && cfg.PublicIP.IPv6Mode == "block":
			ip = Condition{ID: ip.ID, State: Failed, Reason: "ipv6_blocked"}
		case ip.State == Passed && (vpn.State != Passed || e.ip[familyIndex(family)].epoch != e.vpnEpoch):
			ip.State, ip.Reason = Stale, "ip_tunnel_unverified"
		}
	}
	zone := e.condition("time_zone", cfg.TimeZone.Enabled, e.zone, at, conditionLeaseMS)
	return []Condition{vpn, ip, zone}
}

func (e *Engine) condition(id string, enabled bool, value *sample, at, lease int64) Condition {
	switch {
	case !enabled:
		return Condition{ID: id, State: Disabled, Reason: "condition_disabled"}
	case e.rejected:
		return Condition{ID: id, State: Failed, Reason: "invalid_replacement"}
	case value == nil:
		return Condition{ID: id, State: Pending, Reason: "evidence_pending"}
	}
	age := at - value.at
	if age >= lease {
		return Condition{ID: id, State: Stale, Reason: "expired_evidence", AgeMS: &age}
	}
	return Condition{ID: id, State: value.state, Reason: value.reason, AgeMS: &age}
}

func (e *Engine) decision(event Event) (classification, verdict, reason string) {
	if event.App == nil || !event.App.Valid() {
		return "unknown", "undetermined", "identity_unknown"
	}
	if _, managed := e.managed[*event.App]; !managed {
		if len(e.managed) == 0 {
			return "unmanaged", "allow", "managed_list_empty"
		}
		return "unmanaged", "allow", "unmanaged_application"
	}
	for _, condition := range e.conditions(event.AtMS, event.Family) {
		if condition.State != Passed && condition.State != Disabled {
			return "managed", "deny", condition.Reason
		}
	}
	return "managed", "allow", "all_conditions_met"
}
