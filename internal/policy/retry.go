package policy

import "github.com/draste528/clause/internal/config"

const attemptTimeoutMS = int64(10000)

type Attempt struct {
	ID         uint64 `json:"id"`
	Profile    int    `json:"profile_index"`
	Number     int    `json:"number"`
	DeadlineMS int64  `json:"deadline_ms"`
	NextAtMS   int64  `json:"next_at_ms,omitempty"`
}

type retryState struct {
	serial  uint64
	running bool
	pending *Attempt
	profile int
	number  int
	cycle   int
	next    int64
}

func (r *retryState) cancel() {
	*r = retryState{serial: r.serial}
}

func (r *retryState) apply(event Event, vpn config.VPN, rejected bool) (string, *Attempt) {
	if rejected || !vpn.Enabled || !vpn.ConnectAutomatically {
		return "retry_disabled", nil
	}
	switch event.Kind {
	case "retry_start":
		if r.running {
			return "retry_already_running", nil
		}
		r.running = true
		return r.start(event.AtMS)
	case "retry_tick":
		switch {
		case !r.running:
			return "retry_idle", nil
		case r.pending != nil && event.AtMS >= r.pending.DeadlineMS:
			return r.fail(event.AtMS, vpn, "retry_timeout")
		case r.pending != nil:
			return "retry_in_progress", nil
		case event.AtMS < r.next:
			return "retry_wait", nil
		default:
			return r.start(event.AtMS)
		}
	case "retry_result":
		if r.pending == nil || event.AttemptID != r.pending.ID {
			return "retry_obsolete", nil
		}
		if event.AtMS >= r.pending.DeadlineMS {
			return r.fail(event.AtMS, vpn, "retry_timeout")
		}
		if *event.Success {
			attempt := r.pending
			r.cancel()
			return "retry_succeeded", attempt
		}
		return r.fail(event.AtMS, vpn, "retry_failed")
	}
	return "retry_idle", nil
}

func (r *retryState) start(at int64) (string, *Attempt) {
	r.serial++
	r.number++
	r.pending = &Attempt{ID: r.serial, Profile: r.profile, Number: r.number, DeadlineMS: at + attemptTimeoutMS}
	return "retry_started", r.pending
}

func (r *retryState) fail(at int64, vpn config.VPN, reason string) (string, *Attempt) {
	attempt := *r.pending
	r.pending = nil
	r.next = at + 1000
	if r.number == vpn.AttemptLimit() {
		r.profile++
		r.number = 0
	}
	if r.profile == len(vpn.Profiles) {
		r.profile = 0
		pause := int64(1000) << min(r.cycle, 5)
		r.cycle = min(r.cycle+1, 5)
		// Deterministic jitter keeps scenario transcripts reproducible.
		jitter := int64(r.serial*73%251) * pause / 1000
		r.next = at + min(pause+jitter, 30000)
		if reason == "retry_failed" {
			reason = "retry_exhausted"
		}
	}
	attempt.NextAtMS = r.next
	return reason, &attempt
}
