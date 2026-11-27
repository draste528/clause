// Package diagnostics stores and reads bounded, synthetic decision records.
package diagnostics

import (
	"time"

	"github.com/draste528/clause/internal/policy"
)

type Event struct {
	SchemaVersion  int             `json:"schema_version"`
	Timestamp      time.Time       `json:"timestamp"`
	Sequence       int             `json:"sequence"`
	RunID          string          `json:"run_id"`
	Component      string          `json:"component"`
	Mode           string          `json:"mode"`
	Event          string          `json:"event"`
	Severity       string          `json:"severity"`
	Reason         string          `json:"reason"`
	Backend        string          `json:"backend"`
	ConditionID    string          `json:"condition_id,omitempty"`
	Family         int             `json:"family,omitempty"`
	Classification string          `json:"classification,omitempty"`
	AppIndex       *int            `json:"managed_app_index,omitempty"`
	Verdict        string          `json:"verdict,omitempty"`
	Attempt        *policy.Attempt `json:"attempt,omitempty"`
	policy.Snapshot
}

func Decision(runID string, timestamp time.Time, result policy.Result) Event {
	severity := "info"
	switch result.Reason {
	case "invalid_replacement", "obsolete_evidence", "invalid_evidence_time", "out_of_order_evidence",
		"expired_evidence", "retry_failed", "retry_timeout", "retry_exhausted":
		severity = "warn"
	}
	return Event{
		SchemaVersion: 1, Timestamp: timestamp.UTC(), RunID: runID, Component: "policy",
		Mode: "simulation", Event: result.Event, Severity: severity, Reason: result.Reason, Backend: "none",
		ConditionID: result.Condition, Family: result.Family, Classification: result.Classification,
		AppIndex: result.AppIndex, Verdict: result.Verdict, Attempt: result.Attempt, Snapshot: result.Snapshot,
	}
}
