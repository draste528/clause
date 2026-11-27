package policy

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/draste528/clause/internal/config"
	"github.com/draste528/clause/internal/strictjson"
)

const (
	maxScenarioBytes = 1 << 20
	maxElapsedMS     = int64(7 * 24 * time.Hour / time.Millisecond)
)

type Scenario struct {
	SchemaVersion int     `json:"schema_version" required:"true"`
	Start         string  `json:"start" required:"true"`
	Events        []Event `json:"events" required:"true"`
}

type Event struct {
	AtMS        int64            `json:"at_ms" required:"true"`
	Kind        string           `json:"kind" required:"true"`
	Family      int              `json:"family"`
	App         *config.Identity `json:"app"`
	Observation *Observation     `json:"observation"`
	ConfigFile  string           `json:"config_file"`
	AttemptID   uint64           `json:"attempt_id"`
	Success     *bool            `json:"success"`
}

type Observation struct {
	Revision        uint64 `json:"revision" required:"true"`
	Generation      uint64 `json:"generation" required:"true"`
	ObservedAtMS    int64  `json:"observed_at_ms" required:"true"`
	Profile         string `json:"profile"`
	Connected       bool   `json:"connected"`
	SessionVerified bool   `json:"session_verified"`
	RouteVerified   bool   `json:"route_verified"`
	Address         string `json:"address"`
	Zone            string `json:"zone"`
}

func LoadScenario(path string) (Scenario, time.Time, error) {
	var scenario Scenario
	data, err := strictjson.ReadFile(path, maxScenarioBytes)
	if err != nil {
		return scenario, time.Time{}, err
	}
	if err := strictjson.Decode(data, &scenario); err != nil {
		return scenario, time.Time{}, err
	}
	start, err := time.Parse(time.RFC3339Nano, scenario.Start)
	start = start.UTC()
	if scenario.SchemaVersion != 1 || err != nil || start.IsZero() || start.Year() < 1 || start.Year() > 9998 ||
		len(scenario.Events) == 0 || len(scenario.Events) > 4096 {
		return scenario, time.Time{}, fmt.Errorf("scenario requires schema_version 1, an RFC3339 start, and 1 to 4096 events")
	}
	var last int64
	for index, event := range scenario.Events {
		if event.AtMS < last || event.AtMS > maxElapsedMS || !event.valid() {
			return scenario, time.Time{}, fmt.Errorf("events[%d]: invalid kind, fields, or elapsed time", index)
		}
		if event.Kind == "zone" {
			event.Observation.Zone, _ = config.NormalizeZone(event.Observation.Zone)
		}
		last = event.AtMS
	}
	return scenario, start, nil
}

func (event Event) valid() bool {
	noRetryResult := event.AttemptID == 0 && event.Success == nil
	noApp := event.App == nil
	noConfig := event.ConfigFile == ""
	noFamily := event.Family == 0
	family := event.Family == 4 || event.Family == 6
	if obs := event.Observation; obs != nil {
		if !noApp || !noConfig || !noRetryResult {
			return false
		}
		switch event.Kind {
		case "vpn":
			return noFamily && obs.Address == "" && obs.Zone == ""
		case "ip":
			return family && !obs.hasVPNFields() && obs.Zone == ""
		case "zone":
			return noFamily && !obs.hasVPNFields() && obs.Address == ""
		default:
			return false
		}
	}
	switch event.Kind {
	case "evaluate":
		return family && noConfig && noRetryResult
	case "replace":
		return filepath.IsLocal(event.ConfigFile) && filepath.Base(event.ConfigFile) == event.ConfigFile &&
			!strings.ContainsAny(event.ConfigFile, ":\\") && noFamily && noApp && noRetryResult
	case "retry_result":
		return event.AttemptID > 0 && event.Success != nil && noFamily && noApp && noConfig
	case "route_change", "tunnel_flap", "wake", "clock_change", "zone_change", "retry_start", "retry_tick":
		return noFamily && noApp && noConfig && noRetryResult
	default:
		return false
	}
}

func (o Observation) hasVPNFields() bool {
	return o.Connected || o.SessionVerified || o.RouteVerified || o.Profile != ""
}
