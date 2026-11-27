package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/draste528/clause/internal/config"
	"github.com/draste528/clause/internal/diagnostics"
	"github.com/draste528/clause/internal/policy"
)

const (
	usageError = 2
	inputError = 3
	ioError    = 4
)

const usage = `Usage:
  clause config validate --file PATH
  clause simulate --config PATH --scenario PATH --state-dir DIR
  clause status [--json] [--state-dir DIR]
  clause logs --state-dir DIR [--follow] [--level info|warn]
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type cli struct {
	out, err io.Writer
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	command := cli{stdout, stderr}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return usageError
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "config":
		if len(args) > 1 && args[1] == "validate" {
			return command.validate(args[2:])
		}
	case "simulate":
		return command.simulate(args[1:])
	case "status":
		return command.status(args[1:])
	case "logs":
		return command.logs(ctx, args[1:])
	}
	fmt.Fprint(stderr, usage)
	return command.fail(usageError, errors.New("unknown command"))
}

func (c cli) flags(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(c.err)
	return flags
}

func (c cli) fail(code int, err error) int {
	fmt.Fprintln(c.err, "clause:", err)
	return code
}

func (c cli) parse(flags *flag.FlagSet, args []string) (bool, int) {
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return false, 0
		}
		return false, usageError
	}
	if flags.NArg() != 0 {
		return false, c.fail(usageError, errors.New("unexpected positional arguments"))
	}
	return true, 0
}

func (c cli) validate(args []string) int {
	flags := c.flags("config validate")
	path := flags.String("file", "", "policy JSON file")
	if ok, exit := c.parse(flags, args); !ok {
		return exit
	}
	if *path == "" {
		return c.fail(usageError, errors.New("--file is required"))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return c.fail(inputError, inputFailure("policy", err))
	}
	fmt.Fprintf(c.out, "Policy is valid (schema version %d, %d managed applications).\n", cfg.SchemaVersion, len(cfg.ManagedApps))
	return 0
}

func inputFailure(kind string, err error) error {
	var pathError *fs.PathError
	if errors.As(err, &pathError) {
		return fmt.Errorf("%s: %s", kind, pathError.Err)
	}
	return fmt.Errorf("%s: %w", kind, err)
}

func (c cli) simulate(args []string) int {
	flags := c.flags("simulate")
	configPath := flags.String("config", "", "policy JSON file")
	scenarioPath := flags.String("scenario", "", "scenario JSON file")
	stateDir := flags.String("state-dir", "", "private simulation state directory")
	if ok, exit := c.parse(flags, args); !ok {
		return exit
	}
	if *configPath == "" || *scenarioPath == "" || *stateDir == "" {
		return c.fail(usageError, errors.New("--config, --scenario, and --state-dir are required"))
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return c.fail(inputError, inputFailure("policy", err))
	}
	scenario, start, err := policy.LoadScenario(*scenarioPath)
	if err != nil {
		return c.fail(inputError, inputFailure("scenario", err))
	}
	events := simulate(cfg, scenario, start, filepath.Dir(*scenarioPath))
	encoder := json.NewEncoder(c.out)
	for _, event := range events {
		if err := encoder.Encode(event); err != nil {
			return c.fail(ioError, fmt.Errorf("write simulation output: %w", err))
		}
	}
	store, err := diagnostics.Open(*stateDir, true)
	if err != nil {
		return c.fail(ioError, inputFailure("open simulation state", err))
	}
	defer store.Close()
	if err := store.Append(events); err != nil {
		return c.fail(ioError, inputFailure("append decision log", err))
	}
	return 0
}

func simulate(cfg config.Config, scenario policy.Scenario, start time.Time, scenarioDir string) []diagnostics.Event {
	var id [16]byte
	rand.Read(id[:])
	runID := hex.EncodeToString(id[:])
	engine := policy.New(cfg)
	records := make([]diagnostics.Event, 0, len(scenario.Events)+2)
	records = append(records, diagnostics.Decision(runID, start, policy.Result{
		Event: "run_started", Reason: "policy_validated", Snapshot: engine.Snapshot(0),
	}))
	var last int64
	for _, event := range scenario.Events {
		var replacement *config.Config
		if event.Kind == "replace" {
			next, err := config.Load(filepath.Join(scenarioDir, event.ConfigFile))
			if err == nil {
				replacement = &next
			}
		}
		result := engine.Apply(event, replacement)
		last = event.AtMS
		records = append(records, diagnostics.Decision(runID, start.Add(time.Duration(last)*time.Millisecond), result))
	}
	records = append(records, diagnostics.Decision(runID, start.Add(time.Duration(last)*time.Millisecond), policy.Result{
		Event: "run_finished", Reason: "simulation_complete", Snapshot: engine.Snapshot(last),
	}))
	for index := range records {
		records[index].Sequence = index + 1
	}
	return records
}

type statusReport struct {
	SchemaVersion int              `json:"schema_version"`
	Enforcement   string           `json:"enforcement"`
	Backend       string           `json:"backend"`
	Capabilities  []string         `json:"capabilities"`
	LastRun       *simulationState `json:"last_simulation,omitempty"`
}

type simulationState struct {
	RunID     string    `json:"run_id"`
	Timestamp time.Time `json:"timestamp"`
	policy.Snapshot
}

func (c cli) status(args []string) int {
	flags := c.flags("status")
	asJSON := flags.Bool("json", false, "write machine-readable status")
	stateDir := flags.String("state-dir", "", "private simulation state directory")
	if ok, exit := c.parse(flags, args); !ok {
		return exit
	}
	report := statusReport{SchemaVersion: 1, Enforcement: "unarmed", Backend: "none",
		Capabilities: []string{"config_validation", "offline_simulation"}}
	if *stateDir != "" {
		if err := readStatus(*stateDir, &report); err != nil {
			return c.fail(ioError, inputFailure("read simulation status", err))
		}
	}
	if *asJSON {
		if err := json.NewEncoder(c.out).Encode(report); err != nil {
			return c.fail(ioError, err)
		}
		return 0
	}
	fmt.Fprintln(c.out, "Enforcement: unarmed (no native adapter).")
	if report.LastRun == nil {
		return 0
	}
	last := report.LastRun
	fmt.Fprintf(c.out, "Last simulation: policy revision %d, generation %d, %d managed applications.\n",
		last.Revision, last.Generation, last.ManagedApps)
	for index, conditions := range [][]policy.Condition{last.IPv4, last.IPv6} {
		fmt.Fprintf(c.out, "IPv%d\n", 4+index*2)
		for _, condition := range conditions {
			fmt.Fprintf(c.out, "  %q %q (%q)", condition.ID, condition.State, condition.Reason)
			if condition.AgeMS != nil {
				fmt.Fprintf(c.out, " age=%dms", *condition.AgeMS)
			}
			fmt.Fprintln(c.out)
		}
	}
	return 0
}

func readStatus(dir string, report *statusReport) error {
	store, err := diagnostics.Open(dir, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer store.Close()
	return store.Read(nil, func(event diagnostics.Event, _ []byte) error {
		if event.Event == "run_finished" {
			report.LastRun = &simulationState{event.RunID, event.Timestamp, event.Snapshot}
		}
		return nil
	})
}

func (c cli) logs(ctx context.Context, args []string) int {
	flags := c.flags("logs")
	stateDir := flags.String("state-dir", "", "private simulation state directory")
	follow := flags.Bool("follow", false, "read new records until interrupted")
	level := flags.String("level", "info", "minimum severity (info or warn)")
	if ok, exit := c.parse(flags, args); !ok {
		return exit
	}
	if *stateDir == "" || (*level != "info" && *level != "warn") {
		return c.fail(usageError, errors.New("--state-dir is required and --level must be info or warn"))
	}
	store, err := diagnostics.Open(*stateDir, false)
	if err != nil {
		return c.fail(ioError, inputFailure("open simulation state", err))
	}
	defer store.Close()
	var cursor diagnostics.Cursor
	for {
		err := store.Read(&cursor, func(event diagnostics.Event, raw []byte) error {
			if *level == "warn" && event.Severity != "warn" {
				return nil
			}
			_, err := c.out.Write(raw)
			return err
		})
		if err != nil {
			return c.fail(ioError, inputFailure("read decision log", err))
		}
		if !*follow {
			return 0
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(250 * time.Millisecond):
		}
	}
}
