//go:build linux || darwin

package diagnostics

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/draste528/clause/internal/policy"
)

func testStore(t *testing.T) (string, *Store) {
	t.Helper()
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, "state")
	store, err := Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return dir, store
}

func TestRetentionRotationAndCursor(t *testing.T) {
	dir, store := testStore(t)
	store.limit = 420 // One record per file.
	var follower Cursor
	for n := 1; n <= 10; n++ {
		event := Decision("test-run", time.Unix(int64(n), 0), policy.Result{Event: "test", Reason: "test_reason"})
		event.Sequence = n
		if err := store.Append([]Event{event}); err != nil {
			t.Fatal(err)
		}
		var seen []int
		if err := store.Read(&follower, collect(&seen)); err != nil || !slices.Equal(seen, []int{n}) {
			t.Fatalf("after rotation %d, got %v, %v", n, seen, err)
		}
	}
	var retained []int
	if err := store.Read(nil, collect(&retained)); err != nil || !slices.Equal(retained, []int{7, 8, 9, 10}) {
		t.Fatalf("retained %v, %v", retained, err)
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	expired := filepath.Join(dir, logName(rotations))
	if err := os.Chtimes(expired, old, old); err != nil {
		t.Fatal(err)
	}
	retained = nil
	if err := store.Read(nil, collect(&retained)); err != nil || !slices.Equal(retained, []int{8, 9, 10}) {
		t.Fatalf("after expiry, retained %v, %v", retained, err)
	}
	prune := Decision("test-run", time.Unix(11, 0), policy.Result{Event: "test", Reason: "test_reason"})
	prune.Sequence = 11
	if err := store.Append([]Event{prune}); err != nil {
		t.Fatal(err)
	}
	retained = nil
	if err := store.Read(nil, collect(&retained)); err != nil || !slices.Equal(retained, []int{8, 9, 10, 11}) {
		t.Fatalf("after pruning, retained %v, %v", retained, err)
	}
}

func collect(numbers *[]int) func(Event, []byte) error {
	return func(event Event, _ []byte) error {
		*numbers = append(*numbers, event.Sequence)
		return nil
	}
}

func TestRejectUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "open-permissions", "incomplete"} {
		t.Run(kind, func(t *testing.T) {
			dir, store := testStore(t)
			active := filepath.Join(dir, activeLog)
			sentinel := filepath.Join(filepath.Dir(dir), "outside")
			if err := os.WriteFile(sentinel, []byte("sentinel"), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(sentinel, active)
			case "hardlink":
				err = os.Link(sentinel, active)
			case "open-permissions":
				err = os.WriteFile(active, nil, 0600)
				if err == nil {
					err = os.Chmod(active, 0644)
				}
			case "incomplete":
				err = os.WriteFile(active, []byte("{"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			event := Decision("test-run", time.Now(), policy.Result{Event: "test", Reason: "test"})
			event.Sequence = 1
			if err := store.Append([]Event{event}); err == nil {
				t.Fatalf("accepted %s log", kind)
			}
			data, err := os.ReadFile(sentinel)
			if err != nil || string(data) != "sentinel" {
				t.Fatalf("outside file changed: %q, %v", data, err)
			}
			if err := store.Read(nil, func(Event, []byte) error { return fmt.Errorf("unexpected record") }); err == nil {
				t.Fatalf("read accepted %s log", kind)
			}
		})
	}
}

func TestRotateOnNewWriteDay(t *testing.T) {
	dir, store := testStore(t)
	event := Decision("test-run", time.Unix(1, 0), policy.Result{Event: "test", Reason: "test_reason"})
	event.Sequence = 1
	if err := store.Append([]Event{event}); err != nil {
		t.Fatal(err)
	}
	yesterday := time.Now().Add(-24 * time.Hour)
	active := filepath.Join(dir, activeLog)
	if err := os.Chtimes(active, yesterday, yesterday); err != nil {
		t.Fatal(err)
	}
	event.Sequence = 2
	if err := store.Append([]Event{event}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, logName(1))); err != nil {
		t.Fatal(err)
	}
	var retained []int
	if err := store.Read(nil, collect(&retained)); err != nil || !slices.Equal(retained, []int{1, 2}) {
		t.Fatalf("retained %v, %v", retained, err)
	}
}
