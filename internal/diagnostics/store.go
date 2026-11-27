package diagnostics

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	activeLog     = "decisions.ndjson"
	maxBytes      = 10 << 20
	maxRecord     = 16 << 10
	rotations     = 3
	retention     = 7 * 24 * time.Hour
	directoryMode = 0700
	fileMode      = 0600
)

type Store struct {
	root  *os.Root
	limit int64
	now   func() time.Time
}

func Open(dir string, create bool) (*Store, error) {
	if !supported {
		return nil, errors.New("diagnostic permissions and locking are supported on Linux and macOS")
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	parent := filepath.Dir(absolute)
	canonical, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return nil, err
	}
	if canonical != parent {
		return nil, errors.New("state directory ancestry contains a symlink")
	}
	if absolute == parent {
		return nil, errors.New("state directory must be a private subdirectory")
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	name := filepath.Base(absolute)
	info, err := root.Lstat(name)
	if create && errors.Is(err, fs.ErrNotExist) {
		if err := root.Mkdir(name, directoryMode); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		info, err = root.Lstat(name)
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || !private(info) {
		return nil, errors.New("state directory must be a real directory owned by the current user with mode 0700")
	}
	state, err := root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	actual, err := state.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		state.Close()
		return nil, errors.New("state directory changed while being opened")
	}
	return &Store{root: state, limit: maxBytes, now: time.Now}, nil
}

func (store *Store) Close() error {
	return store.root.Close()
}

func (store *Store) regular(name string) (fs.FileInfo, error) {
	info, err := store.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !private(info) || !singleLink(info) {
		return nil, fmt.Errorf("%s must be an owner-only regular file with one link", name)
	}
	return info, nil
}

func (store *Store) open(name string, flags int) (*os.File, error) {
	info, err := store.regular(name)
	if errors.Is(err, fs.ErrNotExist) && flags&os.O_CREATE != 0 {
		file, createErr := store.root.OpenFile(name, flags|os.O_EXCL, fileMode)
		if !errors.Is(createErr, fs.ErrExist) {
			return file, createErr
		}
		info, err = store.regular(name)
	}
	if err != nil {
		return nil, err
	}
	file, err := store.root.OpenFile(name, flags&^os.O_CREATE|noFollow, fileMode)
	if err != nil {
		return nil, err
	}
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) || !private(actual) || !singleLink(actual) {
		file.Close()
		return nil, fmt.Errorf("%s changed while being opened", name)
	}
	return file, nil
}

func (store *Store) withLock(write bool, operation func() error) error {
	flags := os.O_RDONLY
	if write {
		flags = os.O_RDWR | os.O_CREATE
	}
	file, err := store.open("state.lock", flags)
	if !write && errors.Is(err, fs.ErrNotExist) {
		// An empty directory is valid. A writer always creates the lock before any log.
		if _, err := store.root.Lstat(activeLog); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		file, err = store.open("state.lock", flags)
	}
	if err != nil {
		return err
	}
	defer file.Close()
	if err := lockFile(file, write); err != nil {
		return err
	}
	return operation()
}

func logName(index int) string {
	if index == 0 {
		return activeLog
	}
	return fmt.Sprintf("%s.%d", activeLog, index)
}

type logFile struct {
	name string
	info fs.FileInfo
}

func (store *Store) files(prune bool) ([]logFile, error) {
	var logs []logFile
	cutoff := store.now().Add(-retention)
	for index := rotations; index >= 0; index-- {
		name := logName(index)
		info, err := store.regular(name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, err
		case !logDay(info.ModTime()).After(cutoff):
			if prune {
				if err := store.root.Remove(name); err != nil {
					return nil, err
				}
			}
		case info.Size() > store.limit:
			return nil, fmt.Errorf("%s exceeds the log size limit", name)
		default:
			logs = append(logs, logFile{name, info})
		}
	}
	return logs, nil
}

// Bucket by write day so synthetic timestamps never affect log retention.
func logDay(written time.Time) time.Time {
	return written.UTC().Truncate(24 * time.Hour)
}

func (store *Store) rotate() error {
	for index := rotations - 1; index >= 0; index-- {
		if err := store.root.Rename(logName(index), logName(index+1)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Append writes a batch under one process-shared lock. An interrupted batch has no completion record.
func (store *Store) Append(events []Event) error {
	return store.withLock(true, func() error {
		logs, err := store.files(true)
		if err != nil {
			return err
		}
		if len(logs) != 0 {
			last := logs[len(logs)-1]
			if last.name == activeLog && last.info.Size() != 0 &&
				!logDay(last.info.ModTime()).Equal(logDay(store.now())) {
				if err := store.rotate(); err != nil {
					return err
				}
			}
		}
		name := activeLog
		file, err := store.open(name, os.O_RDWR|os.O_CREATE|os.O_APPEND)
		if err != nil {
			return err
		}
		defer func() { file.Close() }()
		size, err := file.Seek(0, io.SeekEnd)
		if err != nil {
			return err
		}
		if size != 0 {
			var tail [1]byte
			if _, err := file.ReadAt(tail[:], size-1); err != nil || tail[0] != '\n' {
				return errors.New("decision log ends in an incomplete record")
			}
		}
		for _, event := range events {
			row, err := json.Marshal(event)
			if err != nil {
				return err
			}
			row = append(row, '\n')
			if len(row) > maxRecord || int64(len(row)) > store.limit {
				return errors.New("decision record exceeds the log size limit")
			}
			if size+int64(len(row)) > store.limit {
				if err := file.Sync(); err != nil {
					return err
				}
				if err := file.Close(); err != nil {
					return err
				}
				if err := store.rotate(); err != nil {
					return err
				}
				next, err := store.open(name, os.O_RDWR|os.O_CREATE|os.O_APPEND)
				if err != nil {
					return err
				}
				file, size = next, 0
			}
			if _, err := file.Write(row); err != nil {
				return errors.Join(err, file.Truncate(size))
			}
			size += int64(len(row))
		}
		return file.Sync()
	})
}

type position struct {
	info   fs.FileInfo
	offset int64
	first  [sha256.Size]byte
}

type Cursor struct {
	positions []position
}

// Read visits retained records in order, with an optional cursor for following rotations.
func (store *Store) Read(cursor *Cursor, visit func(Event, []byte) error) error {
	return store.withLock(false, func() error {
		logs, err := store.files(false)
		if err != nil {
			return err
		}
		positions := make([]position, 0, len(logs))
		for _, log := range logs {
			pos, err := store.readLog(log, cursor, visit)
			if err != nil {
				return err
			}
			positions = append(positions, pos)
		}
		if cursor != nil {
			cursor.positions = positions
		}
		return nil
	})
}

func (store *Store) readLog(log logFile, cursor *Cursor, visit func(Event, []byte) error) (position, error) {
	pos := position{info: log.info}
	file, err := store.open(log.name, os.O_RDONLY)
	if err != nil {
		return pos, err
	}
	defer file.Close()

	reader := bufio.NewReaderSize(file, maxRecord)
	if cursor != nil && log.info.Size() > 0 {
		first, err := reader.ReadSlice('\n')
		if err != nil {
			return pos, fmt.Errorf("%s: oversized, unreadable, or incomplete first record", log.name)
		}
		pos.first = sha256.Sum256(first)
		for _, previous := range cursor.positions {
			if os.SameFile(previous.info, log.info) && previous.first == pos.first && previous.offset <= log.info.Size() {
				pos.offset = previous.offset
				break
			}
		}
		if _, err := file.Seek(pos.offset, io.SeekStart); err != nil {
			return pos, err
		}
		reader.Reset(file)
	}
	for {
		row, err := reader.ReadSlice('\n')
		if err == io.EOF && len(row) == 0 {
			return pos, nil
		}
		if err != nil {
			return pos, fmt.Errorf("%s at byte %d: oversized, unreadable, or incomplete record", log.name, pos.offset)
		}
		var event Event
		if err := json.Unmarshal(row, &event); err != nil || event.SchemaVersion != 1 ||
			event.Mode != "simulation" || event.Event == "" || event.Timestamp.IsZero() || event.RunID == "" ||
			event.Sequence < 1 || (event.Severity != "info" && event.Severity != "warn") || bytes.ContainsRune(row, '\r') {
			return pos, fmt.Errorf("%s at byte %d: malformed decision record", log.name, pos.offset)
		}
		if err := visit(event, row); err != nil {
			return pos, err
		}
		pos.offset += int64(len(row))
	}
}
