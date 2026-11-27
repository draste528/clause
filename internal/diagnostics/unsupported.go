//go:build !linux && !darwin

package diagnostics

import (
	"errors"
	"io/fs"
	"os"
)

const supported = false

const noFollow = 0

func private(fs.FileInfo) bool { return false }

func singleLink(fs.FileInfo) bool { return false }

func lockFile(*os.File, bool) error {
	return errors.New("diagnostic file permissions and locking are supported on Linux and macOS")
}
