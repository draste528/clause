//go:build linux || darwin

package diagnostics

import (
	"io/fs"
	"os"
	"syscall"
)

const supported = true

const noFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func private(info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	mode := fs.FileMode(fileMode)
	if info.IsDir() {
		mode = directoryMode
	}
	return ok && stat.Uid == uint32(os.Geteuid()) &&
		info.Mode()&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) == mode
}

func singleLink(info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1
}

func lockFile(file *os.File, write bool) error {
	mode := syscall.LOCK_SH
	if write {
		mode = syscall.LOCK_EX
	}
	for {
		err := syscall.Flock(int(file.Fd()), mode)
		if err != syscall.EINTR {
			return err
		}
	}
}
