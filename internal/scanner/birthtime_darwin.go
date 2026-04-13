package scanner

import (
	"os"
	"syscall"
	"time"
)

// getBirthTime returns the file creation time on macOS (st_birthtimespec).
func getBirthTime(fi os.FileInfo) time.Time {
	if fi == nil {
		return time.Time{}
	}
	if stat, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(stat.Birthtimespec.Sec, stat.Birthtimespec.Nsec)
	}
	return fi.ModTime()
}
