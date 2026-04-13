package scanner

import (
	"os"
	"syscall"
	"time"
)

// getBirthTime returns the file creation time on Windows (ftCreationTime).
func getBirthTime(fi os.FileInfo) time.Time {
	if fi == nil {
		return time.Time{}
	}
	if stat, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return time.Unix(0, stat.CreationTime.Nanoseconds())
	}
	return fi.ModTime()
}
