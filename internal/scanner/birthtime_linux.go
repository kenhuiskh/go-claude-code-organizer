package scanner

import (
	"os"
	"time"
)

// getBirthTime returns the file creation time on Linux.
// Linux doesn't expose birthtime via Go's stdlib, so we fall back to ModTime.
func getBirthTime(fi os.FileInfo) time.Time {
	if fi == nil {
		return time.Time{}
	}
	return fi.ModTime()
}
