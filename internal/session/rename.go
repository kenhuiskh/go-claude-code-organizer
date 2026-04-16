package session

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RenameSession patches the aiTitle field in the first matching JSONL line of
// the session file. It scans the first 50 lines for any object containing
// "aiTitle" and rewrites that line with the new title. If no such line is
// found, it prepends a new {"aiTitle":"..."} line so the title is always set.
//
// The write is atomic: a temp file is written alongside the original, then
// renamed over it.
func RenameSession(filePath, newTitle string) error {
	newTitle = strings.TrimSpace(newTitle)
	if newTitle == "" {
		return fmt.Errorf("title must not be empty")
	}

	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open session: %w", err)
	}
	defer f.Close()

	var lines []string
	patched := false
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4*1024*1024), 4*1024*1024)

	for lineNum := 0; scanner.Scan(); lineNum++ {
		line := scanner.Text()

		if !patched && lineNum < 50 {
			var obj map[string]interface{}
			if json.Unmarshal([]byte(line), &obj) == nil {
				if _, hasTitle := obj["aiTitle"]; hasTitle {
					obj["aiTitle"] = newTitle
					patched, line, err = marshalLine(obj)
					if err != nil {
						return fmt.Errorf("marshal patched line: %w", err)
					}
				}
			}
		}

		lines = append(lines, line)
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read session: %w", err)
	}

	// No existing aiTitle found — prepend a standalone record so the scanner
	// picks it up on the next read (it checks top-level "aiTitle" in each line).
	if !patched {
		titleLine, err := json.Marshal(map[string]string{"aiTitle": newTitle})
		if err != nil {
			return fmt.Errorf("marshal title line: %w", err)
		}
		lines = append([]string{string(titleLine)}, lines...)
	}

	// Atomic write via temp file in the same directory.
	dir := filepath.Dir(filePath)
	tmp, err := os.CreateTemp(dir, ".rename-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()

	w := bufio.NewWriter(tmp)
	for _, l := range lines {
		if _, err := fmt.Fprintln(w, l); err != nil {
			tmp.Close()
			os.Remove(tmpPath)
			return fmt.Errorf("write temp file: %w", err)
		}
	}
	if err := w.Flush(); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("flush temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := os.Rename(tmpPath, filePath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("replace session file: %w", err)
	}

	return nil
}

func marshalLine(obj map[string]interface{}) (bool, string, error) {
	b, err := json.Marshal(obj)
	if err != nil {
		return false, "", err
	}
	return true, string(b), nil
}
