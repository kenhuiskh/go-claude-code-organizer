// Package history provides config history for undo/restore operations.
//
// Pattern: Copy-on-Write + Manifest.
// Before every CCO mutation (move/delete), backup the affected file and
// append an entry to manifest.jsonl.
//
// Only tracks CCO's own operations — external changes (Claude Code, VS Code,
// manual edits) are not tracked.
//
// NOTE: This package is currently dormant — it is not called by any live code
// path. Ported faithfully from src/history.mjs for future use.
package history

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ── Constants ─────────────────────────────────────────────────────────

var (
	home        = mustHomeDir()
	claudeDir   = filepath.Join(home, ".claude")
	historyDir  = filepath.Join(claudeDir, ".config-history")
	manifestPath = filepath.Join(historyDir, "manifest.jsonl")
)

func mustHomeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		panic("history: cannot determine home directory: " + err.Error())
	}
	return h
}

// ── Entry represents one manifest line ───────────────────────────────

// Entry is a single manifest record written for every CCO mutation.
type Entry struct {
	ID         string  `json:"id"`
	Ts         string  `json:"ts"`
	File       string  `json:"file"`
	Hash       string  `json:"hash"`
	Op         string  `json:"op"`
	Desc       string  `json:"desc"`
	Category   *string `json:"category"`
	ItemName   *string `json:"itemName"`
	DestPath   *string `json:"destPath"`
	Size       int     `json:"size"`
	BackupPath string  `json:"backupPath"`
}

// BackupOptions configures a BackupBeforeMutation call.
type BackupOptions struct {
	// Op is the operation type: "move", "delete", or "restore".
	Op string
	// Desc is a human-readable description.
	Desc string
	// DestPath is the destination path for moves (optional).
	DestPath string
	// Category is the item category (memory, skill, mcp, etc.) — optional.
	Category string
	// ItemName is the item display name — optional.
	ItemName string
}

// ── Backup before mutation ────────────────────────────────────────────

// BackupBeforeMutation backs up filePath before a CCO mutation and appends an
// entry to manifest.jsonl.  Returns nil if the file cannot be read (nothing to
// back up) or if an identical backup already exists (dedup).
// Corresponds to backupBeforeMutation() in src/history.mjs.
func BackupBeforeMutation(filePath string, opts BackupOptions) (*Entry, error) {
	// Read current content
	content, err := os.ReadFile(filePath)
	if err != nil {
		// File doesn't exist or unreadable — nothing to backup
		return nil, nil // nolint:nilerr
	}

	// Content hash for dedup (first 8 hex chars of SHA-256)
	sum := sha256.Sum256(content)
	hash := fmt.Sprintf("%x", sum[:4]) // 8 hex chars

	// Timestamps
	now := time.Now()
	ts := now.UTC().Format(time.RFC3339Nano)
	// Safe timestamp: replace colons and dots for use in filenames
	safeTs := strings.NewReplacer(":", "-", ".", "-").Replace(ts)

	// Relative path from ~/.claude/
	relPath, err := filepath.Rel(claudeDir, filePath)
	if err != nil {
		relPath = filePath // fallback
	}

	// Per-file history sub-directory mirrors the relative path
	histDir := filepath.Join(historyDir, relPath)
	if err := os.MkdirAll(histDir, 0o755); err != nil {
		return nil, fmt.Errorf("history: mkdir %s: %w", histDir, err)
	}

	// Determine file extension (default .md)
	ext := filepath.Ext(filePath)
	if ext == "" {
		ext = ".md"
	}
	backupName := fmt.Sprintf("%s_%s%s", safeTs, hash, ext)
	backupFullPath := filepath.Join(histDir, backupName)

	// Skip if identical backup already exists (dedup)
	if _, err := os.Stat(backupFullPath); err == nil {
		return nil, nil
	}

	if err := copyFileBytes(backupFullPath, content); err != nil {
		return nil, fmt.Errorf("history: copy backup: %w", err)
	}

	// Build manifest entry
	entry := Entry{
		ID:         fmt.Sprintf("%d_%s", now.UnixMilli(), hash),
		Ts:         ts,
		File:       relPath,
		Hash:       hash,
		Op:         opts.Op,
		Desc:       opts.Desc,
		Size:       len(content),
		BackupPath: mustRel(historyDir, backupFullPath),
	}
	if opts.Category != "" {
		c := opts.Category
		entry.Category = &c
	}
	if opts.ItemName != "" {
		n := opts.ItemName
		entry.ItemName = &n
	}
	if opts.DestPath != "" {
		dp := mustRel(claudeDir, opts.DestPath)
		entry.DestPath = &dp
	}

	// Append to manifest
	if err := os.MkdirAll(historyDir, 0o755); err != nil {
		return nil, fmt.Errorf("history: mkdir manifest dir: %w", err)
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("history: marshal entry: %w", err)
	}

	f, err := os.OpenFile(manifestPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("history: open manifest: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return nil, fmt.Errorf("history: write manifest: %w", err)
	}

	return &entry, nil
}

// ── Read history ──────────────────────────────────────────────────────

// GetHistory returns all manifest entries, newest-first.
// If filterFile is non-empty, only entries whose File field equals filterFile
// are returned.
// Corresponds to getHistory() in src/history.mjs.
func GetHistory(filterFile string) ([]Entry, error) {
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var entries []Entry
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue // skip malformed lines
		}
		entries = append(entries, e)
	}

	if filterFile != "" {
		var filtered []Entry
		for _, e := range entries {
			if e.File == filterFile {
				filtered = append(filtered, e)
			}
		}
		entries = filtered
	}

	// Reverse to newest-first
	for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
		entries[i], entries[j] = entries[j], entries[i]
	}
	return entries, nil
}

// ── Restore from history ──────────────────────────────────────────────

// RestoreResult is the return value for RestoreFromHistory.
type RestoreResult struct {
	OK           bool   `json:"ok"`
	Message      string `json:"message,omitempty"`
	Error        string `json:"error,omitempty"`
	RestoredPath string `json:"restoredPath,omitempty"`
}

// RestoreFromHistory restores a file from a history entry identified by entryID.
// Corresponds to restoreFromHistory() in src/history.mjs.
func RestoreFromHistory(entryID string) RestoreResult {
	entries, err := GetHistory("")
	if err != nil {
		return RestoreResult{OK: false, Error: fmt.Sprintf("cannot read history: %v", err)}
	}

	var entry *Entry
	for i := range entries {
		if entries[i].ID == entryID {
			entry = &entries[i]
			break
		}
	}
	if entry == nil {
		return RestoreResult{OK: false, Error: "history entry not found"}
	}

	backupFile := filepath.Join(historyDir, entry.BackupPath)
	if _, err := os.Stat(backupFile); err != nil {
		return RestoreResult{OK: false, Error: "backup file missing"}
	}

	targetFile := filepath.Join(claudeDir, entry.File)
	if err := os.MkdirAll(filepath.Dir(targetFile), 0o755); err != nil {
		return RestoreResult{OK: false, Error: fmt.Sprintf("mkdir failed: %v", err)}
	}

	backupData, err := os.ReadFile(backupFile)
	if err != nil {
		return RestoreResult{OK: false, Error: fmt.Sprintf("cannot read backup: %v", err)}
	}
	if err := copyFileBytes(targetFile, backupData); err != nil {
		return RestoreResult{OK: false, Error: fmt.Sprintf("restore failed: %v", err)}
	}

	ts, _ := time.Parse(time.RFC3339Nano, entry.Ts)
	return RestoreResult{
		OK:           true,
		Message:      fmt.Sprintf("Restored %s to version from %s", entry.File, ts.Local().Format("Jan 2, 2006 3:04:05 PM")),
		RestoredPath: targetFile,
	}
}

// ── Retention cleanup ─────────────────────────────────────────────────

// CleanupResult is the return value for CleanupHistory.
type CleanupResult struct {
	Deleted int `json:"deleted"`
}

const (
	day  = 24 * time.Hour
	week = 7 * day
)

// CleanupHistory removes old history entries following retention rules:
//   - Last 24h:    keep all
//   - Last 7 days: keep 1 per day per file
//   - Last 30 days: keep 1 per week per file
//   - Older:       delete
//
// Corresponds to cleanupHistory() in src/history.mjs.
func CleanupHistory() (CleanupResult, error) {
	entries, err := GetHistory("")
	if err != nil {
		return CleanupResult{}, err
	}
	if len(entries) == 0 {
		return CleanupResult{}, nil
	}

	now := time.Now()

	// keepIDs is the set of entry IDs to retain.
	keepIDs := make(map[string]bool)
	// seenKeys tracks day/week dedup keys to enforce "1 per day/week" rules.
	seenKeys := make(map[string]bool)

	for _, entry := range entries {
		ts, err := time.Parse(time.RFC3339Nano, entry.Ts)
		if err != nil {
			continue
		}
		age := now.Sub(ts)

		switch {
		case age < day:
			// Last 24 h: keep all
			keepIDs[entry.ID] = true

		case age < week:
			// Last 7 days: keep 1 per day per file
			dayKey := fmt.Sprintf("%s:%s", entry.File, ts.UTC().Format("2006-01-02"))
			if !seenKeys[dayKey] {
				seenKeys[dayKey] = true
				keepIDs[entry.ID] = true
			}

		case age < 30*day:
			// Last 30 days: keep 1 per week per file
			weekNum := int(age / week)
			weekKey := fmt.Sprintf("%s:week%d", entry.File, weekNum)
			if !seenKeys[weekKey] {
				seenKeys[weekKey] = true
				keepIDs[entry.ID] = true
			}
			// Older than 30 days: don't keep (no action needed)
		}
	}

	// entries is currently newest-first; reverse to chronological for rewrite
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Ts < entries[j].Ts
	})

	deleted := 0
	var surviving []Entry

	for _, entry := range entries {
		if keepIDs[entry.ID] {
			surviving = append(surviving, entry)
		} else {
			backupFile := filepath.Join(historyDir, entry.BackupPath)
			_ = os.Remove(backupFile) // best-effort
			deleted++
		}
	}

	// Rewrite manifest only when something was deleted
	if deleted > 0 {
		var sb strings.Builder
		for _, e := range surviving {
			line, err := json.Marshal(e)
			if err != nil {
				continue
			}
			sb.Write(line)
			sb.WriteByte('\n')
		}
		if err := os.WriteFile(manifestPath, []byte(sb.String()), 0o644); err != nil {
			return CleanupResult{Deleted: deleted}, fmt.Errorf("history: rewrite manifest: %w", err)
		}
	}

	return CleanupResult{Deleted: deleted}, nil
}

// ── Internal helpers ──────────────────────────────────────────────────

// copyFileBytes writes data to dest, creating or truncating the file.
func copyFileBytes(dest string, data []byte) error {
	return os.WriteFile(dest, data, 0o644)
}

// mustRel returns the relative path from base to target, falling back to target.
func mustRel(base, target string) string {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return target
	}
	return rel
}
