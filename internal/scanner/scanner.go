// Package scanner implements the discovery engine for Claude Code customizations.
// It reads ~/.claude/ across Global + Project scopes and builds the full item inventory.
// This is a port of src/scanner.mjs from the Node.js implementation.
package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// ── Constants ─────────────────────────────────────────────────────────

var (
	home       = mustHomeDir()
	claudeDir  = filepath.Join(home, ".claude")
	managedDir = func() string {
		if runtime.GOOS == "darwin" {
			return "/Library/Application Support/ClaudeCode"
		}
		return "/etc/claude-code"
	}()
)

func mustHomeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		panic("cannot determine home directory: " + err.Error())
	}
	return h
}

// ── Data types ────────────────────────────────────────────────────────

// Scope represents a Claude Code scope (global or project).
type Scope struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	Type             string  `json:"type"`
	Tag              string  `json:"tag"`
	ParentID         *string `json:"parentId"`
	ClaudeProjectDir *string `json:"claudeProjectDir"`
	RepoDir          *string `json:"repoDir"`
}

// Item represents a single scanned item (memory, skill, MCP server, etc.).
// All fields use omitempty so the JSON shape stays compact for categories that
// don't populate every field.
type Item struct {
	Category    string `json:"category"`
	ScopeID     string `json:"scopeId"`
	Name        string `json:"name"`
	FileName    string `json:"fileName"`
	Description string `json:"description"`
	SubType     string `json:"subType"`
	Size        string `json:"size"`
	SizeBytes   int64  `json:"sizeBytes"`
	FileCount   int    `json:"fileCount,omitempty"`
	Mtime       string `json:"mtime"`
	Ctime       string `json:"ctime"`
	Path        string `json:"path"`

	// Optional fields depending on category
	Locked           bool        `json:"locked,omitempty"`
	Deletable        bool        `json:"deletable,omitempty"`
	Bundle           string      `json:"bundle,omitempty"`
	ApprovalState    string      `json:"approvalState,omitempty"`
	McpConfig        interface{} `json:"mcpConfig,omitempty"`
	ClaudeJSONProjKey string     `json:"claudeJsonProjectKey,omitempty"`
	Value            interface{} `json:"value,omitempty"`
	ValueType        string      `json:"valueType,omitempty"`
	SourceFile       string      `json:"sourceFile,omitempty"`
	SourceTier       string      `json:"sourceTier,omitempty"`
	SettingGroup     string      `json:"settingGroup,omitempty"`
}

// EnterpriseMCP describes enterprise MCP exclusive control mode.
type EnterpriseMCP struct {
	Active      bool     `json:"active"`
	Path        *string  `json:"path"`
	ServerCount int      `json:"serverCount"`
	ServerNames []string `json:"serverNames"`
	PolicyOnly  bool     `json:"policyOnly,omitempty"`
}

// ScanResult is the top-level response from Scan().
// Shape matches src/server.mjs GET /api/scan response.
type ScanResult struct {
	Scopes        []Scope           `json:"scopes"`
	Items         []Item            `json:"items"`
	Counts        map[string]int    `json:"counts"`
	EnterpriseMcp EnterpriseMCP     `json:"enterpriseMcp"`
	OS            string            `json:"os"`
	WslDistro     string            `json:"wslDistro"`
}

// McpPolicy holds MCP allowlist/denylist policy.
type McpPolicy struct {
	Allowlist []map[string]interface{} `json:"allowlist"`
	Denylist  []map[string]interface{} `json:"denylist"`
}

// ── Helpers ───────────────────────────────────────────────────────────

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func safeReadFile(p string) (string, bool) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func safeStat(p string) (os.FileInfo, bool) {
	fi, err := os.Stat(p)
	if err != nil {
		return nil, false
	}
	return fi, true
}

func formatSize(bytes int64) string {
	if bytes == 0 {
		return "0B"
	}
	const kb = 1024
	const mb = 1024 * 1024
	const gb = 1024 * 1024 * 1024
	switch {
	case bytes < kb:
		return fmt.Sprintf("%dB", bytes)
	case bytes < mb:
		return fmt.Sprintf("%.1fK", float64(bytes)/kb)
	case bytes < gb:
		return fmt.Sprintf("%.1fMB", float64(bytes)/mb)
	default:
		return fmt.Sprintf("%.1fGB", float64(bytes)/gb)
	}
}

// formatTime formats a time.Time to "2006-01-02T15:04" (matches JS .toISOString().slice(0,16)).
func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04")
}

// parseFrontmatter extracts key: value pairs from YAML-style frontmatter delimited by ---.
func parseFrontmatter(content string) map[string]string {
	fm := make(map[string]string)
	if content == "" {
		return fm
	}
	// Split on --- delimiter
	parts := strings.SplitN(content, "---", 3)
	if len(parts) < 3 {
		return fm
	}
	// parts[1] is the frontmatter block
	for _, line := range strings.Split(parts[1], "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if key != "" {
			fm[key] = val
		}
	}
	return fm
}

// isGlobalClaudeDir returns true when the scope's repoDir is HOME (so its .claude/ == ~/.claude/).
func isGlobalClaudeDir(scope Scope) bool {
	if scope.RepoDir == nil {
		return false
	}
	return filepath.Join(*scope.RepoDir, ".claude") == claudeDir
}

// ── Settings overrides ────────────────────────────────────────────────

// getSettingsOverrides reads merged user settings from settings.json + settings.local.json once.
func getSettingsOverrides() map[string]interface{} {
	merged := make(map[string]interface{})
	for _, f := range []string{"settings.json", "settings.local.json"} {
		content, ok := safeReadFile(filepath.Join(claudeDir, f))
		if !ok {
			continue
		}
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(content), &m); err != nil {
			continue
		}
		for k, v := range m {
			merged[k] = v
		}
	}
	return merged
}

// ── Path decoding ─────────────────────────────────────────────────────

// ResolveEncodedProjectPath resolves an encoded Claude project dir name back to a
// real filesystem path via DFS backtracking.
//
// Claude Code encodes project paths by replacing path separators (/) with hyphens (-),
// prepending a leading -, and also converting underscores (_) to hyphens. This makes
// the encoding lossy — "my-project" and "my_project" both encode to the same string.
//
// Strategy: starting from root, greedily try the longest matching directory at each
// level by listing actual entries on disk, normalising both the candidate and the
// encoded segment to lowercase with _ replaced by -.
//
// Example: "-home-user-mycompany-repo1" → "/home/user/mycompany/repo1"
// Example: "-Users-alice-My_Projects-tool" → "/Users/alice/My_Projects/tool"
func ResolveEncodedProjectPath(encoded string) (string, error) {
	return resolveEncodedProjectPathFrom(encoded, "/")
}

func chooseResolutionRoot(segments []string, fsRoot string) (string, int) {
	rootPath := fsRoot
	startIdx := 0

	// Windows: "c--Users-user-Desktop-project" -> drive letter "c", then empty "", then rest
	if runtime.GOOS == "windows" && len(segments) >= 2 && len(segments[0]) == 1 && segments[1] == "" {
		rootPath = strings.ToUpper(segments[0]) + `:\`
		startIdx = 2
	}

	// Fast path for the common case: encoded project dirs are absolute paths under HOME.
	// Starting from HOME avoids recursively walking the whole filesystem from "/".
	if fsRoot == string(filepath.Separator) && runtime.GOOS != "windows" {
		homeSlash := strings.Trim(filepath.ToSlash(home), "/")
		if homeSlash != "" {
			homeParts := strings.Split(homeSlash, "/")
			match := len(segments) >= len(homeParts)
			for i := range homeParts {
				if !strings.EqualFold(strings.ReplaceAll(segments[i], "_", "-"), strings.ReplaceAll(homeParts[i], "_", "-")) {
					match = false
					break
				}
			}
			if match {
				return home, len(homeParts)
			}
		}
	}

	return rootPath, startIdx
}

// resolveEncodedProjectPathFrom is the testable form of ResolveEncodedProjectPath
// that accepts an explicit filesystem root (used by tests to avoid walking /var/folders).
func resolveEncodedProjectPathFrom(encoded, fsRoot string) (string, error) {
	log.Printf("[RESOLVE] Starting resolution of encoded path: %q", encoded)
	// Strip leading "-" then split
	stripped := strings.TrimPrefix(encoded, "-")
	segments := strings.Split(stripped, "-")

	rootPath, startIdx := chooseResolutionRoot(segments, fsRoot)

	// norm normalises a string for ambiguity-tolerant comparison:
	// lowercase + replace underscores with hyphens.
	norm := func(s string) string {
		return strings.ReplaceAll(strings.ToLower(s), "_", "-")
	}

	// visited tracks paths we've seen to prevent symlink loops.
	// Maps the realpath of a directory to true if we've already visited it.
	visited := make(map[string]bool)

	// resolve does DFS over the filesystem to find the real path.
	// currentPath is the path built so far; i is the index into segments we still need to match.
	var resolveDepth int
	var resolve func(currentPath string, i int) (string, bool)
	resolve = func(currentPath string, i int) (string, bool) {
		resolveDepth++
		defer func() { resolveDepth-- }()

		log.Printf("[RESOLVE] depth=%d i=%d currentPath=%q", resolveDepth, i, currentPath)

		// Check for symlink loops: resolve to real path and see if we've visited it
		realPath, err := filepath.EvalSymlinks(currentPath)
		if err == nil && realPath != currentPath {
			log.Printf("[RESOLVE] Symlink detected at %q -> %q", currentPath, realPath)
			if visited[realPath] {
				log.Printf("[RESOLVE] Symlink loop detected at %q (real: %q)", currentPath, realPath)
				return "", false
			}
			visited[realPath] = true
		} else if err == nil {
			// Not a symlink, still track it
			if visited[realPath] {
				log.Printf("[RESOLVE] Circular directory reference at %q", currentPath)
				return "", false
			}
			visited[realPath] = true
		}

		if i >= len(segments) {
			if fileExists(currentPath) {
				return currentPath, true
			}
			return "", false
		}

		entries, err := os.ReadDir(currentPath)
		if err != nil {
			log.Printf("[RESOLVE] ReadDir error at depth=%d: %v", resolveDepth, err)
			return "", false
		}

		log.Printf("[RESOLVE] ReadDir returned %d entries", len(entries))

		// Build a map: normalised name → list of actual names on disk.
		// Multiple real names can normalise to the same key (e.g. "my-proj" and "my_proj").
		entryMap := make(map[string][]string)
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			key := norm(e.Name())
			entryMap[key] = append(entryMap[key], e.Name())
		}

		// Try longest match first (greedy), then backtrack.
		// "end" is the exclusive upper bound of the segment slice we're trying to consume.
		for end := len(segments); end > i; end-- {
			// Build the normalised candidate by joining segments[i:end] with "-".
			candidate := norm(strings.Join(segments[i:end], "-"))
			matches, ok := entryMap[candidate]
			if !ok {
				continue
			}
			log.Printf("[RESOLVE] Trying candidate %q with %d matches", candidate, len(matches))
			for _, actualName := range matches {
				nextPath := filepath.Join(currentPath, actualName)
				log.Printf("[RESOLVE] Recursing into %q", nextPath)
				if result, found := resolve(nextPath, end); found {
					return result, true
				}
			}
		}

		return "", false
	}

	result, found := resolve(rootPath, startIdx)
	if !found {
		log.Printf("[RESOLVE] Failed to resolve encoded path %q", encoded)
		return "", fmt.Errorf("cannot resolve encoded path %q", encoded)
	}
	log.Printf("[RESOLVE] Successfully resolved to %q", result)
	return result, nil
}

// ── Scope discovery ───────────────────────────────────────────────────

// discoverScopes scans ~/.claude/projects/ and returns all scope objects.
func discoverScopes() ([]Scope, error) {
	log.Printf("[DISCOVER] Starting scope discovery")
	globalID := "global"
	scopes := []Scope{
		{
			ID:               "global",
			Name:             "Global",
			Type:             "global",
			Tag:              "applies everywhere",
			ParentID:         nil,
			ClaudeProjectDir: nil,
			RepoDir:          nil,
		},
	}

	projectsDir := filepath.Join(claudeDir, "projects")
	log.Printf("[DISCOVER] Projects dir: %s", projectsDir)
	if !fileExists(projectsDir) {
		log.Printf("[DISCOVER] Projects dir does not exist")
		return scopes, nil
	}

	log.Printf("[DISCOVER] Reading project directories")
	entries, err := os.ReadDir(projectsDir)
	if err != nil {
		log.Printf("[DISCOVER] Error reading projects dir: %v", err)
		return scopes, nil
	}
	log.Printf("[DISCOVER] Found %d entries in projects dir", len(entries))

	type projectEntry struct {
		encodedName      string
		realPath         string
		shortName        string
		claudeProjectDir string
	}
	var projectEntries []projectEntry

	for idx, d := range entries {
		if !d.IsDir() {
			continue
		}

		log.Printf("[DISCOVER] Processing entry %d/%d: %s", idx+1, len(entries), d.Name())
		realPath, err := ResolveEncodedProjectPath(d.Name())
		if err != nil {
			// Skip dirs we can't decode (e.g. temp or malformed names)
			log.Printf("[DISCOVER] Failed to resolve %s: %v", d.Name(), err)
			continue
		}
		log.Printf("[DISCOVER] Resolved %s -> %s", d.Name(), realPath)

		shortName := filepath.Base(realPath)
		projectDir := filepath.Join(projectsDir, d.Name())

		// Include project only if it has content beyond .DS_Store
		dirEntries, err := os.ReadDir(projectDir)
		if err != nil {
			log.Printf("[DISCOVER] Could not read project dir %s: %v", projectDir, err)
			continue
		}
		hasContent := false
		for _, e := range dirEntries {
			if e.Name() != ".DS_Store" {
				hasContent = true
				break
			}
		}
		if !hasContent {
			log.Printf("[DISCOVER] Project dir %s has no content", projectDir)
			continue
		}

		log.Printf("[DISCOVER] Adding project scope: %s (%s)", shortName, realPath)
		projectEntries = append(projectEntries, projectEntry{
			encodedName:      d.Name(),
			realPath:         realPath,
			shortName:        shortName,
			claudeProjectDir: projectDir,
		})
	}

	log.Printf("[DISCOVER] Found %d valid project entries", len(projectEntries))

	// Sort by path depth (shallower first) then alphabetically
	sort.Slice(projectEntries, func(i, j int) bool {
		di := strings.Count(projectEntries[i].realPath, string(filepath.Separator))
		dj := strings.Count(projectEntries[j].realPath, string(filepath.Separator))
		if di != dj {
			return di < dj
		}
		return projectEntries[i].realPath < projectEntries[j].realPath
	})

	for _, entry := range projectEntries {
		e := entry // capture loop var
		cpd := e.claudeProjectDir
		rd := e.realPath
		scopes = append(scopes, Scope{
			ID:               e.encodedName,
			Name:             e.shortName,
			Type:             "project",
			Tag:              "project",
			ParentID:         &globalID,
			ClaudeProjectDir: &cpd,
			RepoDir:          &rd,
		})
	}

	return scopes, nil
}

// ── Skill bundle detection ────────────────────────────────────────────

type bundleInfo struct {
	Source     string
	SourceType string
}

// loadSkillBundles reads skills-lock.json files and returns a map of skillName → bundleInfo.
func loadSkillBundles(repoDir *string) map[string]bundleInfo {
	bundles := make(map[string]bundleInfo)

	var lockPaths []string
	if repoDir != nil {
		lockPaths = append(lockPaths, filepath.Join(*repoDir, "skills-lock.json"))
	}
	lockPaths = append(lockPaths, filepath.Join(home, ".agents", ".skill-lock.json"))

	for _, lockPath := range lockPaths {
		content, ok := safeReadFile(lockPath)
		if !ok {
			continue
		}
		var lock struct {
			Skills map[string]struct {
				Source     string `json:"source"`
				SourceType string `json:"sourceType"`
			} `json:"skills"`
		}
		if err := json.Unmarshal([]byte(content), &lock); err != nil {
			continue
		}
		for name, entry := range lock.Skills {
			if _, exists := bundles[name]; !exists && entry.Source != "" {
				st := entry.SourceType
				if st == "" {
					st = "unknown"
				}
				bundles[name] = bundleInfo{Source: entry.Source, SourceType: st}
			}
		}
	}
	return bundles
}

// ── Item scanners ─────────────────────────────────────────────────────

func scanMemories(scope Scope, settings map[string]interface{}) []Item {
	var memDir string
	customMemDir, _ := settings["autoMemoryDirectory"].(string)

	if scope.ID == "global" {
		memDir = filepath.Join(claudeDir, "memory")
	} else if customMemDir != "" {
		repoDir := ""
		if scope.RepoDir != nil {
			repoDir = *scope.RepoDir
		}
		if repoDir == "" {
			wd, _ := os.Getwd()
			repoDir = wd
		}
		memDir = filepath.Join(repoDir, customMemDir)
	} else {
		if scope.ClaudeProjectDir == nil {
			return nil
		}
		memDir = filepath.Join(*scope.ClaudeProjectDir, "memory")
	}

	if !fileExists(memDir) {
		return nil
	}

	entries, err := os.ReadDir(memDir)
	if err != nil {
		return nil
	}

	var items []Item
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") || e.Name() == "MEMORY.md" {
			continue
		}
		fullPath := filepath.Join(memDir, e.Name())
		fi, hasFI := safeStat(fullPath)
		content, _ := safeReadFile(fullPath)
		fm := parseFrontmatter(content)

		name := fm["name"]
		if name == "" {
			name = strings.TrimSuffix(e.Name(), ".md")
		}
		sz := int64(0)
		mtime, ctime := "", ""
		if hasFI {
			sz = fi.Size()
			mtime = formatTime(fi.ModTime())
			// Go's os.FileInfo doesn't expose birthtime portably; use ModTime as fallback
			ctime = formatTime(getBirthTime(fi))
		}

		items = append(items, Item{
			Category:    "memory",
			ScopeID:     scope.ID,
			Name:        name,
			FileName:    e.Name(),
			Description: fm["description"],
			SubType:     coalesce(fm["type"], "memory"),
			Size:        formatSize(sz),
			SizeBytes:   sz,
			Mtime:       mtime,
			Ctime:       ctime,
			Path:        fullPath,
		})
	}
	return items
}

func scanSkills(scope Scope) []Item {
	var skillDirs []string

	if scope.ID == "global" {
		dir := filepath.Join(claudeDir, "skills")
		if fileExists(dir) {
			skillDirs = append(skillDirs, dir)
		}
		managedSkills := filepath.Join(managedDir, ".claude", "skills")
		if fileExists(managedSkills) {
			skillDirs = append(skillDirs, managedSkills)
		}
	} else if scope.RepoDir != nil && !isGlobalClaudeDir(scope) {
		dir := filepath.Join(*scope.RepoDir, ".claude", "skills")
		if fileExists(dir) {
			skillDirs = append(skillDirs, dir)
		}
	}

	bundleMap := loadSkillBundles(scope.RepoDir)

	var items []Item
	for _, skillsRoot := range skillDirs {
		entries, err := os.ReadDir(skillsRoot)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			// Support both real dirs and symlinks pointing to dirs
			isDir := entry.IsDir()
			if !isDir && entry.Type()&os.ModeSymlink != 0 {
				// Resolve symlink
				resolved, err := filepath.EvalSymlinks(filepath.Join(skillsRoot, entry.Name()))
				if err == nil {
					fi, err := os.Stat(resolved)
					if err == nil && fi.IsDir() {
						isDir = true
					}
				}
			}
			if !isDir {
				continue
			}
			if entry.Name() == "private" {
				continue
			}

			skillDir := filepath.Join(skillsRoot, entry.Name())
			skillMd := filepath.Join(skillDir, "SKILL.md")
			if !fileExists(skillMd) {
				continue
			}

			fi, hasFI := safeStat(skillMd)
			content, _ := safeReadFile(skillMd)

			// Extract description: first meaningful paragraph line after the heading
			description := ""
			if content != "" {
				pastHeading := false
				for _, line := range strings.Split(content, "\n") {
					trimmed := strings.TrimSpace(line)
					if strings.HasPrefix(trimmed, "# ") {
						pastHeading = true
						continue
					}
					if !pastHeading {
						continue
					}
					if trimmed == "" {
						continue
					}
					if strings.HasPrefix(trimmed, "```") ||
						strings.HasPrefix(trimmed, "-") ||
						strings.HasPrefix(trimmed, "|") {
						continue
					}
					// skip "name: foo" style lines
					if matched := matchWordColon(trimmed); matched {
						continue
					}
					if strings.HasPrefix(trimmed, "##") {
						continue
					}
					if len(trimmed) > 120 {
						description = trimmed[:120]
					} else {
						description = trimmed
					}
					break
				}
			}

			// Count files and total size in skill directory
			allFiles, _ := os.ReadDir(skillDir)
			fileCount := 0
			var totalSize int64
			for _, f := range allFiles {
				if f.IsDir() {
					continue
				}
				fileCount++
				if fs, ok := safeStat(filepath.Join(skillDir, f.Name())); ok {
					totalSize += fs.Size()
				}
			}

			mtime, ctime := "", ""
			if hasFI {
				mtime = formatTime(fi.ModTime())
				ctime = formatTime(getBirthTime(fi))
			}

			bundle := ""
			if bi, ok := bundleMap[entry.Name()]; ok {
				bundle = bi.Source
			}

			items = append(items, Item{
				Category:    "skill",
				ScopeID:     scope.ID,
				Name:        entry.Name(),
				FileName:    entry.Name(),
				Description: description,
				SubType:     "skill",
				Size:        formatSize(totalSize),
				SizeBytes:   totalSize,
				FileCount:   fileCount,
				Mtime:       mtime,
				Ctime:       ctime,
				Path:        skillDir,
				Bundle:      bundle,
			})
		}
	}
	return items
}

// matchWordColon returns true if a line looks like "word: value" (frontmatter-style).
func matchWordColon(s string) bool {
	for i, r := range s {
		if r == ':' {
			return i > 0 && i < len(s)-1
		}
		if !isWordChar(r) {
			return false
		}
	}
	return false
}

func isWordChar(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_'
}

func scanMcpServers(scope Scope) []Item {
	var items []Item

	type mcpSource struct {
		path  string
		label string
	}
	var mcpPaths []mcpSource

	if scope.ID == "global" {
		mcpPaths = append(mcpPaths,
			mcpSource{filepath.Join(claudeDir, ".mcp.json"), "global"},
			mcpSource{filepath.Join(home, ".mcp.json"), "global"},
			mcpSource{filepath.Join(managedDir, "managed-mcp.json"), "managed"},
		)
	} else if scope.RepoDir != nil {
		repoMcp := filepath.Join(*scope.RepoDir, ".mcp.json")
		if fileExists(repoMcp) {
			mcpPaths = append(mcpPaths, mcpSource{repoMcp, scope.Type})
		}
	}

	// Scan ~/.claude.json for user-scope and project-scope MCP servers
	claudeJSONPath := filepath.Join(home, ".claude.json")
	claudeJSONContent, claudeJSONOK := safeReadFile(claudeJSONPath)
	var claudeJSONStat os.FileInfo
	if claudeJSONOK {
		claudeJSONStat, _ = safeStat(claudeJSONPath)
	}

	if claudeJSONOK && claudeJSONContent != "" {
		var claudeJSON map[string]interface{}
		if err := json.Unmarshal([]byte(claudeJSONContent), &claudeJSON); err == nil {
			// User-scope MCP servers (global scope)
			if scope.ID == "global" {
				if mcpServers, ok := claudeJSON["mcpServers"].(map[string]interface{}); ok {
					for name, cfgRaw := range mcpServers {
						serverConfig, ok := cfgRaw.(map[string]interface{})
						if !ok {
							continue
						}
						desc := buildMcpDesc(serverConfig)
						cfgBytes := int64(len(marshalJSON(serverConfig)))
						items = append(items, Item{
							Category:    "mcp",
							ScopeID:     scope.ID,
							Name:        name,
							FileName:    ".claude.json",
							Description: coalesce(desc, "(HTTP MCP)"),
							SubType:     "mcp",
							Size:        formatSize(cfgBytes),
							SizeBytes:   cfgBytes,
							Mtime:       statMtime(claudeJSONStat),
							Ctime:       statCtime(claudeJSONStat),
							Path:        claudeJSONPath,
							McpConfig:   serverConfig,
						})
					}
				}
			}
			// Project-scope MCP servers
			if scope.RepoDir != nil {
				if projects, ok := claudeJSON["projects"].(map[string]interface{}); ok {
					if projRaw, ok := projects[*scope.RepoDir].(map[string]interface{}); ok {
						if mcpServers, ok := projRaw["mcpServers"].(map[string]interface{}); ok {
							for name, cfgRaw := range mcpServers {
								serverConfig, ok := cfgRaw.(map[string]interface{})
								if !ok {
									continue
								}
								desc := buildMcpDesc(serverConfig)
								cfgBytes := int64(len(marshalJSON(serverConfig)))
								items = append(items, Item{
									Category:          "mcp",
									ScopeID:           scope.ID,
									Name:              name,
									FileName:          ".claude.json",
									Description:       coalesce(desc, "(HTTP MCP)"),
									SubType:           "mcp",
									Size:              formatSize(cfgBytes),
									SizeBytes:         cfgBytes,
									Mtime:             statMtime(claudeJSONStat),
									Ctime:             statCtime(claudeJSONStat),
									Path:              claudeJSONPath,
									McpConfig:         serverConfig,
									ClaudeJSONProjKey: *scope.RepoDir,
								})
							}
						}
					}
				}
			}
		}
	}

	// Scan .mcp.json files
	for _, src := range mcpPaths {
		content, ok := safeReadFile(src.path)
		if !ok {
			continue
		}
		mcpStat, _ := safeStat(src.path)
		var config map[string]interface{}
		if err := json.Unmarshal([]byte(content), &config); err != nil {
			continue
		}
		servers, _ := config["mcpServers"].(map[string]interface{})
		for name, cfgRaw := range servers {
			serverConfig, ok := cfgRaw.(map[string]interface{})
			if !ok {
				continue
			}
			desc := buildMcpDesc(serverConfig)
			cfgBytes := int64(len(marshalJSON(serverConfig)))
			items = append(items, Item{
				Category:    "mcp",
				ScopeID:     scope.ID,
				Name:        name,
				FileName:    filepath.Base(src.path),
				Description: desc,
				SubType:     "mcp",
				Size:        formatSize(cfgBytes),
				SizeBytes:   cfgBytes,
				Mtime:       statMtime(mcpStat),
				Ctime:       statCtime(mcpStat),
				Path:        src.path,
				McpConfig:   serverConfig,
			})
		}
	}

	// Scan mcpServers embedded in settings files
	var settingsFiles []string
	if scope.ID == "global" {
		settingsFiles = []string{
			filepath.Join(claudeDir, "settings.json"),
			filepath.Join(claudeDir, "settings.local.json"),
		}
	} else if scope.RepoDir != nil && !isGlobalClaudeDir(scope) {
		settingsFiles = []string{
			filepath.Join(*scope.RepoDir, ".claude", "settings.json"),
			filepath.Join(*scope.RepoDir, ".claude", "settings.local.json"),
		}
	}

	for _, sPath := range settingsFiles {
		content, ok := safeReadFile(sPath)
		if !ok {
			continue
		}
		sStat, _ := safeStat(sPath)
		var settings map[string]interface{}
		if err := json.Unmarshal([]byte(content), &settings); err != nil {
			continue
		}
		servers, _ := settings["mcpServers"].(map[string]interface{})
		for name, cfgRaw := range servers {
			serverConfig, ok := cfgRaw.(map[string]interface{})
			if !ok {
				continue
			}
			desc := buildMcpDesc(serverConfig)
			cfgBytes := int64(len(marshalJSON(serverConfig)))
			items = append(items, Item{
				Category:    "mcp",
				ScopeID:     scope.ID,
				Name:        name,
				FileName:    filepath.Base(sPath),
				Description: desc,
				SubType:     "mcp",
				Size:        formatSize(cfgBytes),
				SizeBytes:   cfgBytes,
				Mtime:       statMtime(sStat),
				Ctime:       statCtime(sStat),
				Path:        sPath,
				McpConfig:   serverConfig,
			})
		}
	}

	// Add approval state for project-scoped .mcp.json servers
	if scope.ID != "global" {
		enabled := make(map[string]bool)
		disabled := make(map[string]bool)
		enableAll := false
		for _, sf := range []string{"settings.json", "settings.local.json"} {
			raw, ok := safeReadFile(filepath.Join(claudeDir, sf))
			if !ok {
				continue
			}
			var s map[string]interface{}
			if err := json.Unmarshal([]byte(raw), &s); err != nil {
				continue
			}
			if arr, ok := s["enabledMcpjsonServers"].([]interface{}); ok {
				for _, v := range arr {
					if n, ok := v.(string); ok {
						enabled[n] = true
					}
				}
			}
			if arr, ok := s["disabledMcpjsonServers"].([]interface{}); ok {
				for _, v := range arr {
					if n, ok := v.(string); ok {
						disabled[n] = true
					}
				}
			}
			if ea, ok := s["enableAllProjectMcpServers"].(bool); ok && ea {
				enableAll = true
			}
		}
		for i := range items {
			if items[i].FileName == ".mcp.json" {
				switch {
				case disabled[items[i].Name]:
					items[i].ApprovalState = "rejected"
				case enableAll || enabled[items[i].Name]:
					items[i].ApprovalState = "approved"
				default:
					items[i].ApprovalState = "pending"
				}
			}
		}
	}

	return items
}

func buildMcpDesc(cfg map[string]interface{}) string {
	parts := []string{}
	if cmd, ok := cfg["command"].(string); ok && cmd != "" {
		parts = append(parts, cmd)
	} else if url, ok := cfg["url"].(string); ok && url != "" {
		parts = append(parts, url)
	}
	if args, ok := cfg["args"].([]interface{}); ok {
		for _, a := range args {
			if s, ok := a.(string); ok {
				parts = append(parts, s)
			}
		}
	}
	desc := strings.Join(parts, " ")
	if len(desc) > 100 {
		return desc[:100]
	}
	return desc
}

func marshalJSON(v interface{}) []byte {
	b, _ := json.Marshal(v)
	return b
}

func scanConfigs(scope Scope) []Item {
	type cfgDef struct {
		name string
		path string
		desc string
	}

	var configs []cfgDef
	if scope.ID == "global" {
		configs = []cfgDef{
			{"CLAUDE.md", filepath.Join(claudeDir, "CLAUDE.md"), "Global instructions"},
			{"settings.json", filepath.Join(claudeDir, "settings.json"), "Global settings"},
			{"settings.local.json", filepath.Join(claudeDir, "settings.local.json"), "Local settings override"},
			{"CLAUDE.md (managed)", filepath.Join(managedDir, "CLAUDE.md"), "Enterprise managed instructions"},
			{"managed-settings.json", filepath.Join(managedDir, "managed-settings.json"), "Enterprise managed settings"},
		}
	} else if scope.RepoDir != nil && !isGlobalClaudeDir(scope) {
		configs = []cfgDef{
			{"CLAUDE.md", filepath.Join(*scope.RepoDir, "CLAUDE.md"), "Project instructions"},
			{".claude/CLAUDE.md", filepath.Join(*scope.RepoDir, ".claude", "CLAUDE.md"), "Project instructions"},
			{".claude/settings.json", filepath.Join(*scope.RepoDir, ".claude", "settings.json"), "Project settings"},
			{".claude/settings.local.json", filepath.Join(*scope.RepoDir, ".claude", "settings.local.json"), "Project local settings"},
		}
	}

	var items []Item
	for _, cfg := range configs {
		if !fileExists(cfg.path) {
			continue
		}
		fi, hasFI := safeStat(cfg.path)
		sz := int64(0)
		mtime, ctime := "", ""
		if hasFI {
			sz = fi.Size()
			mtime = formatTime(fi.ModTime())
			ctime = formatTime(getBirthTime(fi))
		}
		items = append(items, Item{
			Category:    "config",
			ScopeID:     scope.ID,
			Name:        cfg.name,
			FileName:    cfg.name,
			Description: cfg.desc,
			SubType:     "config",
			Size:        formatSize(sz),
			SizeBytes:   sz,
			Mtime:       mtime,
			Ctime:       ctime,
			Path:        cfg.path,
			Locked:      true,
		})
	}
	return items
}

func scanHooks(scope Scope) []Item {
	type hookSource struct {
		path  string
		label string
	}
	var sources []hookSource

	if scope.ID == "global" {
		sources = []hookSource{
			{filepath.Join(claudeDir, "settings.json"), "settings.json"},
			{filepath.Join(claudeDir, "settings.local.json"), "settings.local.json"},
			{filepath.Join(managedDir, "managed-settings.json"), "managed-settings.json"},
		}
	} else if scope.RepoDir != nil && !isGlobalClaudeDir(scope) {
		sources = []hookSource{
			{filepath.Join(*scope.RepoDir, ".claude", "settings.json"), "settings.json"},
			{filepath.Join(*scope.RepoDir, ".claude", "settings.local.json"), "settings.local.json"},
		}
	}

	var items []Item
	for _, src := range sources {
		content, ok := safeReadFile(src.path)
		if !ok {
			continue
		}
		var settings map[string]interface{}
		if err := json.Unmarshal([]byte(content), &settings); err != nil {
			continue
		}
		hooks, _ := settings["hooks"].(map[string]interface{})
		for event, hookArrayRaw := range hooks {
			hookArray, _ := hookArrayRaw.([]interface{})
			for _, hookGroupRaw := range hookArray {
				hookGroup, _ := hookGroupRaw.(map[string]interface{})
				cmds, _ := hookGroup["hooks"].([]interface{})
				for _, cmdRaw := range cmds {
					cmd, _ := cmdRaw.(map[string]interface{})
					desc := ""
					if c, ok := cmd["command"].(string); ok {
						desc = c
					} else if p, ok := cmd["prompt"].(string); ok {
						desc = p
					}
					subType := "command"
					if t, ok := cmd["type"].(string); ok && t != "" {
						subType = t
					}
					items = append(items, Item{
						Category:    "hook",
						ScopeID:     scope.ID,
						Name:        event,
						FileName:    src.label,
						Description: desc,
						SubType:     subType,
						Size:        "",
						SizeBytes:   0,
						Mtime:       "",
						Ctime:       "",
						Path:        src.path,
						Locked:      true,
					})
				}
			}
		}
	}
	return items
}

// settingKeyGroup maps settings keys to their display group.
var settingKeyGroup = map[string]string{
	"permissions":                "permissions",
	"allowedMcpServers":          "mcp",
	"deniedMcpServers":           "mcp",
	"enabledMcpjsonServers":      "mcp",
	"disabledMcpjsonServers":     "mcp",
	"outputStyle":                "runtime",
	"language":                   "runtime",
	"statusLine":                 "runtime",
	"fastMode":                   "runtime",
	"fastModePerSessionOptIn":    "runtime",
	"effortLevel":                "runtime",
	"sandbox":                    "runtime",
	"assistant":                  "runtime",
	"assistantName":              "runtime",
	"channelsEnabled":            "runtime",
	"allowedChannelPlugins":      "runtime",
	"worktree":                   "runtime",
	"remote":                     "runtime",
	"autoMemoryEnabled":          "memory",
	"autoMemoryDirectory":        "memory",
	"autoDreamEnabled":           "memory",
	"plansDirectory":             "memory",
	"enabledPlugins":             "plugins",
	"pluginConfigs":              "plugins",
	"extraKnownMarketplaces":     "plugins",
	"strictKnownMarketplaces":    "plugins",
	"blockedMarketplaces":        "plugins",
}

func getValueType(v interface{}) string {
	if v == nil {
		return "null"
	}
	switch v.(type) {
	case []interface{}:
		return "array"
	case map[string]interface{}:
		return "object"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	default:
		return "unknown"
	}
}

func emitSettingRecords(settings map[string]interface{}, scopeID, sourceFile, sourceTier string) []Item {
	var records []Item
	for key, value := range settings {
		if key == "hooks" || key == "mcpServers" {
			continue
		}
		// Expand permissions into sub-keys
		if key == "permissions" {
			if sub, ok := value.(map[string]interface{}); ok {
				for subKey, subValue := range sub {
					records = append(records, Item{
						Category:     "setting",
						ScopeID:      scopeID,
						Name:         "permissions." + subKey,
						Value:        subValue,
						ValueType:    getValueType(subValue),
						SourceFile:   sourceFile,
						SourceTier:   sourceTier,
						SettingGroup: "permissions",
						Locked:       true,
					})
				}
				continue
			}
		}
		group, ok := settingKeyGroup[key]
		if !ok {
			group = "other"
		}
		records = append(records, Item{
			Category:     "setting",
			ScopeID:      scopeID,
			Name:         key,
			Value:        value,
			ValueType:    getValueType(value),
			SourceFile:   sourceFile,
			SourceTier:   sourceTier,
			SettingGroup: group,
			Locked:       true,
		})
	}
	return records
}

func scanSettings(scope Scope) []Item {
	type settingsSource struct {
		path       string
		sourceFile string
		sourceTier string
	}

	var sources []settingsSource
	if scope.ID == "global" {
		sources = []settingsSource{
			{filepath.Join(claudeDir, "settings.json"), "settings.json", "user"},
			{filepath.Join(claudeDir, "settings.local.json"), "settings.local.json", "local"},
			{filepath.Join(managedDir, "managed-settings.json"), "managed-settings.json", "managed"},
		}
	} else if scope.RepoDir != nil && !isGlobalClaudeDir(scope) {
		sources = []settingsSource{
			{filepath.Join(*scope.RepoDir, ".claude", "settings.json"), "settings.json", "project"},
			{filepath.Join(*scope.RepoDir, ".claude", "settings.local.json"), "settings.local.json", "local"},
		}
	}

	var records []Item
	for _, src := range sources {
		content, ok := safeReadFile(src.path)
		if !ok {
			continue
		}
		var settings map[string]interface{}
		if err := json.Unmarshal([]byte(content), &settings); err != nil {
			continue
		}
		records = append(records, emitSettingRecords(settings, scope.ID, src.sourceFile, src.sourceTier)...)
	}
	return records
}

func scanPlugins() []Item {
	cacheDir := filepath.Join(claudeDir, "plugins", "cache")
	if !fileExists(cacheDir) {
		return nil
	}

	var items []Item
	orgs, err := os.ReadDir(cacheDir)
	if err != nil {
		return nil
	}
	for _, org := range orgs {
		if !org.IsDir() || strings.HasPrefix(org.Name(), "temp_") {
			continue
		}
		plugins, err := os.ReadDir(filepath.Join(cacheDir, org.Name()))
		if err != nil {
			continue
		}
		for _, plugin := range plugins {
			if !plugin.IsDir() || strings.HasPrefix(plugin.Name(), ".") {
				continue
			}
			items = append(items, Item{
				Category:    "plugin",
				ScopeID:     "global",
				Name:        plugin.Name(),
				FileName:    org.Name() + "/" + plugin.Name(),
				Description: org.Name() + "/" + plugin.Name(),
				SubType:     "plugin",
				Size:        "",
				SizeBytes:   0,
				Mtime:       "",
				Ctime:       "",
				Path:        filepath.Join(cacheDir, org.Name(), plugin.Name()),
				Locked:      true,
			})
		}
	}
	return items
}

func scanPlans(scope Scope, settings map[string]interface{}) []Item {
	var plansDir string
	if scope.ID == "global" {
		if pd, ok := settings["plansDirectory"].(string); ok && pd != "" {
			wd, _ := os.Getwd()
			plansDir = filepath.Join(wd, pd)
		} else {
			plansDir = filepath.Join(claudeDir, "plans")
		}
	} else if scope.ClaudeProjectDir != nil {
		plansDir = filepath.Join(*scope.ClaudeProjectDir, "plans")
	}

	if plansDir == "" || !fileExists(plansDir) {
		return nil
	}

	entries, err := os.ReadDir(plansDir)
	if err != nil {
		return nil
	}

	var items []Item
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		fullPath := filepath.Join(plansDir, e.Name())
		fi, hasFI := safeStat(fullPath)
		content, _ := safeReadFile(fullPath)

		desc := ""
		if content != "" {
			// First heading as description
			for _, line := range strings.Split(content, "\n") {
				if strings.HasPrefix(line, "# ") {
					d := strings.TrimPrefix(line, "# ")
					if len(d) > 100 {
						d = d[:100]
					}
					desc = d
					break
				}
			}
		}

		sz := int64(0)
		mtime, ctime := "", ""
		if hasFI {
			sz = fi.Size()
			mtime = formatTime(fi.ModTime())
			ctime = formatTime(getBirthTime(fi))
		}

		items = append(items, Item{
			Category:    "plan",
			ScopeID:     scope.ID,
			Name:        strings.TrimSuffix(e.Name(), ".md"),
			FileName:    e.Name(),
			Description: desc,
			SubType:     "plan",
			Size:        formatSize(sz),
			SizeBytes:   sz,
			Mtime:       mtime,
			Ctime:       ctime,
			Path:        fullPath,
		})
	}
	return items
}

func scanRules(scope Scope) []Item {
	var rulesDir string
	if scope.ID == "global" {
		dir := filepath.Join(claudeDir, "rules")
		if fileExists(dir) {
			rulesDir = dir
		}
	} else if scope.RepoDir != nil && !isGlobalClaudeDir(scope) {
		dir := filepath.Join(*scope.RepoDir, ".claude", "rules")
		if fileExists(dir) {
			rulesDir = dir
		}
	}

	if rulesDir == "" {
		return nil
	}

	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		return nil
	}

	var items []Item
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		fullPath := filepath.Join(rulesDir, e.Name())
		fi, hasFI := safeStat(fullPath)
		content, _ := safeReadFile(fullPath)

		desc := ""
		if content != "" {
			for _, line := range strings.Split(content, "\n") {
				if strings.HasPrefix(line, "# ") {
					d := strings.TrimPrefix(line, "# ")
					if len(d) > 120 {
						d = d[:120]
					}
					desc = d
					break
				}
			}
		}

		sz := int64(0)
		mtime, ctime := "", ""
		if hasFI {
			sz = fi.Size()
			mtime = formatTime(fi.ModTime())
			ctime = formatTime(getBirthTime(fi))
		}

		items = append(items, Item{
			Category:    "rule",
			ScopeID:     scope.ID,
			Name:        strings.TrimSuffix(e.Name(), ".md"),
			FileName:    e.Name(),
			Description: desc,
			SubType:     "rule",
			Size:        formatSize(sz),
			SizeBytes:   sz,
			Mtime:       mtime,
			Ctime:       ctime,
			Path:        fullPath,
		})
	}
	return items
}

func scanCommands(scope Scope) []Item {
	var cmdDirs []string
	if scope.ID == "global" {
		dir := filepath.Join(claudeDir, "commands")
		if fileExists(dir) {
			cmdDirs = append(cmdDirs, dir)
		}
	} else if scope.RepoDir != nil && !isGlobalClaudeDir(scope) {
		dir := filepath.Join(*scope.RepoDir, ".claude", "commands")
		if fileExists(dir) {
			cmdDirs = append(cmdDirs, dir)
		}
	}

	var items []Item
	for _, cmdDir := range cmdDirs {
		entries, err := os.ReadDir(cmdDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
				continue
			}
			fullPath := filepath.Join(cmdDir, e.Name())
			fi, hasFI := safeStat(fullPath)
			content, _ := safeReadFile(fullPath)
			fm := parseFrontmatter(content)

			sz := int64(0)
			mtime, ctime := "", ""
			if hasFI {
				sz = fi.Size()
				mtime = formatTime(fi.ModTime())
				ctime = formatTime(getBirthTime(fi))
			}

			name := fm["name"]
			if name == "" {
				name = strings.TrimSuffix(e.Name(), ".md")
			}

			items = append(items, Item{
				Category:    "command",
				ScopeID:     scope.ID,
				Name:        name,
				FileName:    e.Name(),
				Description: fm["description"],
				SubType:     "command",
				Size:        formatSize(sz),
				SizeBytes:   sz,
				Mtime:       mtime,
				Ctime:       ctime,
				Path:        fullPath,
			})
		}
	}
	return items
}

func scanAgents(scope Scope) []Item {
	var agentDirs []string
	if scope.ID == "global" {
		dir := filepath.Join(claudeDir, "agents")
		if fileExists(dir) {
			agentDirs = append(agentDirs, dir)
		}
	} else if scope.RepoDir != nil && !isGlobalClaudeDir(scope) {
		dir := filepath.Join(*scope.RepoDir, ".claude", "agents")
		if fileExists(dir) {
			agentDirs = append(agentDirs, dir)
		}
	}

	var items []Item
	for _, agentDir := range agentDirs {
		entries, err := os.ReadDir(agentDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
				continue
			}
			fullPath := filepath.Join(agentDir, e.Name())
			fi, hasFI := safeStat(fullPath)
			content, _ := safeReadFile(fullPath)
			fm := parseFrontmatter(content)

			sz := int64(0)
			mtime, ctime := "", ""
			if hasFI {
				sz = fi.Size()
				mtime = formatTime(fi.ModTime())
				ctime = formatTime(getBirthTime(fi))
			}

			name := fm["name"]
			if name == "" {
				name = strings.TrimSuffix(e.Name(), ".md")
			}

			items = append(items, Item{
				Category:    "agent",
				ScopeID:     scope.ID,
				Name:        name,
				FileName:    e.Name(),
				Description: fm["description"],
				SubType:     "agent",
				Size:        formatSize(sz),
				SizeBytes:   sz,
				Mtime:       mtime,
				Ctime:       ctime,
				Path:        fullPath,
			})
		}
	}
	return items
}

func scanSessions(scope Scope) []Item {
	if scope.ID == "global" || scope.ClaudeProjectDir == nil {
		return nil
	}

	entries, err := os.ReadDir(*scope.ClaudeProjectDir)
	if err != nil {
		return nil
	}

	var items []Item
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".jsonl") {
			continue
		}
		fullPath := filepath.Join(*scope.ClaudeProjectDir, entry.Name())
		fi, hasFI := safeStat(fullPath)
		sessionID := strings.TrimSuffix(entry.Name(), ".jsonl")

		sz := int64(0)
		mtime, ctime := "", ""
		if hasFI {
			sz = fi.Size()
			mtime = formatTime(fi.ModTime())
			ctime = formatTime(getBirthTime(fi))
		}

		headLines := readFirstLines(fullPath, 10)
		tailLines := readLastLines(fullPath, 30, sz)

		// aiTitle appears near the top of the file
		name := sessionID
		for _, line := range headLines {
			var parsed map[string]interface{}
			if err := json.Unmarshal([]byte(line), &parsed); err != nil {
				continue
			}
			if aiTitle, ok := parsed["aiTitle"].(string); ok && strings.TrimSpace(aiTitle) != "" {
				name = strings.TrimSpace(aiTitle)
				break
			}
		}

		// Use last real user message as description
		description := ""
		for i := len(tailLines) - 1; i >= 0; i-- {
			var parsed map[string]interface{}
			if err := json.Unmarshal([]byte(tailLines[i]), &parsed); err != nil {
				continue
			}
			msg, _ := parsed["message"].(map[string]interface{})
			if msg == nil {
				continue
			}
			if role, _ := msg["role"].(string); role != "user" {
				continue
			}
			content := msg["content"]
			var text string
			switch v := content.(type) {
			case string:
				text = v
			case []interface{}:
				for _, c := range v {
					if cm, ok := c.(map[string]interface{}); ok {
						if cm["type"] == "text" {
							text, _ = cm["text"].(string)
							break
						}
					}
				}
			}
			if strings.TrimSpace(text) == "" {
				continue
			}
			if strings.HasPrefix(text, "<") || strings.HasPrefix(text, `[{"tool_use_id`) {
				continue
			}
			// Collapse whitespace and truncate
			text = collapseSpaces(text)
			if len(text) > 80 {
				text = text[:80]
			}
			description = text
			break
		}

		isDistilled := strings.HasPrefix(name, "[distilled")
		bundleVal := ""
		if isDistilled {
			bundleVal = name
		}

		items = append(items, Item{
			Category:    "session",
			ScopeID:     scope.ID,
			Name:        name,
			FileName:    entry.Name(),
			Description: description,
			SubType:     "session",
			Size:        formatSize(sz),
			SizeBytes:   sz,
			Mtime:       mtime,
			Ctime:       ctime,
			Path:        fullPath,
			Deletable:   true,
			Bundle:      bundleVal,
		})

		// Check for distill folder (same name as session ID)
		if isDistilled {
			distillDir := filepath.Join(*scope.ClaudeProjectDir, sessionID)
			distillEntries, err := os.ReadDir(distillDir)
			if err == nil {
				for _, de := range distillEntries {
					if de.IsDir() {
						continue
					}
					childPath := filepath.Join(distillDir, de.Name())
					cs, hasCS := safeStat(childPath)
					csz := int64(0)
					if hasCS {
						csz = cs.Size()
					}

					childLabel := de.Name()
					switch {
					case strings.HasPrefix(de.Name(), "backup-"):
						childLabel = "📦 Backup: " + de.Name()
					case de.Name() == "index.md":
						childLabel = "📑 Index"
					}

					childMtime, childCtime := "", ""
					if hasCS {
						childMtime = formatTime(cs.ModTime())
						childCtime = formatTime(getBirthTime(cs))
					}

					items = append(items, Item{
						Category:    "session",
						ScopeID:     scope.ID,
						Name:        childLabel,
						FileName:    de.Name(),
						Description: formatSize(csz),
						SubType:     "distill-artifact",
						Size:        formatSize(csz),
						SizeBytes:   csz,
						Mtime:       childMtime,
						Ctime:       childCtime,
						Path:        childPath,
						Deletable:   true,
						Bundle:      name,
					})
				}
			}
		}
	}
	return items
}

// ── JSONL reading helpers ─────────────────────────────────────────────

// readFirstLines reads up to maxLines lines from a file efficiently.
func readFirstLines(path string, maxLines int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var lines []string
	buf := make([]byte, 0, 8192)
	tmp := make([]byte, 8192)
	for len(lines) < maxLines {
		n, err := f.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		// Extract complete lines from buf
		for {
			idx := bytes.IndexByte(buf, '\n')
			if idx < 0 {
				break
			}
			line := strings.TrimRight(string(buf[:idx]), "\r")
			lines = append(lines, line)
			buf = buf[idx+1:]
			if len(lines) >= maxLines {
				break
			}
		}
		if err != nil {
			// EOF or error — add remaining buffer as last line if non-empty
			if len(buf) > 0 && len(lines) < maxLines {
				lines = append(lines, strings.TrimRight(string(buf), "\r\n"))
			}
			break
		}
	}
	return lines
}

// readLastLines reads up to maxLines lines from the end of a file.
func readLastLines(path string, maxLines int, fileSize int64) []string {
	if fileSize == 0 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	// Read in reverse chunks
	chunkSize := int64(8192)
	var chunks [][]byte
	pos := fileSize
	newlineCount := 0

	for pos > 0 && newlineCount < maxLines {
		start := pos - chunkSize
		if start < 0 {
			start = 0
		}
		length := pos - start
		buf := make([]byte, length)
		n, err := f.ReadAt(buf, start)
		if n > 0 {
			chunk := buf[:n]
			for _, b := range chunk {
				if b == '\n' {
					newlineCount++
				}
			}
			chunks = append([][]byte{chunk}, chunks...)
		}
		pos = start
		if err != nil {
			break
		}
	}

	if len(chunks) == 0 {
		return nil
	}

	combined := string(joinBytes(chunks))
	lines := strings.Split(combined, "\n")
	// Remove trailing empty line
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > maxLines {
		return lines[len(lines)-maxLines:]
	}
	return lines
}

func joinBytes(chunks [][]byte) []byte {
	total := 0
	for _, c := range chunks {
		total += len(c)
	}
	out := make([]byte, 0, total)
	for _, c := range chunks {
		out = append(out, c...)
	}
	return out
}

func collapseSpaces(s string) string {
	// Replace runs of whitespace with a single space
	parts := strings.Fields(s)
	return strings.Join(parts, " ")
}

// ── Stat helpers ─────────────────────────────────────────────────────

func statMtime(fi os.FileInfo) string {
	if fi == nil {
		return ""
	}
	return formatTime(fi.ModTime())
}

func statCtime(fi os.FileInfo) string {
	if fi == nil {
		return ""
	}
	return formatTime(getBirthTime(fi))
}

func coalesce(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ── Enterprise MCP detection ──────────────────────────────────────────

// DetectEnterpriseMcp detects enterprise MCP exclusive control mode.
func DetectEnterpriseMcp() EnterpriseMCP {
	mcpPaths := []string{
		filepath.Join(managedDir, "managed-mcp.json"),
		filepath.Join(home, ".claude", "managed", "managed-mcp.json"),
	}

	for _, mcpPath := range mcpPaths {
		content, ok := safeReadFile(mcpPath)
		if !ok {
			continue
		}
		var config map[string]interface{}
		if err := json.Unmarshal([]byte(content), &config); err != nil {
			p := mcpPath
			return EnterpriseMCP{Active: true, Path: &p, ServerCount: 0, ServerNames: []string{}}
		}
		servers, _ := config["mcpServers"].(map[string]interface{})
		var names []string
		for name := range servers {
			names = append(names, name)
		}
		sort.Strings(names)
		p := mcpPath
		return EnterpriseMCP{Active: true, Path: &p, ServerCount: len(names), ServerNames: names}
	}

	// Check managed settings for allowManagedMcpServersOnly policy
	managedSettingsPath := filepath.Join(managedDir, "managed-settings.json")
	if content, ok := safeReadFile(managedSettingsPath); ok {
		var ms map[string]interface{}
		if err := json.Unmarshal([]byte(content), &ms); err == nil {
			if v, ok := ms["allowManagedMcpServersOnly"].(bool); ok && v {
				p := managedSettingsPath
				return EnterpriseMCP{Active: true, Path: &p, ServerCount: 0, ServerNames: []string{}, PolicyOnly: true}
			}
		}
	}

	return EnterpriseMCP{Active: false, Path: nil, ServerCount: 0, ServerNames: []string{}}
}

// ── Main scan function ────────────────────────────────────────────────

// Scan discovers all Claude Code customizations and returns a ScanResult.
// Shape matches the GET /api/scan JSON response from src/server.mjs.
func Scan() (*ScanResult, error) {
	log.Printf("[SCAN] Starting scan")
	scopes, err := discoverScopes()
	if err != nil {
		return nil, fmt.Errorf("discover scopes: %w", err)
	}
	log.Printf("[SCAN] Discovered %d scopes", len(scopes))

	// Read settings once (shared across scopes for memory dir, plans dir, etc.)
	settings := getSettingsOverrides()

	var allItems []Item

	for idx, scope := range scopes {
		log.Printf("[SCAN] Processing scope %d/%d: %s (%s)", idx+1, len(scopes), scope.ID, scope.Type)

		log.Printf("[SCAN] -> scanMemories")
		memories := scanMemories(scope, settings)

		log.Printf("[SCAN] -> scanSkills")
		skills := scanSkills(scope)

		log.Printf("[SCAN] -> scanMcpServers")
		mcpServers := scanMcpServers(scope)

		log.Printf("[SCAN] -> scanConfigs")
		configs := scanConfigs(scope)

		log.Printf("[SCAN] -> scanHooks")
		hooks := scanHooks(scope)

		log.Printf("[SCAN] -> scanPlans")
		plans := scanPlans(scope, settings)

		log.Printf("[SCAN] -> scanSessions")
		sessions := scanSessions(scope)

		log.Printf("[SCAN] -> scanRules")
		rules := scanRules(scope)

		log.Printf("[SCAN] -> scanCommands")
		commands := scanCommands(scope)

		log.Printf("[SCAN] -> scanAgents")
		agents := scanAgents(scope)

		log.Printf("[SCAN] -> scanSettings")
		settingItems := scanSettings(scope)

		log.Printf("[SCAN] Completed scope: %d items", len(memories)+len(skills)+len(mcpServers)+len(configs)+len(hooks)+len(plans)+len(sessions)+len(rules)+len(commands)+len(agents)+len(settingItems))
		allItems = append(allItems, memories...)
		allItems = append(allItems, skills...)
		allItems = append(allItems, mcpServers...)
		allItems = append(allItems, configs...)
		allItems = append(allItems, hooks...)
		allItems = append(allItems, plans...)
		allItems = append(allItems, sessions...)
		allItems = append(allItems, rules...)
		allItems = append(allItems, commands...)
		allItems = append(allItems, agents...)
		allItems = append(allItems, settingItems...)
	}

	// Global-only items
	log.Printf("[SCAN] -> scanPlugins")
	plugins := scanPlugins()
	allItems = append(allItems, plugins...)

	// Build counts
	counts := make(map[string]int)
	counts["total"] = len(allItems)
	for _, item := range allItems {
		counts[item.Category]++
	}

	log.Printf("[SCAN] -> DetectEnterpriseMcp")
	enterpriseMcp := DetectEnterpriseMcp()

	log.Printf("[SCAN] Completed successfully with %d total items", len(allItems))
	return &ScanResult{
		Scopes:        scopes,
		Items:         allItems,
		Counts:        counts,
		EnterpriseMcp: enterpriseMcp,
		OS:            runtime.GOOS,
		WslDistro:     os.Getenv("WSL_DISTRO_NAME"),
	}, nil
}

// ── Additional exported functions ─────────────────────────────────────

// GetDisabledMcpServers reads disabled MCP servers for a project from ~/.claude.json.
func GetDisabledMcpServers(projectPath string) ([]string, error) {
	claudeJSONPath := filepath.Join(home, ".claude.json")
	content, ok := safeReadFile(claudeJSONPath)
	if !ok {
		return []string{}, nil
	}
	var config map[string]interface{}
	if err := json.Unmarshal([]byte(content), &config); err != nil {
		return []string{}, nil
	}
	projects, _ := config["projects"].(map[string]interface{})
	projRaw, _ := projects[projectPath].(map[string]interface{})
	disabledRaw, _ := projRaw["disabledMcpServers"].([]interface{})
	var result []string
	for _, v := range disabledRaw {
		if s, ok := v.(string); ok {
			result = append(result, s)
		}
	}
	if result == nil {
		result = []string{}
	}
	return result, nil
}

// SetDisabledMcpServers writes the disabled MCP server list for a project to ~/.claude.json.
func SetDisabledMcpServers(projectPath string, disabledList []string) error {
	claudeJSONPath := filepath.Join(home, ".claude.json")
	config := make(map[string]interface{})
	if content, ok := safeReadFile(claudeJSONPath); ok {
		_ = json.Unmarshal([]byte(content), &config)
	}
	if _, ok := config["projects"]; !ok {
		config["projects"] = make(map[string]interface{})
	}
	projects, _ := config["projects"].(map[string]interface{})
	if _, ok := projects[projectPath]; !ok {
		projects[projectPath] = make(map[string]interface{})
	}
	proj, _ := projects[projectPath].(map[string]interface{})
	proj["disabledMcpServers"] = disabledList
	b, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(claudeJSONPath, append(b, '\n'), 0o644)
}

// ScanMcpPolicy reads MCP allowlist/denylist policy from settings files.
func ScanMcpPolicy() (*McpPolicy, error) {
	type settingsFile struct {
		path string
		tier string
	}
	files := []settingsFile{
		{filepath.Join(home, ".claude", "settings.json"), "user"},
		{filepath.Join(home, ".claude", "settings.local.json"), "local"},
		{"/etc/claude-code/managed-settings.json", "managed"},
	}

	policy := &McpPolicy{
		Allowlist: []map[string]interface{}{},
		Denylist:  []map[string]interface{}{},
	}

	for _, f := range files {
		content, ok := safeReadFile(f.path)
		if !ok {
			continue
		}
		var settings map[string]interface{}
		if err := json.Unmarshal([]byte(content), &settings); err != nil {
			continue
		}
		if arr, ok := settings["allowedMcpServers"].([]interface{}); ok {
			for _, raw := range arr {
				if entry, ok := raw.(map[string]interface{}); ok {
					entry["source"] = f.path
					entry["tier"] = f.tier
					policy.Allowlist = append(policy.Allowlist, entry)
				}
			}
		}
		if arr, ok := settings["deniedMcpServers"].([]interface{}); ok {
			for _, raw := range arr {
				if entry, ok := raw.(map[string]interface{}); ok {
					entry["source"] = f.path
					entry["tier"] = f.tier
					policy.Denylist = append(policy.Denylist, entry)
				}
			}
		}
	}
	return policy, nil
}

// CheckMcpPolicy checks if an MCP server is allowed by the current policy.
// Returns "denied", "allowed", or "no-policy".
func CheckMcpPolicy(serverName string, mcpConfig map[string]interface{}, policy *McpPolicy) string {
	cmdSlice := func(cfg map[string]interface{}) []string {
		var parts []string
		if cmd, ok := cfg["command"].(string); ok {
			parts = append(parts, cmd)
		}
		if args, ok := cfg["args"].([]interface{}); ok {
			for _, a := range args {
				if s, ok := a.(string); ok {
					parts = append(parts, s)
				}
			}
		}
		return parts
	}

	urlMatches := func(pattern, url string) bool {
		// Simple glob: * → .*
		// Escape regex metacharacters first
		escaped := strings.NewReplacer(
			".", `\.`, "+", `\+`, "?", `\?`, "^", `\^`,
			"$", `\$`, "{", `\{`, "}", `\}`, "(", `\(`,
			")", `\)`, "[", `\[`, "]", `\]`, `\`, `\\`,
		).Replace(pattern)
		// Then replace * with .*
		regexStr := "^" + strings.ReplaceAll(escaped, "*", ".*") + "$"
		// Use simple string matching for common cases to avoid importing regexp
		if !strings.Contains(pattern, "*") {
			return pattern == url
		}
		// Fallback: manual glob match
		return globMatch(regexStr, url)
	}

	// Check denylist first
	for _, entry := range policy.Denylist {
		if n, ok := entry["serverName"].(string); ok && n == serverName {
			return "denied"
		}
		if _, ok := entry["serverCommand"]; ok && mcpConfig != nil {
			if mcpConfig["command"] != nil {
				entryCmd, _ := json.Marshal(entry["serverCommand"])
				actualCmd, _ := json.Marshal(cmdSlice(mcpConfig))
				if string(entryCmd) == string(actualCmd) {
					return "denied"
				}
			}
		}
		if pattern, ok := entry["serverUrl"].(string); ok {
			if url, ok := mcpConfig["url"].(string); ok {
				if urlMatches(pattern, url) {
					return "denied"
				}
			}
		}
	}

	if len(policy.Allowlist) == 0 {
		return "no-policy"
	}

	for _, entry := range policy.Allowlist {
		if n, ok := entry["serverName"].(string); ok && n == serverName {
			return "allowed"
		}
		if _, ok := entry["serverCommand"]; ok && mcpConfig != nil {
			if mcpConfig["command"] != nil {
				entryCmd, _ := json.Marshal(entry["serverCommand"])
				actualCmd, _ := json.Marshal(cmdSlice(mcpConfig))
				if string(entryCmd) == string(actualCmd) {
					return "allowed"
				}
			}
		}
		if pattern, ok := entry["serverUrl"].(string); ok {
			if url, ok := mcpConfig["url"].(string); ok {
				if urlMatches(pattern, url) {
					return "allowed"
				}
			}
		}
	}

	return "denied"
}

// globMatch does a simple regex-style glob match (only supports .* wildcard).
func globMatch(pattern, s string) bool {
	// pattern is already in ^..$ form with .* wildcards
	// Simple recursive match
	if pattern == "" {
		return s == ""
	}
	if pattern == "^.*$" {
		return true
	}
	// Strip ^ and $
	inner := pattern[1 : len(pattern)-1]
	return matchGlob(inner, s)
}

func matchGlob(pattern, s string) bool {
	for len(pattern) > 0 {
		if strings.HasPrefix(pattern, ".*") {
			// .* matches zero or more characters
			rest := pattern[2:]
			for i := 0; i <= len(s); i++ {
				if matchGlob(rest, s[i:]) {
					return true
				}
			}
			return false
		}
		if strings.HasPrefix(pattern, `\.`) {
			if len(s) == 0 || s[0] != '.' {
				return false
			}
			pattern = pattern[2:]
			s = s[1:]
			continue
		}
		if len(s) == 0 {
			return false
		}
		if pattern[0] != s[0] {
			return false
		}
		pattern = pattern[1:]
		s = s[1:]
	}
	return len(s) == 0
}
