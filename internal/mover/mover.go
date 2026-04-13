// Package mover is the mutation layer for Claude Code customizations.
// It provides MoveItem, DeleteItem, and GetValidDestinations with undo support.
// This is a port of src/mover.mjs from the Node.js implementation.
package mover

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/mcpware/claude-code-organizer/internal/scanner"
)

// ── Paths ─────────────────────────────────────────────────────────────

var (
	home      = mustHomeDir()
	claudeDir = filepath.Join(home, ".claude")
)

func mustHomeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		panic("mover: cannot determine home directory: " + err.Error())
	}
	return h
}

// ── MoveResult is the return value for MoveItem ───────────────────────

// MoveResult is the return value for MoveItem.
type MoveResult struct {
	OK      bool   `json:"ok"`
	From    string `json:"from,omitempty"`
	To      string `json:"to,omitempty"`
	Message string `json:"message,omitempty"`
	Error   string `json:"error,omitempty"`
}

// DeleteResult is the return value for DeleteItem.
type DeleteResult struct {
	OK      bool   `json:"ok"`
	Deleted string `json:"deleted,omitempty"`
	Message string `json:"message,omitempty"`
	Error   string `json:"error,omitempty"`
}

// ── Cross-device safe rename ──────────────────────────────────────────

// safeRename renames src to dest, falling back to copy+delete on EXDEV
// (cross-device link error, e.g. moving across filesystem boundaries).
func safeRename(src, dest string, isDir bool) error {
	err := os.Rename(src, dest)
	if err == nil {
		return nil
	}

	// Unwrap to check for EXDEV (cross-device link error).
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) && errors.Is(linkErr.Err, syscall.EXDEV) {
		// Cross-device: copy then delete
		if copyErr := copyPath(src, dest, isDir); copyErr != nil {
			return fmt.Errorf("copy failed after EXDEV: %w", copyErr)
		}
		if isDir {
			return os.RemoveAll(src)
		}
		return os.Remove(src)
	}

	return err
}

// copyPath copies a file or directory tree from src to dest.
func copyPath(src, dest string, isDir bool) error {
	if !isDir {
		return copyFile(src, dest)
	}
	return copyDir(src, dest)
}

// copyFile copies a single file.
func copyFile(src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil {
		return err
	}

	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode())
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}

// copyDir recursively copies a directory tree.
func copyDir(src, dest string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dest, info.Mode()); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		srcPath := filepath.Join(src, entry.Name())
		destPath := filepath.Join(dest, entry.Name())
		if entry.IsDir() {
			if err := copyDir(srcPath, destPath); err != nil {
				return err
			}
		} else {
			if err := copyFile(srcPath, destPath); err != nil {
				return err
			}
		}
	}
	return nil
}

// ── Scope/path helpers ────────────────────────────────────────────────

// SharesGlobalClaudeDir returns true if a scope's .claude directory is the
// same as the global ~/.claude. This happens when repoDir == HOME (e.g. /home/user).
// Skills/memories moved there would silently overlap with global items.
func SharesGlobalClaudeDir(scope scanner.Scope) bool {
	if scope.RepoDir == nil {
		return false
	}
	return filepath.Join(*scope.RepoDir, ".claude") == claudeDir
}

func resolveMemoryDir(scopeID string) string {
	if scopeID == "global" {
		return filepath.Join(claudeDir, "memory")
	}
	return filepath.Join(claudeDir, "projects", scopeID, "memory")
}

func resolveSkillDir(scopeID string, scopes []scanner.Scope) string {
	if scopeID == "global" {
		return filepath.Join(claudeDir, "skills")
	}
	for _, s := range scopes {
		if s.ID == scopeID && s.RepoDir != nil {
			return filepath.Join(*s.RepoDir, ".claude", "skills")
		}
	}
	return ""
}

func resolvePlanDir(scopeID string) string {
	if scopeID == "global" {
		return filepath.Join(claudeDir, "plans")
	}
	return filepath.Join(claudeDir, "projects", scopeID, "plans")
}

func resolveRuleDir(scopeID string, scopes []scanner.Scope) string {
	if scopeID == "global" {
		return filepath.Join(claudeDir, "rules")
	}
	for _, s := range scopes {
		if s.ID == scopeID && s.RepoDir != nil {
			return filepath.Join(*s.RepoDir, ".claude", "rules")
		}
	}
	return ""
}

func resolveCommandDir(scopeID string, scopes []scanner.Scope) string {
	if scopeID == "global" {
		return filepath.Join(claudeDir, "commands")
	}
	for _, s := range scopes {
		if s.ID == scopeID && s.RepoDir != nil {
			return filepath.Join(*s.RepoDir, ".claude", "commands")
		}
	}
	return ""
}

func resolveAgentDir(scopeID string, scopes []scanner.Scope) string {
	if scopeID == "global" {
		return filepath.Join(claudeDir, "agents")
	}
	for _, s := range scopes {
		if s.ID == scopeID && s.RepoDir != nil {
			return filepath.Join(*s.RepoDir, ".claude", "agents")
		}
	}
	return ""
}

func resolveMcpJSON(scopeID string, scopes []scanner.Scope) string {
	if scopeID == "global" {
		return filepath.Join(claudeDir, ".mcp.json")
	}
	for _, s := range scopes {
		if s.ID == scopeID && s.RepoDir != nil {
			return filepath.Join(*s.RepoDir, ".mcp.json")
		}
	}
	return ""
}

// ── Validation ────────────────────────────────────────────────────────

var movableCategories = map[string]bool{
	"memory":  true,
	"skill":   true,
	"mcp":     true,
	"plan":    true,
	"command": true,
	"agent":   true,
	"rule":    true,
}

func validateMove(item scanner.Item, toScopeID string) error {
	if item.Locked {
		return fmt.Errorf("%s is locked and cannot be moved", item.Name)
	}
	if item.ScopeID == toScopeID {
		return errors.New("item is already in this scope")
	}
	if !movableCategories[item.Category] {
		return fmt.Errorf("%s items cannot be moved", item.Category)
	}
	return nil
}

// ── Per-category move implementations ────────────────────────────────

func moveMemory(item scanner.Item, toScopeID string) MoveResult {
	toDir := resolveMemoryDir(toScopeID)
	toPath := filepath.Join(toDir, item.FileName)

	if _, err := os.Stat(toPath); err == nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("file already exists at destination: %s", item.FileName)}
	}

	if err := os.MkdirAll(toDir, 0o755); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("mkdir failed: %v", err)}
	}
	if err := safeRename(item.Path, toPath, false); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("rename failed: %v", err)}
	}

	return MoveResult{
		OK:      true,
		From:    item.Path,
		To:      toPath,
		Message: fmt.Sprintf(`Moved "%s" from %s to %s`, item.Name, item.ScopeID, toScopeID),
	}
}

func moveSkill(item scanner.Item, toScopeID string, scopes []scanner.Scope) MoveResult {
	toSkillsRoot := resolveSkillDir(toScopeID, scopes)
	if toSkillsRoot == "" {
		return MoveResult{OK: false, Error: fmt.Sprintf("cannot resolve skill directory for scope: %s", toScopeID)}
	}
	toPath := filepath.Join(toSkillsRoot, item.FileName)

	if _, err := os.Stat(toPath); err == nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("skill directory already exists at destination: %s", item.FileName)}
	}

	if err := os.MkdirAll(toSkillsRoot, 0o755); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("mkdir failed: %v", err)}
	}
	if err := safeRename(item.Path, toPath, true); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("rename failed: %v", err)}
	}

	return MoveResult{
		OK:      true,
		From:    item.Path,
		To:      toPath,
		Message: fmt.Sprintf(`Moved skill "%s" from %s to %s`, item.Name, item.ScopeID, toScopeID),
	}
}

func movePlan(item scanner.Item, toScopeID string) MoveResult {
	toDir := resolvePlanDir(toScopeID)
	toPath := filepath.Join(toDir, item.FileName)

	if _, err := os.Stat(toPath); err == nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("file already exists at destination: %s", item.FileName)}
	}

	if err := os.MkdirAll(toDir, 0o755); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("mkdir failed: %v", err)}
	}
	if err := safeRename(item.Path, toPath, false); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("rename failed: %v", err)}
	}

	return MoveResult{
		OK:      true,
		From:    item.Path,
		To:      toPath,
		Message: fmt.Sprintf(`Moved plan "%s" from %s to %s`, item.Name, item.ScopeID, toScopeID),
	}
}

func moveRule(item scanner.Item, toScopeID string, scopes []scanner.Scope) MoveResult {
	toDir := resolveRuleDir(toScopeID, scopes)
	if toDir == "" {
		return MoveResult{OK: false, Error: fmt.Sprintf("cannot resolve rules directory for scope: %s", toScopeID)}
	}
	toPath := filepath.Join(toDir, item.FileName)

	if _, err := os.Stat(toPath); err == nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("rule already exists at destination: %s", item.FileName)}
	}

	if err := os.MkdirAll(toDir, 0o755); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("mkdir failed: %v", err)}
	}
	if err := safeRename(item.Path, toPath, false); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("rename failed: %v", err)}
	}

	return MoveResult{
		OK:      true,
		From:    item.Path,
		To:      toPath,
		Message: fmt.Sprintf(`Moved rule "%s" from %s to %s`, item.Name, item.ScopeID, toScopeID),
	}
}

func moveCommand(item scanner.Item, toScopeID string, scopes []scanner.Scope) MoveResult {
	toDir := resolveCommandDir(toScopeID, scopes)
	if toDir == "" {
		return MoveResult{OK: false, Error: fmt.Sprintf("cannot resolve commands directory for scope: %s", toScopeID)}
	}
	toPath := filepath.Join(toDir, item.FileName)

	if _, err := os.Stat(toPath); err == nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("command already exists at destination: %s", item.FileName)}
	}

	if err := os.MkdirAll(toDir, 0o755); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("mkdir failed: %v", err)}
	}
	if err := safeRename(item.Path, toPath, false); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("rename failed: %v", err)}
	}

	return MoveResult{
		OK:      true,
		From:    item.Path,
		To:      toPath,
		Message: fmt.Sprintf(`Moved command "%s" from %s to %s`, item.Name, item.ScopeID, toScopeID),
	}
}

func moveAgent(item scanner.Item, toScopeID string, scopes []scanner.Scope) MoveResult {
	toDir := resolveAgentDir(toScopeID, scopes)
	if toDir == "" {
		return MoveResult{OK: false, Error: fmt.Sprintf("cannot resolve agents directory for scope: %s", toScopeID)}
	}
	toPath := filepath.Join(toDir, item.FileName)

	if _, err := os.Stat(toPath); err == nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("agent already exists at destination: %s", item.FileName)}
	}

	if err := os.MkdirAll(toDir, 0o755); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("mkdir failed: %v", err)}
	}
	if err := safeRename(item.Path, toPath, false); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("rename failed: %v", err)}
	}

	return MoveResult{
		OK:      true,
		From:    item.Path,
		To:      toPath,
		Message: fmt.Sprintf(`Moved agent "%s" from %s to %s`, item.Name, item.ScopeID, toScopeID),
	}
}

// ── MCP JSON helpers ──────────────────────────────────────────────────

// mcpFile is the top-level shape of a .mcp.json file.
type mcpFile struct {
	McpServers map[string]json.RawMessage `json:"mcpServers"`
	Projects   map[string]mcpProject      `json:"projects,omitempty"`
}

// mcpProject is the nested project object inside .claude.json project scopes.
type mcpProject struct {
	McpServers map[string]json.RawMessage `json:"mcpServers,omitempty"`
}

func readMcpFile(path string) (mcpFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return mcpFile{McpServers: make(map[string]json.RawMessage)}, err
	}
	var f mcpFile
	if err := json.Unmarshal(data, &f); err != nil {
		return mcpFile{McpServers: make(map[string]json.RawMessage)}, err
	}
	if f.McpServers == nil {
		f.McpServers = make(map[string]json.RawMessage)
	}
	return f, nil
}

func writeMcpFile(path string, f mcpFile) error {
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

func moveMcp(item scanner.Item, toScopeID string, scopes []scanner.Scope) MoveResult {
	fromMcpJSON := item.Path
	toMcpJSON := resolveMcpJSON(toScopeID, scopes)
	if toMcpJSON == "" {
		return MoveResult{OK: false, Error: fmt.Sprintf("cannot resolve .mcp.json for scope: %s", toScopeID)}
	}

	// Read source .mcp.json
	fromContent, err := readMcpFile(fromMcpJSON)
	if err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("cannot read source .mcp.json: %s", fromMcpJSON)}
	}

	// Locate server config — handle claudeJsonProjectKey nesting
	var serverConfig json.RawMessage
	if item.ClaudeJSONProjKey != "" {
		proj, ok := fromContent.Projects[item.ClaudeJSONProjKey]
		if ok {
			serverConfig = proj.McpServers[item.Name]
		}
	} else {
		serverConfig = fromContent.McpServers[item.Name]
	}
	if serverConfig == nil {
		return MoveResult{OK: false, Error: fmt.Sprintf(`server "%s" not found in %s`, item.Name, fromMcpJSON)}
	}

	// Read or initialize destination .mcp.json
	toContent, _ := readMcpFile(toMcpJSON) // ignore error — file may not exist yet
	if toContent.McpServers == nil {
		toContent.McpServers = make(map[string]json.RawMessage)
	}

	if _, exists := toContent.McpServers[item.Name]; exists {
		return MoveResult{OK: false, Error: fmt.Sprintf(`server "%s" already exists in destination`, item.Name)}
	}

	// Add to destination
	toContent.McpServers[item.Name] = serverConfig

	// Remove from source
	if item.ClaudeJSONProjKey != "" {
		proj := fromContent.Projects[item.ClaudeJSONProjKey]
		delete(proj.McpServers, item.Name)
		fromContent.Projects[item.ClaudeJSONProjKey] = proj
	} else {
		delete(fromContent.McpServers, item.Name)
	}

	// Write both files
	if err := os.MkdirAll(filepath.Dir(toMcpJSON), 0o755); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("mkdir failed: %v", err)}
	}
	if err := writeMcpFile(toMcpJSON, toContent); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("write destination .mcp.json failed: %v", err)}
	}
	if err := writeMcpFile(fromMcpJSON, fromContent); err != nil {
		return MoveResult{OK: false, Error: fmt.Sprintf("write source .mcp.json failed: %v", err)}
	}

	return MoveResult{
		OK:      true,
		From:    fromMcpJSON,
		To:      toMcpJSON,
		Message: fmt.Sprintf(`Moved MCP server "%s" from %s to %s`, item.Name, item.ScopeID, toScopeID),
	}
}

// ── Public API ────────────────────────────────────────────────────────

// MoveItem moves an item to a different scope.
// Corresponds to moveItem() in src/mover.mjs.
func MoveItem(item scanner.Item, toScopeID string, scopes []scanner.Scope) MoveResult {
	if err := validateMove(item, toScopeID); err != nil {
		return MoveResult{OK: false, Error: err.Error()}
	}

	switch item.Category {
	case "memory":
		return moveMemory(item, toScopeID)
	case "skill":
		return moveSkill(item, toScopeID, scopes)
	case "mcp":
		return moveMcp(item, toScopeID, scopes)
	case "plan":
		return movePlan(item, toScopeID)
	case "command":
		return moveCommand(item, toScopeID, scopes)
	case "agent":
		return moveAgent(item, toScopeID, scopes)
	case "rule":
		return moveRule(item, toScopeID, scopes)
	default:
		return MoveResult{OK: false, Error: fmt.Sprintf("unknown category: %s", item.Category)}
	}
}

// ── Delete implementations ────────────────────────────────────────────

func deleteSingleFile(item scanner.Item, label string) DeleteResult {
	if err := os.Remove(item.Path); err != nil {
		return DeleteResult{OK: false, Error: fmt.Sprintf("delete failed: %v", err)}
	}
	return DeleteResult{
		OK:      true,
		Deleted: item.Path,
		Message: fmt.Sprintf(`Deleted %s "%s"`, label, item.Name),
	}
}

func deleteSkill(item scanner.Item) DeleteResult {
	if err := os.RemoveAll(item.Path); err != nil {
		return DeleteResult{OK: false, Error: fmt.Sprintf("delete failed: %v", err)}
	}
	return DeleteResult{
		OK:      true,
		Deleted: item.Path,
		Message: fmt.Sprintf(`Deleted skill "%s"`, item.Name),
	}
}

func deleteMcp(item scanner.Item) DeleteResult {
	mcpJSON := item.Path
	content, err := readMcpFile(mcpJSON)
	if err != nil {
		return DeleteResult{OK: false, Error: fmt.Sprintf("cannot read .mcp.json: %s", mcpJSON)}
	}

	if _, ok := content.McpServers[item.Name]; !ok {
		return DeleteResult{OK: false, Error: fmt.Sprintf(`server "%s" not found in %s`, item.Name, mcpJSON)}
	}

	delete(content.McpServers, item.Name)
	if err := writeMcpFile(mcpJSON, content); err != nil {
		return DeleteResult{OK: false, Error: fmt.Sprintf("write .mcp.json failed: %v", err)}
	}

	return DeleteResult{
		OK:      true,
		Deleted: mcpJSON,
		Message: fmt.Sprintf(`Deleted MCP server "%s"`, item.Name),
	}
}

func deleteSession(item scanner.Item) DeleteResult {
	if err := os.Remove(item.Path); err != nil {
		return DeleteResult{OK: false, Error: fmt.Sprintf("delete failed: %v", err)}
	}
	// Also remove any subagent directory (same UUID, no .jsonl extension)
	sessionDir := item.Path
	if len(sessionDir) > 6 && sessionDir[len(sessionDir)-6:] == ".jsonl" {
		sessionDir = sessionDir[:len(sessionDir)-6]
		_ = os.RemoveAll(sessionDir) // best-effort; may not exist
	}
	return DeleteResult{
		OK:      true,
		Deleted: item.Path,
		Message: fmt.Sprintf(`Deleted session "%s"`, item.Name),
	}
}

var deletableCategories = map[string]bool{
	"memory":  true,
	"skill":   true,
	"mcp":     true,
	"plan":    true,
	"session": true,
	"command": true,
	"agent":   true,
	"rule":    true,
}

// DeleteItem permanently deletes an item.
// Corresponds to deleteItem() in src/mover.mjs.
func DeleteItem(item scanner.Item, scopes []scanner.Scope) DeleteResult {
	if item.Locked {
		return DeleteResult{OK: false, Error: fmt.Sprintf("%s is locked and cannot be deleted", item.Name)}
	}
	if !deletableCategories[item.Category] {
		return DeleteResult{OK: false, Error: fmt.Sprintf("%s items cannot be deleted", item.Category)}
	}

	switch item.Category {
	case "memory", "plan", "command", "agent", "rule":
		return deleteSingleFile(item, item.Category)
	case "session":
		return deleteSession(item)
	case "skill":
		return deleteSkill(item)
	case "mcp":
		return deleteMcp(item)
	default:
		return DeleteResult{OK: false, Error: fmt.Sprintf("unknown category: %s", item.Category)}
	}
}

// GetValidDestinations returns the scopes an item can be moved to.
// Corresponds to getValidDestinations() in src/mover.mjs.
func GetValidDestinations(item scanner.Item, scopes []scanner.Scope) []scanner.Scope {
	if item.Locked {
		return nil
	}

	var result []scanner.Scope
	for _, s := range scopes {
		if s.ID == item.ScopeID {
			continue
		}
		var ok bool
		switch item.Category {
		case "memory", "skill", "command", "agent":
			// File-based items: global always valid; project scopes only if .claude
			// dir is distinct from global's ~/.claude (avoids silent overlap).
			ok = s.ID == "global" || (s.RepoDir != nil && !SharesGlobalClaudeDir(s))
		case "mcp":
			// MCP configs live in claudeProjectDir, not repoDir/.claude/ — always valid
			ok = true
		case "plan", "rule":
			// No meaningful scope semantics for plan/rule — moving has no effect
			ok = false
		default:
			ok = false
		}
		if ok {
			result = append(result, s)
		}
	}
	return result
}
