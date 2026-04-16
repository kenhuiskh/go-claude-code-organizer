// Package server implements the HTTP server for Claude Code Organizer.
// Routes only. All logic is in scanner, mover, security, session, backup packages.
// This is a port of src/server.mjs from the Node.js implementation.
package server

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mcpware/claude-code-organizer/internal/backup"
	"github.com/mcpware/claude-code-organizer/internal/mover"
	"github.com/mcpware/claude-code-organizer/internal/scanner"
	"github.com/mcpware/claude-code-organizer/internal/security"
	"github.com/mcpware/claude-code-organizer/internal/session"
)

// ── Path safety ──────────────────────────────────────────────────────────────

var (
	home      = mustHomeDir()
	claudeDir = filepath.Join(home, ".claude")
	backupDir = filepath.Join(home, ".claude-backups")
)

func mustHomeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		panic("server: cannot determine home directory: " + err.Error())
	}
	return h
}

// isPathAllowed validates that a file path is within allowed directories,
// preventing path traversal attacks.
func isPathAllowed(filePath string) bool {
	resolved, err := filepath.Abs(filePath)
	if err != nil {
		return false
	}
	if strings.HasPrefix(resolved, claudeDir+string(filepath.Separator)) || resolved == claudeDir {
		return true
	}
	if strings.HasPrefix(resolved, home+string(filepath.Separator)) {
		return true
	}
	return false
}

// ── Request/response helpers ─────────────────────────────────────────────────

// jsonResponse writes a JSON HTTP response. (context_budget.go also defines
// writeJSON in the same package; this file uses the shared one from there.)

func readBody(r *http.Request) (map[string]interface{}, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 10<<20))
	if err != nil {
		return nil, err
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("invalid JSON body")
	}
	return m, nil
}

func strField(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func boolField(m map[string]interface{}, key string) bool {
	if v, ok := m[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func floatField(m map[string]interface{}, key string) float64 {
	if v, ok := m[key]; ok {
		if f, ok := v.(float64); ok {
			return f
		}
	}
	return 0
}

func floatFromMap(m map[string]interface{}, key string) float64 {
	return floatField(m, key)
}

// ── Scan cache ───────────────────────────────────────────────────────────────

var (
	cachedData   *scanner.ScanResult
	cachedDataMu sync.RWMutex
)

func freshScan() (*scanner.ScanResult, error) {
	data, err := scanner.Scan()
	if err != nil {
		return nil, err
	}
	cachedDataMu.Lock()
	cachedData = data
	cachedDataMu.Unlock()
	return data, nil
}

func getOrScan() (*scanner.ScanResult, error) {
	cachedDataMu.RLock()
	d := cachedData
	cachedDataMu.RUnlock()
	if d != nil {
		return d, nil
	}
	return freshScan()
}

func invalidateCache() {
	cachedDataMu.Lock()
	cachedData = nil
	cachedDataMu.Unlock()
}

// ── Server ───────────────────────────────────────────────────────────────────

const (
	idleTimeoutMs     = 5 * 60 * 1000 // 5 min safety net
	disconnectGraceMs = 30 * 1000     // 30s grace for SSE reconnects
)

// Server holds the HTTP server state.
type Server struct {
	port    int
	uiFS    fs.FS
	mux     *http.ServeMux
	httpSrv *http.Server

	clientsMu sync.Mutex
	clients   map[http.ResponseWriter]struct{}
	hadClient bool
	idleTimer *time.Timer
}

// Start creates and starts the HTTP server on the given port, serving UI from uiFS.
// It tries up to 10 ports starting at port, and blocks until the server stops.
func Start(port int, uiFS fs.FS) error {
	srv := &Server{
		port:    port,
		uiFS:    uiFS,
		clients: make(map[http.ResponseWriter]struct{}),
	}
	srv.mux = http.NewServeMux()
	srv.registerRoutes()

	for attempt := 0; attempt <= 10; attempt++ {
		p := port + attempt
		if attempt > 0 {
			fmt.Fprintf(os.Stderr, "Port %d in use, trying %d...\n", p-1, p)
		}
		srv.httpSrv = &http.Server{
			Addr:    fmt.Sprintf(":%d", p),
			Handler: srv.mux,
		}
		fmt.Fprintf(os.Stderr, "\nClaude Code Organizer running at http://localhost:%d\n\n", p)
		srv.startIdleTimer()
		err := srv.httpSrv.ListenAndServe()
		if err != nil && strings.Contains(err.Error(), "address already in use") {
			continue
		}
		return err
	}
	return fmt.Errorf("could not find a free port starting at %d", port)
}

// ── SSE heartbeat / idle shutdown ────────────────────────────────────────────

func (s *Server) startIdleTimer() {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()

	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	ms := time.Duration(idleTimeoutMs) * time.Millisecond
	if s.hadClient {
		ms = time.Duration(disconnectGraceMs) * time.Millisecond
	}
	s.idleTimer = time.AfterFunc(ms, func() {
		s.clientsMu.Lock()
		n := len(s.clients)
		s.clientsMu.Unlock()
		if n > 0 {
			return
		}
		if s.hadClient {
			fmt.Fprintln(os.Stderr, "\nAll browser tabs closed. Shutting down.")
		} else {
			fmt.Fprintln(os.Stderr, "\nNo browser connected within 5 minutes. Shutting down.")
		}
		os.Exit(0)
	})
}

func (s *Server) cancelIdleTimer() {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, ": connected\n\n")
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	s.clientsMu.Lock()
	s.clients[w] = struct{}{}
	s.hadClient = true
	s.clientsMu.Unlock()
	s.cancelIdleTimer()

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	defer func() {
		s.clientsMu.Lock()
		delete(s.clients, w)
		n := len(s.clients)
		s.clientsMu.Unlock()
		if n == 0 {
			s.startIdleTimer()
		}
	}()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			fmt.Fprint(w, ": ping\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
	}
}

// ── Route registration ───────────────────────────────────────────────────────

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/heartbeat", s.handleHeartbeat)
	s.mux.HandleFunc("/api/scan", s.handleScan)
	s.mux.HandleFunc("/api/version", s.handleVersion)
	s.mux.HandleFunc("/api/settings", s.handleSettings)
	s.mux.HandleFunc("/api/context-budget", s.handleContextBudget)
	s.mux.HandleFunc("/api/move", s.handleMove)
	s.mux.HandleFunc("/api/delete", s.handleDelete)
	s.mux.HandleFunc("/api/destinations", s.handleDestinations)
	s.mux.HandleFunc("/api/restore", s.handleRestore)
	s.mux.HandleFunc("/api/restore-mcp", s.handleRestoreMcp)
	s.mux.HandleFunc("/api/file-content", s.handleFileContent)
	s.mux.HandleFunc("/api/save-frontmatter", s.handleSaveFrontmatter)
	s.mux.HandleFunc("/api/session-preview", s.handleSessionPreview)
	s.mux.HandleFunc("/api/session-cost", s.handleSessionCost)
	s.mux.HandleFunc("/api/session-distill", s.handleSessionDistill)
	s.mux.HandleFunc("/api/session-rename", s.handleSessionRename)
	s.mux.HandleFunc("/api/browse-dirs", s.handleBrowseDirs)
	s.mux.HandleFunc("/api/export", s.handleExport)
	s.mux.HandleFunc("/api/backup/status", s.handleBackupStatus)
	s.mux.HandleFunc("/api/backup/run", s.handleBackupRun)
	s.mux.HandleFunc("/api/backup/sync", s.handleBackupSync)
	s.mux.HandleFunc("/api/backup/scheduler/install", s.handleBackupSchedulerInstall)
	s.mux.HandleFunc("/api/backup/remote", s.handleBackupRemote)
	s.mux.HandleFunc("/api/mcp-disabled", s.handleMcpDisabled)
	s.mux.HandleFunc("/api/mcp-policy", s.handleMcpPolicy)
	s.mux.HandleFunc("/api/security-status", s.handleSecurityStatus)
	s.mux.HandleFunc("/api/security-scan", s.handleSecurityScan)
	s.mux.HandleFunc("/api/security-rescan", s.handleSecurityRescan)
	s.mux.HandleFunc("/api/security-baseline-check", s.handleSecurityBaselineCheck)
	s.mux.HandleFunc("/api/security-cache", s.handleSecurityCache)
	s.mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	s.mux.HandleFunc("/", s.handleStatic)
}

// ── API: version ─────────────────────────────────────────────────────────────

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"local":           "0.18.1",
		"latest":          nil,
		"updateAvailable": false,
	})
}

// ── API: scan ─────────────────────────────────────────────────────────────────

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	start := time.Now()
	log.Printf("[HTTP] /api/scan start remote=%s", r.RemoteAddr)
	data, err := freshScan()
	if err != nil {
		log.Printf("[HTTP] /api/scan error after=%s err=%v", time.Since(start), err)
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	log.Printf("[HTTP] /api/scan ok after=%s scopes=%d items=%d", time.Since(start), len(data.Scopes), len(data.Items))
	writeJSON(w, http.StatusOK, data)
}

// ── API: settings ─────────────────────────────────────────────────────────────

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	scopeID := r.URL.Query().Get("scope")
	if scopeID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Missing scope parameter"})
		return
	}
	data, err := getOrScan()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	var records []scanner.Item
	for _, item := range data.Items {
		if item.Category == "setting" && item.ScopeID == scopeID {
			records = append(records, item)
		}
	}

	groups := map[string][]scanner.Item{}
	for _, rec := range records {
		g := rec.SettingGroup
		if g == "" {
			g = "other"
		}
		groups[g] = append(groups[g], rec)
	}

	type sourceInfo struct {
		File string `json:"file"`
		Tier string `json:"tier"`
	}
	sourceMap := map[string]sourceInfo{}
	for _, rec := range records {
		if _, exists := sourceMap[rec.SourceFile]; !exists {
			sourceMap[rec.SourceFile] = sourceInfo{File: rec.SourceFile, Tier: rec.SourceTier}
		}
	}
	sources := make([]sourceInfo, 0, len(sourceMap))
	for _, v := range sourceMap {
		sources = append(sources, v)
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"scopeId": scopeID,
		"sources": sources,
		"records": records,
		"groups":  groups,
	})
}

// ── API: context-budget — delegates to context_budget.go ────────────────────

func (s *Server) handleContextBudget(w http.ResponseWriter, r *http.Request) {
	data, err := getOrScan()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	HandleContextBudget(data)(w, r)
}

// ── API: move ─────────────────────────────────────────────────────────────────

func (s *Server) handleMove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	itemPath := strField(body, "itemPath")
	toScopeID := strField(body, "toScopeId")
	category := strField(body, "category")
	name := strField(body, "name")

	data, err := getOrScan()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	var item *scanner.Item
	for i := range data.Items {
		it := &data.Items[i]
		if it.Path == itemPath && !it.Locked &&
			(category == "" || it.Category == category) &&
			(name == "" || it.Name == name) {
			item = it
			break
		}
	}
	if item == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Item not found or locked"})
		return
	}

	result := mover.MoveItem(*item, toScopeID, data.Scopes)
	if result.OK {
		_, _ = freshScan()
	}
	status := http.StatusOK
	if !result.OK {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, result)
}

// ── API: delete ───────────────────────────────────────────────────────────────

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	itemPath := strField(body, "itemPath")
	category := strField(body, "category")
	name := strField(body, "name")

	data, err := getOrScan()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	var item *scanner.Item
	for i := range data.Items {
		it := &data.Items[i]
		if it.Path == itemPath && !it.Locked &&
			(category == "" || it.Category == category) &&
			(name == "" || it.Name == name) {
			item = it
			break
		}
	}
	if item == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Item not found or locked"})
		return
	}

	result := mover.DeleteItem(*item, data.Scopes)
	if result.OK {
		_, _ = freshScan()
	}
	status := http.StatusOK
	if !result.OK {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, result)
}

// ── API: destinations ─────────────────────────────────────────────────────────

func (s *Server) handleDestinations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	data, err := getOrScan()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	itemPath := r.URL.Query().Get("path")
	category := r.URL.Query().Get("category")
	name := r.URL.Query().Get("name")

	var item *scanner.Item
	for i := range data.Items {
		it := &data.Items[i]
		if it.Path == itemPath &&
			(category == "" || it.Category == category) &&
			(name == "" || it.Name == name) {
			item = it
			break
		}
	}
	if item == nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Item not found"})
		return
	}

	destinations := mover.GetValidDestinations(*item, data.Scopes)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":             true,
		"destinations":   destinations,
		"currentScopeId": item.ScopeID,
	})
}

// ── API: restore ──────────────────────────────────────────────────────────────

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	filePath := strField(body, "filePath")
	content := strField(body, "content")
	isDir := boolField(body, "isDir")

	if filePath == "" || !filepath.IsAbs(filePath) || !isPathAllowed(filePath) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid or disallowed path"})
		return
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0755); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Restore failed: " + err.Error()})
		return
	}
	if isDir {
		if err := os.MkdirAll(filePath, 0755); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Restore failed: " + err.Error()})
			return
		}
		skillPath := filepath.Join(filePath, "SKILL.md")
		if err := os.WriteFile(skillPath, []byte(content), 0644); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Restore failed: " + err.Error()})
			return
		}
	} else {
		if err := os.WriteFile(filePath, []byte(content), 0644); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Restore failed: " + err.Error()})
			return
		}
	}
	_, _ = freshScan()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "message": "Restored successfully"})
}

// ── API: restore-mcp ──────────────────────────────────────────────────────────

func (s *Server) handleRestoreMcp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	name := strField(body, "name")
	mcpJsonPath := strField(body, "mcpJsonPath")
	config := body["config"]

	if name == "" || config == nil || mcpJsonPath == "" || !isPathAllowed(mcpJsonPath) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Missing name, config, or mcpJsonPath, or disallowed path"})
		return
	}

	existing := map[string]interface{}{"mcpServers": map[string]interface{}{}}
	if raw, err := os.ReadFile(mcpJsonPath); err == nil {
		_ = json.Unmarshal(raw, &existing)
		if existing["mcpServers"] == nil {
			existing["mcpServers"] = map[string]interface{}{}
		}
	}
	servers, _ := existing["mcpServers"].(map[string]interface{})
	if servers == nil {
		servers = map[string]interface{}{}
	}
	servers[name] = config
	existing["mcpServers"] = servers

	if err := os.MkdirAll(filepath.Dir(mcpJsonPath), 0755); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Restore failed: " + err.Error()})
		return
	}
	out, _ := json.MarshalIndent(existing, "", "  ")
	out = append(out, '\n')
	if err := os.WriteFile(mcpJsonPath, out, 0644); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Restore failed: " + err.Error()})
		return
	}
	_, _ = freshScan()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "message": fmt.Sprintf("Restored MCP server %q", name)})
}

// ── API: file-content ─────────────────────────────────────────────────────────

func (s *Server) handleFileContent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	filePath := r.URL.Query().Get("path")
	if filePath == "" || !filepath.IsAbs(filePath) || !isPathAllowed(filePath) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid or disallowed path"})
		return
	}
	content, err := os.ReadFile(filePath)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Cannot read file"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "content": string(content)})
}

// ── API: save-frontmatter ─────────────────────────────────────────────────────

func (s *Server) handleSaveFrontmatter(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	filePath := strField(body, "path")
	content := strField(body, "content")

	if filePath == "" || !filepath.IsAbs(filePath) || !isPathAllowed(filePath) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid or disallowed path"})
		return
	}
	if !strings.HasSuffix(filePath, ".md") {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Only .md files can be updated"})
		return
	}
	if err := os.WriteFile(filePath, []byte(content), 0644); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	invalidateCache()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

// ── API: session-preview ──────────────────────────────────────────────────────

func (s *Server) handleSessionPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	filePath := r.URL.Query().Get("path")
	if filePath == "" || !strings.HasSuffix(filePath, ".jsonl") || !isPathAllowed(filePath) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid or disallowed session path"})
		return
	}

	fi, err := os.Stat(filePath)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Cannot read session"})
		return
	}
	fileSize := fi.Size()

	f, err := os.Open(filePath)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Cannot read session"})
		return
	}
	defer f.Close()

	// Read first 4KB for title
	headSize := int64(4096)
	if headSize > fileSize {
		headSize = fileSize
	}
	headBuf := make([]byte, headSize)
	if _, err := f.ReadAt(headBuf, 0); err != nil && err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Cannot read session"})
		return
	}
	var title interface{}
	for i, line := range strings.SplitN(string(headBuf), "\n", 11) {
		if i >= 10 {
			break
		}
		var e map[string]interface{}
		if json.Unmarshal([]byte(line), &e) == nil {
			if t, ok := e["aiTitle"].(string); ok && t != "" {
				title = t
				break
			}
		}
	}

	// Read last 256KB for recent messages
	tailSize := int64(256 * 1024)
	if tailSize > fileSize {
		tailSize = fileSize
	}
	tailBuf := make([]byte, tailSize)
	if _, err := f.ReadAt(tailBuf, fileSize-tailSize); err != nil && err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Cannot read session"})
		return
	}

	tailRaw := string(tailBuf)
	var tailLines []string
	if tailSize < fileSize {
		idx := strings.Index(tailRaw, "\n")
		if idx >= 0 {
			tailLines = strings.Split(tailRaw[idx+1:], "\n")
		}
	} else {
		tailLines = strings.Split(tailRaw, "\n")
	}

	type msgEntry struct {
		Role     string      `json:"role"`
		Text     string      `json:"text"`
		ToolUses interface{} `json:"toolUses,omitempty"`
	}
	var messages []msgEntry
	totalMessages := 0

	for _, line := range tailLines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry map[string]interface{}
		if json.Unmarshal([]byte(line), &entry) != nil {
			continue
		}
		msg, _ := entry["message"].(map[string]interface{})
		if msg == nil {
			continue
		}
		role, _ := msg["role"].(string)
		if role == "" {
			continue
		}
		content := msg["content"]
		if content == nil {
			continue
		}

		var textParts []string
		var toolUses []map[string]interface{}

		switch v := content.(type) {
		case string:
			textParts = append(textParts, v)
		case []interface{}:
			for _, c := range v {
				cm, _ := c.(map[string]interface{})
				if cm == nil {
					continue
				}
				switch cm["type"] {
				case "text":
					if t, ok := cm["text"].(string); ok && strings.TrimSpace(t) != "" {
						textParts = append(textParts, t)
					}
				case "tool_use":
					toolUses = append(toolUses, map[string]interface{}{"name": cm["name"], "id": cm["id"]})
				}
			}
		}

		text := strings.Join(textParts, "\n")
		totalMessages++
		if strings.TrimSpace(text) == "" {
			continue
		}
		if len(text) > 800 {
			text = text[:800] + "\n… (truncated)"
		}
		m := msgEntry{Role: role, Text: text}
		if len(toolUses) > 0 {
			m.ToolUses = toolUses
		}
		messages = append(messages, m)
	}

	last20 := messages
	if len(last20) > 20 {
		last20 = last20[len(last20)-20:]
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":            true,
		"title":         title,
		"totalMessages": totalMessages,
		"showing":       len(last20),
		"messages":      last20,
	})
}

// ── API: session-cost ─────────────────────────────────────────────────────────

type pricingEntry struct {
	i, o, cr, cw, ws float64
}

var sessionPricing = map[string]pricingEntry{
	"claude-opus-4-6":   {5, 25, 0.5, 6.25, 0.01},
	"claude-opus-4-5":   {5, 25, 0.5, 6.25, 0.01},
	"claude-opus-4-1":   {15, 75, 1.5, 18.75, 0.01},
	"claude-sonnet-4-6": {3, 15, 0.3, 3.75, 0.01},
	"claude-sonnet-4-5": {3, 15, 0.3, 3.75, 0.01},
	"claude-sonnet-4-1": {3, 15, 0.3, 3.75, 0.01},
	"claude-haiku-4-5":  {1, 5, 0.1, 1.25, 0.01},
	"claude-haiku-3-5":  {0.8, 4, 0.08, 1, 0.01},
}

var defaultPricing = pricingEntry{3, 15, 0.3, 3.75, 0.01}

func (s *Server) handleSessionCost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	filePath := r.URL.Query().Get("path")
	if filePath == "" || !strings.HasSuffix(filePath, ".jsonl") || !isPathAllowed(filePath) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid or disallowed session path"})
		return
	}

	content, err := os.ReadFile(filePath)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Cannot read session"})
		return
	}

	type modelUsage struct {
		inputTokens  float64
		outputTokens float64
		cacheRead    float64
		cacheWrite   float64
		webSearches  float64
		turns        int
	}
	models := map[string]*modelUsage{}
	var firstTs, lastTs string

	for _, line := range strings.Split(string(content), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry map[string]interface{}
		if json.Unmarshal([]byte(line), &entry) != nil {
			continue
		}
		if ts, ok := entry["timestamp"].(string); ok && ts != "" {
			if firstTs == "" || ts < firstTs {
				firstTs = ts
			}
			if lastTs == "" || ts > lastTs {
				lastTs = ts
			}
		}
		typ, _ := entry["type"].(string)
		if typ != "assistant" {
			continue
		}
		msg, _ := entry["message"].(map[string]interface{})
		if msg == nil {
			continue
		}
		if m, _ := msg["model"].(string); m == "<synthetic>" {
			continue
		}
		modelName, _ := msg["model"].(string)
		if modelName == "" {
			continue
		}
		usage, _ := msg["usage"].(map[string]interface{})
		if usage == nil {
			continue
		}

		if models[modelName] == nil {
			models[modelName] = &modelUsage{}
		}
		mu := models[modelName]
		mu.inputTokens += floatFromMap(usage, "input_tokens")
		mu.outputTokens += floatFromMap(usage, "output_tokens")
		mu.cacheRead += floatFromMap(usage, "cache_read_input_tokens")
		mu.cacheWrite += floatFromMap(usage, "cache_creation_input_tokens")
		if stu, _ := usage["server_tool_use"].(map[string]interface{}); stu != nil {
			mu.webSearches += floatFromMap(stu, "web_search_requests")
		}
		mu.turns++
	}

	type breakdownEntry struct {
		Model        string  `json:"model"`
		InputTokens  float64 `json:"inputTokens"`
		OutputTokens float64 `json:"outputTokens"`
		CacheRead    float64 `json:"cacheRead"`
		CacheWrite   float64 `json:"cacheWrite"`
		WebSearches  float64 `json:"webSearches"`
		Turns        int     `json:"turns"`
		CostUSD      float64 `json:"costUSD"`
	}

	var totalCost float64
	var breakdown []breakdownEntry

	for modelName, mu := range models {
		p, ok := sessionPricing[modelName]
		if !ok {
			p = defaultPricing
		}
		cost := (mu.inputTokens*p.i+mu.outputTokens*p.o+mu.cacheRead*p.cr+mu.cacheWrite*p.cw)/1_000_000 + mu.webSearches*p.ws
		totalCost += cost
		breakdown = append(breakdown, breakdownEntry{
			Model:        modelName,
			InputTokens:  mu.inputTokens,
			OutputTokens: mu.outputTokens,
			CacheRead:    mu.cacheRead,
			CacheWrite:   mu.cacheWrite,
			WebSearches:  mu.webSearches,
			Turns:        mu.turns,
			CostUSD:      float64(int(cost*10000)) / 10000,
		})
	}
	// Sort by costUSD descending
	for i := range breakdown {
		for j := i + 1; j < len(breakdown); j++ {
			if breakdown[j].CostUSD > breakdown[i].CostUSD {
				breakdown[i], breakdown[j] = breakdown[j], breakdown[i]
			}
		}
	}

	var durationMs float64
	if firstTs != "" && lastTs != "" {
		t1, err1 := time.Parse(time.RFC3339Nano, firstTs)
		t2, err2 := time.Parse(time.RFC3339Nano, lastTs)
		if err1 == nil && err2 == nil {
			durationMs = float64(t2.Sub(t1).Milliseconds())
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":           true,
		"totalCostUSD": float64(int(totalCost*10000)) / 10000,
		"durationMs":   durationMs,
		"breakdown":    breakdown,
	})
}

// ── API: session-distill ──────────────────────────────────────────────────────

func (s *Server) handleSessionDistill(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	filePath := r.URL.Query().Get("path")
	if filePath == "" || !strings.HasSuffix(filePath, ".jsonl") || !isPathAllowed(filePath) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid or disallowed session path"})
		return
	}
	result, err := session.DistillSession(filePath, session.DistillOptions{})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	invalidateCache()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":        true,
		"distilled": result.OutputPath,
		"backup":    result.BackupPath,
		"sessionId": result.SessionID,
		"stats":     result.Stats,
	})
}

// ── API: session-rename ───────────────────────────────────────────────────────

func (s *Server) handleSessionRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	filePath := r.URL.Query().Get("path")
	if filePath == "" || !strings.HasSuffix(filePath, ".jsonl") || !isPathAllowed(filePath) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid or disallowed session path"})
		return
	}
	title := r.URL.Query().Get("title")
	if err := session.RenameSession(filePath, title); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	invalidateCache()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

// ── API: browse-dirs ──────────────────────────────────────────────────────────

func (s *Server) handleBrowseDirs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	dirPath := r.URL.Query().Get("path")
	if dirPath == "" {
		dirPath = home
	}
	resolved, err := filepath.Abs(dirPath)
	if err != nil || (!strings.HasPrefix(resolved, home) && resolved != home) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Cannot browse outside HOME directory"})
		return
	}

	entries, err := os.ReadDir(resolved)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Cannot read directory"})
		return
	}
	var dirs []string
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		dirs = append(dirs, e.Name())
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":     true,
		"path":   resolved,
		"dirs":   dirs,
		"parent": filepath.Dir(resolved),
	})
}

// ── API: export ───────────────────────────────────────────────────────────────

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	exportDir := strField(body, "exportDir")
	if exportDir == "" {
		exportDir = filepath.Join(claudeDir, "exports")
	}
	if !filepath.IsAbs(exportDir) {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Invalid exportDir (must be absolute path)"})
		return
	}

	data, err := getOrScan()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	ts := time.Now().UTC().Format("2006-01-02T15-04-05")
	backupRoot := filepath.Join(exportDir, "cco-backup-"+ts)
	var copied int
	var copyErrors []string

	for _, item := range data.Items {
		subDir := filepath.Join(backupRoot, item.ScopeID, item.Category)
		if err := os.MkdirAll(subDir, 0755); err != nil {
			copyErrors = append(copyErrors, item.Name+": "+err.Error())
			continue
		}
		fileName := item.FileName
		if fileName == "" && item.Path != "" {
			fileName = filepath.Base(item.Path)
		}
		var copyErr error
		switch item.Category {
		case "skill":
			if item.Path != "" {
				copyErr = copyDir(item.Path, filepath.Join(subDir, fileName))
			}
		case "mcp":
			out, _ := json.MarshalIndent(map[string]interface{}{item.Name: item.McpConfig}, "", "  ")
			out = append(out, '\n')
			copyErr = os.WriteFile(filepath.Join(subDir, item.Name+".json"), out, 0644)
		default:
			if item.Path != "" {
				copyErr = copyFile(item.Path, filepath.Join(subDir, fileName))
			}
		}
		if copyErr != nil {
			copyErrors = append(copyErrors, item.Name+": "+copyErr.Error())
		} else {
			copied++
		}
	}

	summary := map[string]interface{}{
		"exportedAt": time.Now().UTC().Format(time.RFC3339),
		"totalItems": len(data.Items),
		"copied":     copied,
		"errors":     len(copyErrors),
	}
	sumBytes, _ := json.MarshalIndent(summary, "", "  ")
	_ = os.WriteFile(filepath.Join(backupRoot, "backup-summary.json"), append(sumBytes, '\n'), 0644)

	resp := map[string]interface{}{
		"ok":      true,
		"message": fmt.Sprintf("Exported %d items to %s", copied, backupRoot),
		"path":    backupRoot,
		"copied":  copied,
	}
	if len(copyErrors) > 0 {
		resp["errors"] = copyErrors
	}
	writeJSON(w, http.StatusOK, resp)
}

// ── API: backup/status ────────────────────────────────────────────────────────

func (s *Server) handleBackupStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	backupConfigPath := filepath.Join(backupDir, "config.json")
	var config map[string]interface{}
	if raw, err := os.ReadFile(backupConfigPath); err == nil {
		_ = json.Unmarshal(raw, &config)
	}
	if config == nil {
		config = map[string]interface{}{}
	}

	gitRepo := backup.IsGitRepo(backupDir)
	hasRemote := gitRepo && backup.HasRemote(backupDir)
	var remoteURL interface{}
	if hasRemote {
		remoteURL = backup.GetRemoteURL(backupDir)
	}
	var lastCommitMsg, lastCommitDate interface{}
	if gitRepo {
		lc := backup.GetLastCommit(backupDir)
		if lc.Msg != "" {
			lastCommitMsg = lc.Msg
			lastCommitDate = lc.Date
		}
	}
	schedulerInstalled := backup.IsInstalled()

	data, _ := getOrScan()
	counts := map[string]int{}
	totalItems := 0
	scopeCount := 0
	if data != nil {
		counts = data.Counts
		totalItems = len(data.Items)
		scopeCount = len(data.Scopes)
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":                 true,
		"counts":             counts,
		"totalItems":         totalItems,
		"scopeCount":         scopeCount,
		"lastRun":            config["lastRun"],
		"lastCopied":         nullCoerce(config["lastCopied"], float64(0)),
		"lastErrors":         nullCoerce(config["lastErrors"], float64(0)),
		"interval":           nullCoerce(config["interval"], float64(4)),
		"isGitRepo":          gitRepo,
		"hasRemote":          hasRemote,
		"remoteUrl":          remoteURL,
		"lastCommitMsg":      lastCommitMsg,
		"lastCommitDate":     lastCommitDate,
		"schedulerInstalled": schedulerInstalled,
	})
}

func nullCoerce(v interface{}, def interface{}) interface{} {
	if v == nil {
		return def
	}
	return v
}

// ── API: backup/run ───────────────────────────────────────────────────────────

func (s *Server) handleBackupRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	scanData, err := freshScan()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	latestDir := filepath.Join(backupDir, "latest")
	_ = os.RemoveAll(latestDir)

	var copied int
	var copyErrors []string

	exportable := make([]scanner.Item, 0, len(scanData.Items))
	for _, item := range scanData.Items {
		if item.Category != "setting" && item.Category != "hook" {
			exportable = append(exportable, item)
		}
	}

	for _, item := range exportable {
		subDir := filepath.Join(latestDir, item.ScopeID, item.Category)
		if err := os.MkdirAll(subDir, 0755); err != nil {
			copyErrors = append(copyErrors, item.Category+"/"+item.Name+": "+err.Error())
			continue
		}
		fileName := item.FileName
		if fileName == "" && item.Path != "" {
			fileName = filepath.Base(item.Path)
		}
		var copyErr error
		switch item.Category {
		case "skill":
			if item.Path != "" {
				copyErr = copyDir(item.Path, filepath.Join(subDir, fileName))
			}
		case "mcp":
			out, _ := json.MarshalIndent(map[string]interface{}{item.Name: item.McpConfig}, "", "  ")
			out = append(out, '\n')
			copyErr = os.WriteFile(filepath.Join(subDir, item.Name+".json"), out, 0644)
		case "plugin":
			if item.Path != "" {
				copyErr = copyDir(item.Path, filepath.Join(subDir, fileName))
			}
		default:
			if item.Path != "" {
				copyErr = copyFile(item.Path, filepath.Join(subDir, fileName))
			}
		}
		if copyErr != nil {
			copyErrors = append(copyErrors, item.Category+"/"+item.Name+": "+copyErr.Error())
		} else {
			copied++
		}
	}

	_ = os.MkdirAll(backupDir, 0755)
	summary := map[string]interface{}{
		"exportedAt": time.Now().UTC().Format(time.RFC3339),
		"totalItems": len(exportable),
		"copied":     copied,
		"errors":     len(copyErrors),
		"counts":     scanData.Counts,
	}
	sumBytes, _ := json.MarshalIndent(summary, "", "  ")
	_ = os.WriteFile(filepath.Join(latestDir, "backup-summary.json"), append(sumBytes, '\n'), 0644)

	gitResult, _ := backup.CommitAndPush(backupDir)

	// Update config
	backupConfigPath := filepath.Join(backupDir, "config.json")
	var config map[string]interface{}
	if raw, err := os.ReadFile(backupConfigPath); err == nil {
		_ = json.Unmarshal(raw, &config)
	}
	if config == nil {
		config = map[string]interface{}{}
	}
	config["lastRun"] = time.Now().UTC().Format(time.RFC3339)
	config["lastCopied"] = copied
	config["lastErrors"] = len(copyErrors)
	configBytes, _ := json.MarshalIndent(config, "", "  ")
	_ = os.WriteFile(backupConfigPath, append(configBytes, '\n'), 0644)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":         true,
		"copied":     copied,
		"errors":     len(copyErrors),
		"gitResult":  gitResult,
		"counts":     scanData.Counts,
		"totalItems": len(scanData.Items),
		"scopeCount": len(scanData.Scopes),
	})
}

// ── API: backup/sync ──────────────────────────────────────────────────────────

func (s *Server) handleBackupSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	result, err := backup.CommitAndPush(backupDir)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":        true,
		"committed": result.Committed,
		"pushed":    result.Pushed,
		"message":   result.Message,
	})
}

// ── API: backup/scheduler/install ─────────────────────────────────────────────

func (s *Server) handleBackupSchedulerInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	intervalHours := 4
	if v := floatField(body, "intervalHours"); v > 0 {
		intervalHours = int(v)
	}

	execPath, err := os.Executable()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	result, err := backup.Install(execPath, []string{"--backup"}, intervalHours)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	// Persist interval to config
	backupConfigPath := filepath.Join(backupDir, "config.json")
	var config map[string]interface{}
	if raw, err := os.ReadFile(backupConfigPath); err == nil {
		_ = json.Unmarshal(raw, &config)
	}
	if config == nil {
		config = map[string]interface{}{}
	}
	config["interval"] = intervalHours
	configBytes, _ := json.MarshalIndent(config, "", "  ")
	_ = os.MkdirAll(backupDir, 0755)
	_ = os.WriteFile(backupConfigPath, append(configBytes, '\n'), 0644)

	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "interval": intervalHours, "result": result})
}

// ── API: backup/remote ────────────────────────────────────────────────────────

func (s *Server) handleBackupRemote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	remoteURL := strField(body, "url")
	if remoteURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Missing url"})
		return
	}

	if err := os.MkdirAll(backupDir, 0755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	if !backup.IsGitRepo(backupDir) {
		if err := backup.InitRepo(backupDir); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		_ = os.WriteFile(filepath.Join(backupDir, ".gitignore"), []byte("backup-*/\n*.log\nconfig.json\n"), 0644)
	}
	if backup.HasRemote(backupDir) {
		cmd := exec.Command("git", "remote", "set-url", "origin", remoteURL)
		cmd.Dir = backupDir
		if err := cmd.Run(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
	} else {
		if err := backup.AddRemote(backupDir, remoteURL); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "url": remoteURL})
}

// ── API: mcp-disabled ─────────────────────────────────────────────────────────

func (s *Server) handleMcpDisabled(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		projectPath := r.URL.Query().Get("project")
		if projectPath == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Missing project param"})
			return
		}
		disabled, err := scanner.GetDisabledMcpServers(projectPath)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "disabled": disabled})

	case http.MethodPost:
		body, err := readBody(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		project := strField(body, "project")
		action := strField(body, "action")
		serverName := strField(body, "serverName")
		if project == "" || action == "" || serverName == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Missing project, action, or serverName"})
			return
		}
		current, err := scanner.GetDisabledMcpServers(project)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		var updated []string
		switch action {
		case "disable":
			found := false
			for _, n := range current {
				if n == serverName {
					found = true
					break
				}
			}
			if !found {
				updated = append(current, serverName)
			} else {
				updated = current
			}
		case "enable":
			for _, n := range current {
				if n != serverName {
					updated = append(updated, n)
				}
			}
		default:
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Unknown action: " + action})
			return
		}
		if err := scanner.SetDisabledMcpServers(project, updated); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		invalidateCache()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "disabled": updated})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
	}
}

// ── API: mcp-policy ───────────────────────────────────────────────────────────

func (s *Server) handleMcpPolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		data, err := getOrScan()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		policy, err := scanner.ScanMcpPolicy()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		type serverStatus struct {
			Name    string `json:"name"`
			ScopeID string `json:"scopeId"`
			Status  string `json:"status"`
		}
		var serverStatuses []serverStatus
		for _, item := range data.Items {
			if item.Category != "mcp" || item.McpConfig == nil {
				continue
			}
			mcpCfg, _ := item.McpConfig.(map[string]interface{})
			status := scanner.CheckMcpPolicy(item.Name, mcpCfg, policy)
			serverStatuses = append(serverStatuses, serverStatus{
				Name:    item.Name,
				ScopeID: item.ScopeID,
				Status:  status,
			})
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":        true,
			"allowlist": policy.Allowlist,
			"denylist":  policy.Denylist,
			"servers":   serverStatuses,
		})

	case http.MethodPost:
		body, err := readBody(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		action := strField(body, "action")
		entry := body["entry"]
		if action == "" || entry == nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Missing action or entry"})
			return
		}

		settingsPath := filepath.Join(home, ".claude", "settings.json")
		settings := map[string]interface{}{}
		if raw, err := os.ReadFile(settingsPath); err == nil {
			_ = json.Unmarshal(raw, &settings)
		}

		var field string
		if strings.Contains(action, "allow") {
			field = "allowedMcpServers"
		} else {
			field = "deniedMcpServers"
		}
		if settings[field] == nil {
			settings[field] = []interface{}{}
		}
		arr, _ := settings[field].([]interface{})
		entryJSON, _ := json.Marshal(entry)
		entryStr := string(entryJSON)

		switch {
		case strings.HasPrefix(action, "add-"):
			duplicate := false
			for _, e := range arr {
				b, _ := json.Marshal(e)
				if string(b) == entryStr {
					duplicate = true
					break
				}
			}
			if !duplicate {
				arr = append(arr, entry)
			}
		case strings.HasPrefix(action, "remove-"):
			var filtered []interface{}
			for _, e := range arr {
				b, _ := json.Marshal(e)
				if string(b) != entryStr {
					filtered = append(filtered, e)
				}
			}
			arr = filtered
		default:
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Unknown action: " + action})
			return
		}
		settings[field] = arr

		out, _ := json.MarshalIndent(settings, "", "  ")
		out = append(out, '\n')
		if err := os.WriteFile(settingsPath, out, 0644); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		invalidateCache()
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
	}
}

// ── API: security-status ──────────────────────────────────────────────────────

func (s *Server) handleSecurityStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	available, version, err := security.CheckClaudeAvailable()
	resp := map[string]interface{}{
		"ok":        true,
		"available": available,
		"version":   version,
	}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

// ── API: security-scan ────────────────────────────────────────────────────────

func (s *Server) handleSecurityScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	data, err := getOrScan()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	var mcpItems []security.MCPItem
	for _, item := range data.Items {
		if item.Category != "mcp" || item.McpConfig == nil {
			continue
		}
		cfg := toMCPServerConfig(item.McpConfig)
		mcpItems = append(mcpItems, security.MCPItem{
			Name:      item.Name,
			ScopeID:   item.ScopeID,
			Path:      item.Path,
			MCPConfig: cfg,
		})
	}

	introspectionResults := security.IntrospectServers(mcpItems, nil)

	scanData := toSecurityScanData(data)
	scanResults, err := security.RunSecurityScan(introspectionResults, scanData)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": "Security scan failed: " + err.Error()})
		return
	}

	// Detect duplicates
	var dupItems []security.MCPDupItem
	for _, item := range data.Items {
		if item.Category != "mcp" || item.McpConfig == nil {
			continue
		}
		mcpCfg, _ := item.McpConfig.(map[string]interface{})
		dupItems = append(dupItems, security.MCPDupItem{
			Name:      item.Name,
			ScopeID:   item.ScopeID,
			MCPConfig: mcpCfg,
		})
	}
	duplicates := security.DetectMcpDuplicates(dupItems)

	// Merge scan results with duplicates into a single response map.
	scanBytes, _ := json.Marshal(scanResults)
	var scanMap map[string]interface{}
	_ = json.Unmarshal(scanBytes, &scanMap)
	scanMap["duplicates"] = duplicates

	writeJSON(w, http.StatusOK, scanMap)
}

// ── API: security-rescan ──────────────────────────────────────────────────────

func (s *Server) handleSecurityRescan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	toolsRaw, _ := body["toolsToJudge"].([]interface{})
	if len(toolsRaw) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "No tools specified for rescan"})
		return
	}

	available, _, _ := security.CheckClaudeAvailable()
	if !available {
		writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
			"ok":        false,
			"error":     "Claude Code session not found. Please open Claude Code in a terminal first, then retry.",
			"needsAuth": true,
		})
		return
	}

	var tools []security.ToolToJudge
	for _, t := range toolsRaw {
		tm, _ := t.(map[string]interface{})
		if tm == nil {
			continue
		}
		tools = append(tools, security.ToolToJudge{
			ServerName:  strField(tm, "serverName"),
			ToolName:    strField(tm, "toolName"),
			Description: strField(tm, "description"),
		})
	}

	results, err := security.LLMJudge(tools)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": "LLM rescan failed: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "results": results})
}

// ── API: security-baseline-check ─────────────────────────────────────────────

func (s *Server) handleSecurityBaselineCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
		return
	}
	data, err := getOrScan()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	mcpNames := map[string]bool{}
	for _, item := range data.Items {
		if item.Category == "mcp" && item.McpConfig != nil {
			mcpNames[item.Name] = true
		}
	}

	baselines, err := security.LoadBaselines()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	var newServers []string
	for name := range mcpNames {
		if _, exists := baselines[name]; !exists {
			newServers = append(newServers, name)
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "newServers": newServers})
}

// ── API: security-cache ───────────────────────────────────────────────────────

func (s *Server) handleSecurityCache(w http.ResponseWriter, r *http.Request) {
	cachePath := filepath.Join(claudeDir, ".cco-security", "last-scan.json")
	switch r.Method {
	case http.MethodGet:
		content, err := os.ReadFile(cachePath)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]interface{}{"ok": false})
			return
		}
		var data interface{}
		if json.Unmarshal(content, &data) != nil {
			writeJSON(w, http.StatusOK, map[string]interface{}{"ok": false})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "data": data})

	case http.MethodPost:
		body, err := readBody(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		cacheDir := filepath.Join(claudeDir, ".cco-security")
		if err := os.MkdirAll(cacheDir, 0755); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		out, _ := json.Marshal(body)
		if err := os.WriteFile(cachePath, out, 0644); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
	}
}

// ── Static file serving ───────────────────────────────────────────────────────

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	urlPath := r.URL.Path

	var name string
	switch {
	case urlPath == "/" || urlPath == "/index.html":
		name = "ui/index.html"
	case urlPath == "/style.css":
		name = "ui/style.css"
	case urlPath == "/effective.mjs":
		name = "ui/effective.mjs"
	case urlPath == "/app.js":
		name = "ui/app.js"
	default:
		name = "ui" + urlPath
	}

	f, err := s.uiFS.Open(name)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("Not found"))
		return
	}
	defer f.Close()

	mime := "application/octet-stream"
	switch {
	case strings.HasSuffix(name, ".html"):
		mime = "text/html; charset=utf-8"
	case strings.HasSuffix(name, ".css"):
		mime = "text/css; charset=utf-8"
	case strings.HasSuffix(name, ".mjs"):
		mime = "application/javascript; charset=utf-8"
	case strings.HasSuffix(name, ".js"):
		mime = "application/javascript; charset=utf-8"
	case strings.HasSuffix(name, ".json"):
		mime = "application/json; charset=utf-8"
	case strings.HasSuffix(name, ".svg"):
		mime = "image/svg+xml"
	}

	w.Header().Set("Content-Type", mime)
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

// ── File copy helpers ─────────────────────────────────────────────────────────

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0755)
		}
		return copyFile(path, target)
	})
}

// ── Security type helpers ─────────────────────────────────────────────────────

func toMCPServerConfig(raw interface{}) security.MCPServerConfig {
	m, ok := raw.(map[string]interface{})
	if !ok {
		return security.MCPServerConfig{}
	}
	cfg := security.MCPServerConfig{}
	if v, ok := m["command"].(string); ok {
		cfg.Command = v
	}
	if v, ok := m["url"].(string); ok {
		cfg.URL = v
	}
	if args, ok := m["args"].([]interface{}); ok {
		for _, a := range args {
			if s, ok := a.(string); ok {
				cfg.Args = append(cfg.Args, s)
			}
		}
	}
	if env, ok := m["env"].(map[string]interface{}); ok {
		cfg.Env = map[string]string{}
		for k, v := range env {
			if s, ok := v.(string); ok {
				cfg.Env[k] = s
			}
		}
	}
	if headers, ok := m["headers"].(map[string]interface{}); ok {
		cfg.Headers = map[string]string{}
		for k, v := range headers {
			if s, ok := v.(string); ok {
				cfg.Headers[k] = s
			}
		}
	}
	return cfg
}

func toSecurityScanData(data *scanner.ScanResult) *security.ScanData {
	sd := &security.ScanData{}
	for _, item := range data.Items {
		if item.Category != "mcp" || item.McpConfig == nil {
			continue
		}
		mcpCfg, _ := item.McpConfig.(map[string]interface{})
		si := security.ScanItem{
			Category:  item.Category,
			Name:      item.Name,
			MCPConfig: mcpCfg,
		}
		sd.Items = append(sd.Items, si)
	}
	return sd
}
