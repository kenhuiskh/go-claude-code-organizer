package server

// GET /api/context-budget?scope=<id>[&limit=<n>]
//
// Returns a token budget breakdown for a scope, mirroring the handler in
// src/server.mjs (~290 lines).  All system-overhead constants are copied
// verbatim from that source.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/mcpware/claude-code-organizer/internal/scanner"
	"github.com/mcpware/claude-code-organizer/internal/tokenizer"
)

// ── System overhead constants (copied from src/server.mjs) ──────────────────
//
// These are intentionally rounded estimates that change with Claude Code
// releases. Don't over-tune them — run `/context` in Claude Code for real
// numbers.

const (
	// SYSTEM_LOADED: system prompt + tools loaded part (~18K middle-ground).
	// Real measurements (v2.1.84, March 2026): 14.8K–20.2K depending on model.
	systemLoaded = 18000

	// SYSTEM_DEFERRED: system tools deferred part (~7K).
	systemDeferred = 7000

	// MCP_PER_UNIQUE_SERVER: average tokens per unique MCP server (~3100).
	// Real-world range: 385 (SQLite) to 17,000 (Jira). 3.1K is the median.
	mcpPerUniqueServer = 3100

	// CLAUDEMD_WRAPPER: <system-reminder> tags + headers (~100 tokens).
	claudeMdWrapper = 100

	// AUTOCOMPACT_BUFFER: Claude Code reserves ~13K for compaction.
	// Verified from ccsrc autoCompact.ts.
	autocompactBuffer = 13000

	// WARNING_THRESHOLD_BUFFER: tokens before warning user context is full.
	// ccsrc: WARNING_THRESHOLD_BUFFER_TOKENS
	warningThresholdBuffer = 20000

	// MAX_OUTPUT_TOKENS: reserved for model response.
	// ccsrc: MAX_OUTPUT_TOKENS_DEFAULT
	maxOutputTokens = 32000

	// importDepthLimit: maximum recursion depth for @import expansion.
	importDepthLimit = 5
)

// alwaysLoadedCategories are categories whose items are always in context.
var alwaysLoadedCategories = map[string]bool{
	"skill":   true,
	"rule":    true,
	"command": true,
	"agent":   true,
}

// loadedConfigNames are the CLAUDE.md variants that are loaded (settings.json is NOT).
var loadedConfigNames = map[string]bool{
	"CLAUDE.md":           true,
	".claude/CLAUDE.md":   true,
	"CLAUDE.md (managed)": true,
}

var htmlCommentRe = regexp.MustCompile(`(?s)<!--.*?-->`)
var frontmatterRe = regexp.MustCompile(`(?s)^---\n(.*?)\n---`)
var pathsFrontmatterRe = regexp.MustCompile(`(?m)^paths:`)
var skillDescRe = regexp.MustCompile(`(?s)description:\s*(.+(?:\n(?:[^\w-]|$).+)*)`)

// ── JSON response helpers ────────────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ── expandImports: recursive @import expansion with depth limit ──────────────

func expandImports(text, basePath string, depth int) string {
	if depth >= importDepthLimit {
		return text
	}
	home, _ := os.UserHomeDir()
	lines := strings.Split(text, "\n")
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasPrefix(line, "@") {
			importPath := strings.TrimSpace(line[1:])
			if strings.HasPrefix(importPath, "~") {
				importPath = home + importPath[1:]
			}
			if !filepath.IsAbs(importPath) {
				importPath = filepath.Join(basePath, importPath)
			}
			importPath = filepath.Clean(importPath)
			data, err := os.ReadFile(importPath)
			if err != nil {
				result = append(result, line) // keep original on failure
			} else {
				imported := expandImports(string(data), filepath.Dir(importPath), depth+1)
				result = append(result, imported)
			}
		} else {
			result = append(result, line)
		}
	}
	return strings.Join(result, "\n")
}

// stripHtmlComments removes block-level HTML comments from text.
func stripHtmlComments(text string) string {
	return htmlCommentRe.ReplaceAllString(text, "")
}

// ── Item tokenization entry ──────────────────────────────────────────────────

type budgetEntry struct {
	Category  string             `json:"category"`
	SubType   string             `json:"subType,omitempty"`
	Name      string             `json:"name"`
	Path      string             `json:"path,omitempty"`
	Tokens    int                `json:"tokens"`
	Confidence tokenizer.Confidence `json:"confidence"`
	SizeBytes int64              `json:"sizeBytes"`
	ScopeID   string             `json:"scopeId"`
	ScopeName string             `json:"scopeName"`
}

// scopeName looks up a scope name from the scan result.
func scopeName(data *scanner.ScanResult, scopeID string) string {
	for i := range data.Scopes {
		if data.Scopes[i].ID == scopeID {
			return data.Scopes[i].Name
		}
	}
	return scopeID
}

// tokenizeItems tokenises all relevant items belonging to scopeIDs.
// Returns two slices: loaded (always in context) and deferred (on-demand).
func tokenizeItems(data *scanner.ScanResult, scopeIDs map[string]bool) (loaded, deferred []budgetEntry) {
	for i := range data.Items {
		item := &data.Items[i]
		if !scopeIDs[item.ScopeID] {
			continue
		}
		relevant := alwaysLoadedCategories[item.Category] ||
			(item.Category == "config" && loadedConfigNames[item.Name]) ||
			item.Category == "mcp"
		if !relevant {
			continue
		}

		var text string
		switch item.Category {
		case "mcp":
			// MCP config JSON — the config itself is tiny; tool schemas are deferred.
			if item.McpConfig != nil {
				b, err := json.MarshalIndent(item.McpConfig, "", "  ")
				if err == nil {
					text = string(b)
				}
			}

		case "skill":
			// Claude Code injects skills as: "skill-name": Description
			// The Skill tool boilerplate (~430 tokens) is added as a constant.
			skillMdPath := filepath.Join(item.Path, "SKILL.md")
			content, err := os.ReadFile(skillMdPath)
			if err == nil {
				src := string(content)
				if m := frontmatterRe.FindStringSubmatch(src); m != nil {
					if dm := skillDescRe.FindStringSubmatch(m[1]); dm != nil {
						text = `"` + item.Name + `": ` + strings.TrimSpace(dm[1])
					}
				}
			}
			if text == "" {
				text = `"` + item.Name + `": ` + item.Description
			}

		default:
			// CLAUDE.md, rules, commands, agents: read file content.
			if item.Path != "" {
				data, err := os.ReadFile(item.Path)
				if err == nil {
					text = string(data)
					if item.Category == "config" && loadedConfigNames[item.Name] {
						text = expandImports(text, filepath.Dir(item.Path), 0)
						text = stripHtmlComments(text)
					}
					if item.Category == "rule" {
						text = stripHtmlComments(text)
					}
				}
			}
		}

		res := tokenizer.CountTokens(text)
		sn := scopeName(data, item.ScopeID)
		entry := budgetEntry{
			Category:   item.Category,
			SubType:    item.SubType,
			Name:       item.Name,
			Path:       item.Path,
			Tokens:     res.Tokens,
			Confidence: res.Confidence,
			SizeBytes:  item.SizeBytes,
			ScopeID:    item.ScopeID,
			ScopeName:  sn,
		}

		switch {
		case item.Category == "mcp":
			// MCP tool schemas are deferred when ToolSearch is active.
			deferred = append(deferred, entry)

		case item.Category == "rule" && text != "":
			// Rules with `paths:` frontmatter are on-demand; others are loaded.
			fm := ""
			if m := frontmatterRe.FindStringSubmatch(text); m != nil {
				fm = m[1]
			}
			if pathsFrontmatterRe.MatchString(fm) {
				deferred = append(deferred, entry)
			} else {
				loaded = append(loaded, entry)
			}

		default:
			loaded = append(loaded, entry)
		}
	}
	return
}

// addMemoryIndexFiles appends MEMORY.md entries (first 200 lines / 25 KB) for each scope.
func addMemoryIndexFiles(data *scanner.ScanResult, scopeIDs []string, target *[]budgetEntry) {
	home, _ := os.UserHomeDir()
	claudeDir := filepath.Join(home, ".claude")

	for _, sid := range scopeIDs {
		var scope *scanner.Scope
		for i := range data.Scopes {
			if data.Scopes[i].ID == sid {
				scope = &data.Scopes[i]
				break
			}
		}
		if scope == nil {
			continue
		}

		var memPath string
		if scope.ID == "global" {
			memPath = filepath.Join(claudeDir, "memory", "MEMORY.md")
		} else if scope.ClaudeProjectDir != nil {
			memPath = filepath.Join(*scope.ClaudeProjectDir, "memory", "MEMORY.md")
		}
		if memPath == "" {
			continue
		}

		raw, err := os.ReadFile(memPath)
		if err != nil {
			continue
		}
		text := string(raw)
		// Claude loads first 200 lines or 25 KB of MEMORY.md.
		lines := strings.SplitN(text, "\n", 201)
		if len(lines) > 200 {
			lines = lines[:200]
		}
		text = strings.Join(lines, "\n")
		if len(text) > 25000 {
			text = text[:25000]
		}

		res := tokenizer.CountTokens(text)
		if res.Tokens == 0 {
			continue
		}
		*target = append(*target, budgetEntry{
			Category:   "memory",
			SubType:    "index",
			Name:       "MEMORY.md",
			Path:       memPath,
			Tokens:     res.Tokens,
			Confidence: res.Confidence,
			SizeBytes:  int64(len([]byte(text))),
			ScopeID:    sid,
			ScopeName:  scope.Name,
		})
	}
}

// sumTokens returns the total token count across a slice of entries.
func sumTokens(entries []budgetEntry) int {
	total := 0
	for _, e := range entries {
		total += e.Tokens
	}
	return total
}

// ── Handler ──────────────────────────────────────────────────────────────────

// HandleContextBudget handles GET /api/context-budget?scope=<id>[&limit=<n>].
// It accepts a pre-computed *scanner.ScanResult so it can be called from the
// server with the cached scan data — matching the pattern used in server.mjs.
func HandleContextBudget(data *scanner.ScanResult) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method not allowed"})
			return
		}

		scopeID := r.URL.Query().Get("scope")
		if scopeID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Missing scope parameter"})
			return
		}

		var scope *scanner.Scope
		for i := range data.Scopes {
			if data.Scopes[i].ID == scopeID {
				scope = &data.Scopes[i]
				break
			}
		}
		if scope == nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "Scope not found"})
			return
		}

		// Build parent chain.
		var parentIDs []string
		cur := scope
		for cur.ParentID != nil {
			parentIDs = append(parentIDs, *cur.ParentID)
			var next *scanner.Scope
			for i := range data.Scopes {
				if data.Scopes[i].ID == *cur.ParentID {
					next = &data.Scopes[i]
					break
				}
			}
			cur = next
			if cur == nil {
				break
			}
		}

		currentSet := map[string]bool{scopeID: true}
		parentSet := make(map[string]bool, len(parentIDs))
		for _, pid := range parentIDs {
			parentSet[pid] = true
		}

		// Tokenise current scope and inherited (parent chain).
		currentLoaded, currentDeferred := tokenizeItems(data, currentSet)
		inheritedLoaded, inheritedDeferred := tokenizeItems(data, parentSet)

		// MEMORY.md files.
		addMemoryIndexFiles(data, []string{scopeID}, &currentLoaded)
		addMemoryIndexFiles(data, parentIDs, &inheritedLoaded)

		// Skill boilerplate.
		hasSkills := false
		for _, e := range append(currentLoaded, inheritedLoaded...) {
			if e.Category == "skill" {
				hasSkills = true
				break
			}
		}
		skillBoilerplate := 0
		if hasSkills {
			skillBoilerplate = 400
		}

		// MCP unique server count (deduplicated by name, disabled excluded).
		allScopeIDs := map[string]bool{scopeID: true}
		for _, pid := range parentIDs {
			allScopeIDs[pid] = true
		}
		mcpServerCount := 0
		uniqueMcpNames := map[string]bool{}
		for i := range data.Items {
			item := &data.Items[i]
			if item.Category != "mcp" || !allScopeIDs[item.ScopeID] {
				continue
			}
			// Skip disabled servers.
			if item.McpConfig != nil {
				if m, ok := item.McpConfig.(map[string]interface{}); ok {
					if disabled, ok := m["disabled"].(bool); ok && disabled {
						continue
					}
				}
			}
			mcpServerCount++
			uniqueMcpNames[item.Name] = true
		}
		mcpUniqueCount := len(uniqueMcpNames)
		mcpToolSchemaEstimate := mcpUniqueCount * mcpPerUniqueServer

		// Totals.
		loadedTotal := sumTokens(currentLoaded) +
			sumTokens(inheritedLoaded) +
			systemLoaded +
			skillBoilerplate +
			claudeMdWrapper

		deferredTotal := sumTokens(currentDeferred) +
			sumTokens(inheritedDeferred) +
			systemDeferred +
			mcpToolSchemaEstimate

		total := loadedTotal + deferredTotal

		contextLimit := 200000
		if lim := r.URL.Query().Get("limit"); lim != "" {
			if n, err := strconv.Atoi(lim); err == nil && n > 0 {
				contextLimit = n
			}
		}

		method := tokenizer.GetMethod()

		// Helper: ensure nil slices serialize as [] not null.
		toSlice := func(s []budgetEntry) []budgetEntry {
			if s == nil {
				return []budgetEntry{}
			}
			return s
		}

		currentLoadedOut := toSlice(currentLoaded)
		currentDeferredOut := toSlice(currentDeferred)
		inheritedLoadedOut := toSlice(inheritedLoaded)
		inheritedDeferredOut := toSlice(inheritedDeferred)

		// Backward-compat combined slices.
		currentAll := append(currentLoadedOut, currentDeferredOut...)
		inheritedAll := append(inheritedLoadedOut, inheritedDeferredOut...)

		resp := map[string]interface{}{
			"ok":        true,
			"scopeId":   scopeID,
			"scopeName": scope.Name,
			"alwaysLoaded": map[string]interface{}{
				"currentScope": map[string]interface{}{
					"items": currentLoadedOut,
					"total": sumTokens(currentLoadedOut),
				},
				"inherited": map[string]interface{}{
					"items": inheritedLoadedOut,
					"total": sumTokens(inheritedLoadedOut),
				},
				"system":          systemLoaded,
				"skillBoilerplate": skillBoilerplate,
				"total":           loadedTotal,
			},
			"deferred": map[string]interface{}{
				"currentScope": map[string]interface{}{
					"items": currentDeferredOut,
					"total": sumTokens(currentDeferredOut),
				},
				"inherited": map[string]interface{}{
					"items": inheritedDeferredOut,
					"total": sumTokens(inheritedDeferredOut),
				},
				"systemTools":    systemDeferred,
				"mcpToolSchemas": mcpToolSchemaEstimate,
				"mcpServerCount": mcpServerCount,
				"mcpUniqueCount": mcpUniqueCount,
				"total":          deferredTotal,
			},
			"total":               total,
			"contextLimit":        contextLimit,
			"autocompactBuffer":   autocompactBuffer,
			"maxOutputTokens":     maxOutputTokens,
			"warningZone":         contextLimit - warningThresholdBuffer - maxOutputTokens,
			"autocompactAt":       contextLimit - autocompactBuffer - maxOutputTokens,
			"percentUsed":         float64(int(float64(loadedTotal)/float64(contextLimit)*1000)) / 10.0,
			"percentWithDeferred": float64(int(float64(total)/float64(contextLimit)*1000)) / 10.0,
			"method":              method,
			// Backward-compat fields.
			"currentScope": map[string]interface{}{
				"items": currentAll,
				"total": sumTokens(currentLoadedOut) + sumTokens(currentDeferredOut),
			},
			"inherited": map[string]interface{}{
				"items": inheritedAll,
				"total": sumTokens(inheritedLoadedOut) + sumTokens(inheritedDeferredOut),
			},
			"systemOverhead": map[string]interface{}{
				"base":                   systemLoaded,
				"skillBoilerplate":       skillBoilerplate,
				"claudeMdWrapper":        claudeMdWrapper,
				"mcpServers":             mcpServerCount,
				"mcpUniqueServers":       mcpUniqueCount,
				"mcpEstimate":            mcpToolSchemaEstimate,
				"autocompactBuffer":      autocompactBuffer,
				"maxOutputTokens":        maxOutputTokens,
				"warningThresholdBuffer": warningThresholdBuffer,
				"total":                  systemLoaded + systemDeferred + skillBoilerplate + claudeMdWrapper + mcpToolSchemaEstimate,
				"confidence":             "estimated",
			},
		}

		writeJSON(w, http.StatusOK, resp)
	}
}
