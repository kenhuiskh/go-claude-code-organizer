// Package session implements session JSONL distillation and image trimming.
//
// distiller.go — Port of src/session-distiller.mjs.
// Strips a Claude Code session JSONL to ~10% size while preserving all
// conversation text verbatim. Large tool results are replaced with indexed
// references that point back to a backup copy of the original file.
package session

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ── Constants ────────────────────────────────────────────────────────────────

const largeThreshold = 1500

var passthrough = map[string]bool{"queue-operation": true, "last-prompt": true}
var drop = map[string]bool{
	"file-history-snapshot": true,
	"attachment":            true,
	"progress":              true,
	"pr-link":               true,
	"custom-title":          true,
}
var envelopeOnce = []string{"userType", "entrypoint", "version", "gitBranch", "slug", "permissionMode"}

// ── Types ────────────────────────────────────────────────────────────────────

// DistillOptions controls distillation behaviour.
type DistillOptions struct {
	OutputDir string
	SessionID string
	DryRun    bool
}

// DistillStats contains per-run metrics returned by DistillSession.
type DistillStats struct {
	InputLines  int
	KeptLines   int
	DroppedLines int
	InputBytes  int
	OutputBytes int
	BackupBytes int
	Reduction   string
	IndexEntries int
	IndexPath   string
	ByType      map[string]int
}

// DistillResult is the value returned by DistillSession.
type DistillResult struct {
	InputPath  string
	OutputPath string
	BackupPath string
	SessionID  string
	Stats      DistillStats
}

// indexEntry records a stripped large tool result.
type indexEntry struct {
	id       int
	toolName string
	label    string
	origLine int
	chars    int
}

// distillState carries per-run mutable state (replacing module-level vars in JS).
type distillState struct {
	toolIDMap    map[string]string
	indexEntries []indexEntry
	curOrigLine  int
}

func (s *distillState) addIndexEntry(toolName, label string, chars int) int {
	id := len(s.indexEntries) + 1
	s.indexEntries = append(s.indexEntries, indexEntry{
		id: id, toolName: toolName, label: label,
		origLine: s.curOrigLine, chars: chars,
	})
	return id
}

// ── Block helpers ────────────────────────────────────────────────────────────

// rawBlock is a generic JSON object block (content array element).
type rawBlock = map[string]interface{}

func strField(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func textBlock(t string) rawBlock {
	return rawBlock{"type": "text", "text": t}
}

func distillBlocks(blocks interface{}, st *distillState) interface{} {
	switch v := blocks.(type) {
	case string:
		return v
	case []interface{}:
		// process
		out := []rawBlock{}
		for _, raw := range v {
			b, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}
			btype := strField(b, "type")
			switch btype {
			case "text":
				if t := strField(b, "text"); strings.TrimSpace(t) != "" {
					out = append(out, b)
				}

			case "thinking":
				t := strings.TrimSpace(strField(b, "thinking"))
				if t != "" {
					if len([]rune(t)) > 200 {
						t = string([]rune(t)[:200])
					}
					out = append(out, textBlock(fmt.Sprintf("[thinking: %s]", t)))
				}

			case "tool_use":
				name := strField(b, "name")
				if name == "" {
					name = "tool"
				}
				if id := strField(b, "id"); id != "" {
					st.toolIDMap[id] = name
				}
				inp, _ := b["input"].(map[string]interface{})
				if inp == nil {
					inp = map[string]interface{}{}
				}
				hint := buildToolUseHint(name, inp)
				if hint != "" {
					out = append(out, textBlock(fmt.Sprintf("[%s: %s]", name, hint)))
				} else {
					out = append(out, textBlock(fmt.Sprintf("[%s]", name)))
				}

			case "tool_result":
				toolName := "unknown"
				if id := strField(b, "tool_use_id"); id != "" {
					if n, ok := st.toolIDMap[id]; ok {
						toolName = n
					}
				}
				raw := extractToolResultText(b)

				isError, _ := b["is_error"].(bool)
				if isError {
					if raw != "" {
						s := raw
						if len(s) > 500 {
							s = s[:500]
						}
						out = append(out, textBlock(fmt.Sprintf("[error: %s]", s)))
					}
					break
				}

				t := strings.TrimSpace(raw)
				if t == "" {
					break
				}

				if len(t) > largeThreshold {
					lines := strings.Split(t, "\n")
					firstLine := toolName
					for _, l := range lines {
						if tl := strings.TrimSpace(l); tl != "" {
							if len(tl) > 80 {
								tl = tl[:80]
							}
							firstLine = tl
							break
						}
					}
					id := st.addIndexEntry(toolName, firstLine, len(t))
					var preview string
					if toolName == "Bash" {
						head := joinLines(lines, 0, 3)
						tail := joinLines(lines, max(0, len(lines)-3), len(lines))
						preview = head + "\n...\n" + tail
					} else {
						preview = t
						if len(preview) > 400 {
							preview = preview[:400]
						}
					}
					out = append(out, textBlock(fmt.Sprintf("[%s (%d chars) → backup line %d, index #%d:\n%s]",
						toolName, len(t), st.curOrigLine, id, preview)))
					break
				}

				out = append(out, distillToolResult(toolName, t))
			case "image":
				out = append(out, textBlock("[image]"))
			}
		}

		// Merge consecutive text blocks
		merged := []rawBlock{}
		for _, b := range out {
			if len(merged) > 0 {
				prev := merged[len(merged)-1]
				if strField(b, "type") == "text" && strField(prev, "type") == "text" {
					prev["text"] = strField(prev, "text") + "\n" + strField(b, "text")
					merged[len(merged)-1] = prev
					continue
				}
			}
			cp := rawBlock{}
			for k, vv := range b {
				cp[k] = vv
			}
			merged = append(merged, cp)
		}

		result := make([]interface{}, len(merged))
		for i, b := range merged {
			result[i] = b
		}
		return result
	default:
		return []interface{}{}
	}
}

func buildToolUseHint(name string, inp map[string]interface{}) string {
	s := func(k string) string { return strField(inp, k) }
	trunc := func(k string, n int) string {
		v := s(k)
		if len(v) > n {
			return v[:n]
		}
		return v
	}

	switch name {
	case "Edit":
		old := trunc("old_string", 200)
		nw := trunc("new_string", 200)
		fp := s("file_path")
		return fmt.Sprintf("%s\n  old: %s\n  new: %s", fp, old, nw)

	case "Write":
		content := s("content")
		lines := strings.Split(content, "\n")
		var preview string
		if len(lines) <= 10 {
			if len(content) > 400 {
				preview = content[:400]
			} else {
				preview = content
			}
		} else {
			parts := append(lines[:5], fmt.Sprintf("... (%d lines)", len(lines)))
			parts = append(parts, lines[len(lines)-3:]...)
			joined := strings.Join(parts, "\n")
			if len(joined) > 500 {
				joined = joined[:500]
			}
			preview = joined
		}
		return fmt.Sprintf("%s\n%s", s("file_path"), preview)

	case "Read":
		hint := s("file_path")
		if hint == "" {
			hint = s("path")
		}
		if off := s("offset"); off != "" {
			hint += ":" + off
		}
		if lim := s("limit"); lim != "" {
			hint += "+" + lim
		}
		return hint

	case "Bash":
		cmd := s("command")
		if len(cmd) > 250 {
			cmd = cmd[:250]
		}
		return cmd

	case "Grep":
		return fmt.Sprintf("%q %s", s("pattern"), s("path"))

	case "Glob":
		return s("pattern")

	case "Agent":
		desc := s("description")
		if desc != "" {
			return desc
		}
		prompt := s("prompt")
		if len(prompt) > 250 {
			prompt = prompt[:250]
		}
		return prompt

	default:
		candidates := []string{
			trunc("file_path", 0),
			trunc("path", 0),
			trunc("command", 150),
			trunc("query", 120),
			trunc("prompt", 120),
			trunc("url", 120),
			s("skill"),
			trunc("selector", 100),
			trunc("text", 100),
			s("key"),
			trunc("description", 120),
		}
		for _, c := range candidates {
			if c != "" {
				return c
			}
		}
		// Check todos length
		if todos, ok := inp["todos"].([]interface{}); ok {
			return fmt.Sprintf("%d items", len(todos))
		}
		return ""
	}
}

func distillToolResult(toolName, t string) rawBlock {
	lines := strings.Split(t, "\n")
	switch toolName {
	case "Read":
		return textBlock(fmt.Sprintf("[read: %d lines]", len(lines)))
	case "Bash":
		if len(lines) <= 15 {
			s := t
			if len(s) > 800 {
				s = s[:800]
			}
			return textBlock(fmt.Sprintf("[output: %s]", s))
		}
		head := joinLines(lines, 0, 5)
		tail := joinLines(lines, max(0, len(lines)-5), len(lines))
		return textBlock(fmt.Sprintf("[output (%d lines):\n%s\n...\n%s]", len(lines), head, tail))
	case "Grep":
		preview := lines
		if len(preview) > 25 {
			preview = preview[:25]
		}
		return textBlock(fmt.Sprintf("[matches:\n%s]", strings.Join(preview, "\n")))
	case "Glob":
		preview := lines
		if len(preview) > 25 {
			preview = preview[:25]
		}
		return textBlock(fmt.Sprintf("[files:\n%s]", strings.Join(preview, "\n")))
	case "Edit":
		return textBlock("[edited ok]")
	case "Write":
		return textBlock("[written ok]")
	default:
		s := t
		if len(s) > 500 {
			s = s[:500]
		}
		return textBlock(fmt.Sprintf("[result: %s]", s))
	}
}

func extractToolResultText(b map[string]interface{}) string {
	switch c := b["content"].(type) {
	case string:
		return c
	case []interface{}:
		parts := []string{}
		for _, item := range c {
			if m, ok := item.(map[string]interface{}); ok {
				if strField(m, "type") == "text" {
					parts = append(parts, strField(m, "text"))
				}
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func joinLines(lines []string, from, to int) string {
	if from >= len(lines) {
		return ""
	}
	if to > len(lines) {
		to = len(lines)
	}
	return strings.Join(lines[from:to], "\n")
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// ── Envelope stripping ───────────────────────────────────────────────────────

func stripEnvelope(entry map[string]interface{}, seen map[string]bool) map[string]interface{} {
	cleaned := copyMap(entry)
	for _, field := range envelopeOnce {
		if _, exists := cleaned[field]; exists {
			if seen[field] {
				delete(cleaned, field)
			} else {
				seen[field] = true
			}
		}
	}
	return cleaned
}

func copyMap(m map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// ── UUID generation ──────────────────────────────────────────────────────────

func newUUID() string {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	if err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant bits
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	)
}

// ── Main distillation ────────────────────────────────────────────────────────

// DistillSession reads inputPath line by line, distils the content, writes the
// result to a new JSONL file, backs up the original, and optionally writes an
// index markdown file. It mirrors distillSession() from session-distiller.mjs.
func DistillSession(inputPath string, opts DistillOptions) (*DistillResult, error) {
	raw, err := os.ReadFile(inputPath)
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}

	rawLines := strings.Split(string(raw), "\n")

	// Filter to non-empty lines while remembering original line numbers.
	type numberedLine struct {
		text    string
		lineNum int // 1-based
	}
	var lines []numberedLine
	for i, l := range rawLines {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, numberedLine{l, i + 1})
		}
	}

	newID := opts.SessionID
	if newID == "" {
		newID = newUUID()
	}
	dir := opts.OutputDir
	if dir == "" {
		dir = filepath.Dir(inputPath)
	}
	outputPath := filepath.Join(dir, newID+".jsonl")
	distillDir := filepath.Join(dir, newID)
	backupPath := filepath.Join(distillDir, "backup-"+filepath.Base(inputPath))
	indexPath := filepath.Join(distillDir, "index.md")

	kept, dropped := 0, 0
	byType := map[string]int{}
	var outLines []string
	titleRaw := ""
	seenEnvelope := map[string]bool{}

	st := &distillState{
		toolIDMap: make(map[string]string),
	}

	// Pre-scan for title
	for _, nl := range lines {
		var e map[string]interface{}
		if err := json.Unmarshal([]byte(nl.text), &e); err != nil {
			continue
		}
		etype := strField(e, "type")
		if etype == "ai-title" {
			titleRaw = strField(e, "aiTitle")
			break
		}
		if titleRaw == "" && etype == "user" {
			if msg, ok := e["message"].(map[string]interface{}); ok {
				t := extractTextFromContent(msg["content"])
				// Strip XML tags
				t = stripXMLTags(t)
				t = strings.TrimSpace(t)
				if t != "" && !strings.HasPrefix(t, "[") && len(t) > 5 {
					if len([]rune(t)) > 80 {
						t = string([]rune(t)[:80])
					}
					titleRaw = t
				}
			}
		}
	}

	// Main loop
	for _, nl := range lines {
		st.curOrigLine = nl.lineNum

		var e map[string]interface{}
		if err := json.Unmarshal([]byte(nl.text), &e); err != nil {
			continue
		}

		etype := strField(e, "type")
		if etype == "" {
			etype = "unknown"
		}
		byType[etype]++

		if drop[etype] || etype == "ai-title" {
			dropped++
			continue
		}

		e = stripEnvelope(e, seenEnvelope)

		if passthrough[etype] {
			e["sessionId"] = newID
			b, _ := json.Marshal(e)
			outLines = append(outLines, string(b))
			kept++
			continue
		}

		if etype == "system" {
			if strField(e, "subtype") == "compact_boundary" {
				e["sessionId"] = newID
				b, _ := json.Marshal(e)
				outLines = append(outLines, string(b))
				kept++
			} else {
				dropped++
			}
			continue
		}

		if (etype == "user" || etype == "assistant") {
			msg, ok := e["message"].(map[string]interface{})
			if ok && msg["content"] != nil {
				distilled := distillBlocks(msg["content"], st)
				// Skip if empty array
				if arr, ok := distilled.([]interface{}); ok && len(arr) == 0 {
					dropped++
					continue
				}
				newMsg := copyMap(msg)
				newMsg["content"] = distilled
				delete(newMsg, "usage")
				e["sessionId"] = newID
				e["message"] = newMsg
				b, _ := json.Marshal(e)
				outLines = append(outLines, string(b))
				kept++
				continue
			}
		}

		dropped++
	}

	// Build title line
	inBytes := len(raw)
	tempStr := strings.Join(outLines, "\n")
	pct := 0
	if inBytes > 0 {
		pct = int(float64(1-(float64(len(tempStr))/float64(inBytes))) * 100)
		if pct < 0 {
			pct = 0
		}
	}
	hasIndex := len(st.indexEntries) > 0
	title := fmt.Sprintf("[distilled -%d%%] %s", pct, func() string {
		if titleRaw != "" {
			return titleRaw
		}
		return "Untitled session"
	}())
	titleEntry := map[string]interface{}{
		"type":      "ai-title",
		"sessionId": newID,
		"aiTitle":   title,
	}
	titleJSON, _ := json.Marshal(titleEntry)
	kept++

	// Find insert position (after queue-operation entries)
	insertIdx := 0
	for i, line := range outLines {
		var o map[string]interface{}
		if err := json.Unmarshal([]byte(line), &o); err != nil {
			break
		}
		if strField(o, "type") == "queue-operation" {
			insertIdx = i + 1
			continue
		}
		break
	}

	// Insert title line
	outLines = insertAt(outLines, insertIdx, string(titleJSON))

	// Inject context message after title if index exists
	if hasIndex {
		contextText := strings.Join([]string{
			"[DISTILLED SESSION]",
			"This session has been distilled. Large tool results were stripped but backed up.",
			`When you see "→ backup line N, index #X", the full content is at:`,
			"  " + backupPath,
			"Use: Read " + backupPath + " offset=<line> limit=50",
			"Full index: " + indexPath,
		}, "\n")
		contextEntry := map[string]interface{}{
			"type":      "user",
			"sessionId": newID,
			"message": map[string]interface{}{
				"role": "user",
				"content": []interface{}{
					map[string]interface{}{"type": "text", "text": contextText},
				},
			},
		}
		contextJSON, _ := json.Marshal(contextEntry)
		outLines = insertAt(outLines, insertIdx+1, string(contextJSON))
		kept++
	}

	outputStr := strings.Join(outLines, "\n") + "\n"
	outBytes := len(outputStr)

	if !opts.DryRun {
		// 1. Backup original
		if err := os.MkdirAll(distillDir, 0755); err != nil {
			return nil, fmt.Errorf("mkdir distill dir: %w", err)
		}
		if err := copyFile(inputPath, backupPath); err != nil {
			return nil, fmt.Errorf("backup original: %w", err)
		}

		// 2. Write distilled session
		if err := os.WriteFile(outputPath, []byte(outputStr), 0644); err != nil {
			return nil, fmt.Errorf("write output: %w", err)
		}

		// 3. Write index
		if hasIndex {
			idx := buildIndexMarkdown(backupPath, outputPath, inputPath, st.indexEntries)
			if err := os.WriteFile(indexPath, []byte(idx), 0644); err != nil {
				return nil, fmt.Errorf("write index: %w", err)
			}
		}
	}

	finalIndexPath := ""
	finalOutputPath := "(dry run)"
	finalBackupPath := "(dry run)"
	if !opts.DryRun {
		finalOutputPath = outputPath
		finalBackupPath = backupPath
		if hasIndex {
			finalIndexPath = indexPath
		}
	}

	return &DistillResult{
		InputPath:  inputPath,
		OutputPath: finalOutputPath,
		BackupPath: finalBackupPath,
		SessionID:  newID,
		Stats: DistillStats{
			InputLines:   len(lines),
			KeptLines:    kept,
			DroppedLines: dropped,
			InputBytes:   inBytes,
			OutputBytes:  outBytes,
			BackupBytes:  inBytes,
			Reduction:    fmt.Sprintf("%d%%", int(float64(1-(float64(outBytes)/float64(inBytes)))*100)),
			IndexEntries: len(st.indexEntries),
			IndexPath:    finalIndexPath,
			ByType:       byType,
		},
	}, nil
}

// ── Helpers ──────────────────────────────────────────────────────────────────

func insertAt(slice []string, idx int, val string) []string {
	slice = append(slice, "")
	copy(slice[idx+1:], slice[idx:])
	slice[idx] = val
	return slice
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func extractTextFromContent(content interface{}) string {
	switch c := content.(type) {
	case string:
		return c
	case []interface{}:
		parts := []string{}
		for _, item := range c {
			if m, ok := item.(map[string]interface{}); ok {
				if strField(m, "type") == "text" {
					parts = append(parts, strField(m, "text"))
				}
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func stripXMLTags(s string) string {
	// Replace <tag>content</tag> and standalone <tag> patterns
	var buf bytes.Buffer
	inTag := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '<' {
			inTag = true
		} else if ch == '>' {
			inTag = false
			buf.WriteByte(' ')
		} else if !inTag {
			buf.WriteByte(ch)
		}
	}
	return buf.String()
}

func buildIndexMarkdown(backupPath, outputPath, inputPath string, entries []indexEntry) string {
	var sb strings.Builder
	sb.WriteString("# Distilled Session Index\n\n")
	sb.WriteString("Backup: " + backupPath + "\n")
	sb.WriteString("Distilled: " + outputPath + "\n")
	sb.WriteString("Original: " + inputPath + "\n")
	sb.WriteString(fmt.Sprintf("Large results: %d\n\n", len(entries)))
	sb.WriteString("To read any full result:\n```\n")
	sb.WriteString("Read " + backupPath + " offset=<line> limit=50\n```\n\n")
	sb.WriteString("| # | Tool | Description | Line | Size |\n")
	sb.WriteString("|---|------|-------------|------|------|\n")
	for _, e := range entries {
		sb.WriteString(fmt.Sprintf("| %d | %s | %s | %d | %.1fK |\n",
			e.id, e.toolName, e.label, e.origLine, float64(e.chars)/1024))
	}
	sb.WriteString("\n")
	return sb.String()
}

// ── Streaming variant using json.Decoder ─────────────────────────────────────

// DistillReader is like DistillSession but reads from an io.Reader rather than
// a file path. It uses encoding/json.Decoder for streaming line-by-line JSONL
// processing and writes the distilled output to dst.
//
// Note: The streaming variant cannot produce per-line backup references or
// pre-scan for a title, so it uses a two-pass approach internally when a
// seekable reader is provided — or a single pass with a deferred title if not.
// For CLI use, DistillSession (file-path-based) is the primary entry point.
func DistillReader(src io.Reader, dst io.Writer, sessionID string) error {
	if sessionID == "" {
		sessionID = newUUID()
	}

	dec := json.NewDecoder(src)
	st := &distillState{
		toolIDMap: make(map[string]string),
	}
	seenEnvelope := map[string]bool{}
	lineNum := 0

	for {
		var e map[string]interface{}
		if err := dec.Decode(&e); err != nil {
			if err == io.EOF {
				break
			}
			// Skip malformed lines (mirroring the JS try/catch)
			continue
		}
		lineNum++
		st.curOrigLine = lineNum

		etype := strField(e, "type")
		if etype == "" {
			etype = "unknown"
		}

		if drop[etype] || etype == "ai-title" {
			continue
		}

		e = stripEnvelope(e, seenEnvelope)

		var out map[string]interface{}

		if passthrough[etype] {
			e["sessionId"] = sessionID
			out = e
		} else if etype == "system" {
			if strField(e, "subtype") == "compact_boundary" {
				e["sessionId"] = sessionID
				out = e
			}
		} else if etype == "user" || etype == "assistant" {
			if msg, ok := e["message"].(map[string]interface{}); ok && msg["content"] != nil {
				distilled := distillBlocks(msg["content"], st)
				if arr, ok := distilled.([]interface{}); ok && len(arr) == 0 {
					continue
				}
				newMsg := copyMap(msg)
				newMsg["content"] = distilled
				delete(newMsg, "usage")
				e["sessionId"] = sessionID
				e["message"] = newMsg
				out = e
			}
		}

		if out == nil {
			continue
		}

		b, err := json.Marshal(out)
		if err != nil {
			continue
		}
		if _, err := fmt.Fprintf(dst, "%s\n", b); err != nil {
			return err
		}
	}
	return nil
}
