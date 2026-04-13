// Package security provides MCP server introspection and security scanning.
//
// introspector.go — Connect to live MCP servers and retrieve tool definitions.
// Implements a minimal JSON-RPC 2.0 client over stdio (os/exec) and streamable
// HTTP (net/http). Computes SHA256 baseline hashes for rug-pull detection.
//
// Ported from src/mcp-introspector.mjs (~280 lines).
package security

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"
)

// ── Constants ────────────────────────────────────────────────────────────────

const (
	introspectTimeout = 15 * time.Second
	maxTools          = 500
	maxDescBytes      = 50 * 1024
	maxConcurrency    = 5
)

// ── Types ────────────────────────────────────────────────────────────────────

// MCPServerConfig mirrors the config fields that appear in Claude Code's
// mcpServers JSON objects.
type MCPServerConfig struct {
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// MCPItem represents a single MCP server entry from the scanner inventory.
type MCPItem struct {
	Name      string          `json:"name"`
	ScopeID   string          `json:"scopeId"`
	Path      string          `json:"path"`
	MCPConfig MCPServerConfig `json:"mcpConfig"`
}

// MCPTool is one tool exposed by a server.
type MCPTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// IntrospectResult is the enriched result for one MCP server.
type IntrospectResult struct {
	ServerName string            `json:"serverName"`
	ScopeID    string            `json:"scopeId"`
	ConfigPath string            `json:"configPath"`
	Config     MCPServerConfig   `json:"config"`
	OK         bool              `json:"ok"`
	Tools      []MCPTool         `json:"tools"`
	ToolHashes map[string]string `json:"toolHashes"`
	Error      string            `json:"error,omitempty"`
	ServerInfo any               `json:"serverInfo,omitempty"`
}

// ProgressEvent is sent to the optional onProgress callback.
type ProgressEvent struct {
	ServerName string `json:"serverName"`
	Status     string `json:"status"` // "connecting" | "done" | "error"
	ToolCount  int    `json:"toolCount,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ── JSON-RPC helpers ─────────────────────────────────────────────────────────

var rpcCounter atomic.Int64

type jsonRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func newRequest(method string, params any) ([]byte, error) {
	id := rpcCounter.Add(1)
	req := jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      id,
		Method:  method,
		Params:  params,
	}
	return json.Marshal(req)
}

type initializeParams struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities"`
	ClientInfo      clientInfo     `json:"clientInfo"`
}

type clientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

var defaultClientInfo = initializeParams{
	ProtocolVersion: "2024-11-05",
	Capabilities:    map[string]any{},
	ClientInfo:      clientInfo{Name: "cco-security-scanner", Version: "1.0.0"},
}

// ── Tool helpers ─────────────────────────────────────────────────────────────

func parseMCPTools(raw json.RawMessage) []MCPTool {
	var result struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil
	}

	tools := make([]MCPTool, 0, len(result.Tools))
	for i, t := range result.Tools {
		if i >= maxTools {
			break
		}
		desc := t.Description
		if len(desc) > maxDescBytes {
			desc = desc[:maxDescBytes]
		}
		schema := t.InputSchema
		if schema == nil {
			schema = map[string]any{}
		}
		tools = append(tools, MCPTool{
			Name:        t.Name,
			Description: desc,
			InputSchema: schema,
		})
	}
	return tools
}

// ── Stdio MCP client ─────────────────────────────────────────────────────────

// introspectStdioServer spawns the MCP server process, performs the JSON-RPC
// handshake (initialize → tools/list) over its stdin/stdout, and returns the
// tool list.  It kills the child process on completion or timeout.
func introspectStdioServer(cfg MCPServerConfig, serverName string) IntrospectResult {
	if cfg.Command == "" {
		return IntrospectResult{OK: false, Tools: []MCPTool{}, Error: "no command specified"}
	}

	ctx, cancel := context.WithTimeout(context.Background(), introspectTimeout)
	defer cancel()

	// Merge caller env over current process env
	env := os.Environ()
	for k, v := range cfg.Env {
		env = append(env, fmt.Sprintf("%s=%s", k, v))
	}

	cmd := exec.CommandContext(ctx, cfg.Command, cfg.Args...)
	cmd.Env = env

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return IntrospectResult{OK: false, Tools: []MCPTool{}, Error: fmt.Sprintf("stdin pipe: %v", err)}
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return IntrospectResult{OK: false, Tools: []MCPTool{}, Error: fmt.Sprintf("stdout pipe: %v", err)}
	}

	// Discard stderr — many servers log here
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		return IntrospectResult{OK: false, Tools: []MCPTool{}, Error: fmt.Sprintf("spawn failed: %v", err)}
	}

	defer func() {
		// Ensure the child is cleaned up regardless of exit path
		stdin.Close()
		cmd.Process.Kill() //nolint:errcheck
		cmd.Wait()         //nolint:errcheck
	}()

	type result struct {
		r   IntrospectResult
		err error
	}

	ch := make(chan result, 1)

	go func() {
		scanner := bufio.NewScanner(stdout)
		initialized := false

		// Send initialize request
		initReq, err := newRequest("initialize", defaultClientInfo)
		if err != nil {
			ch <- result{r: IntrospectResult{OK: false, Tools: []MCPTool{}, Error: fmt.Sprintf("marshal init: %v", err)}}
			return
		}
		if _, err := fmt.Fprintf(stdin, "%s\n", initReq); err != nil {
			ch <- result{r: IntrospectResult{OK: false, Tools: []MCPTool{}, Error: fmt.Sprintf("write init: %v", err)}}
			return
		}

		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}

			var msg jsonRPCResponse
			if err := json.Unmarshal(line, &msg); err != nil {
				// Skip non-JSON lines (e.g. log output mixed into stdout)
				continue
			}

			if msg.Error != nil {
				ch <- result{r: IntrospectResult{
					OK:    false,
					Tools: []MCPTool{},
					Error: fmt.Sprintf("RPC error: %s", msg.Error.Message),
				}}
				return
			}

			if msg.Result == nil {
				continue
			}

			if !initialized {
				// initialize response — send tools/list
				initialized = true
				toolsReq, err := newRequest("tools/list", map[string]any{})
				if err != nil {
					ch <- result{r: IntrospectResult{OK: false, Tools: []MCPTool{}, Error: fmt.Sprintf("marshal tools/list: %v", err)}}
					return
				}
				if _, err := fmt.Fprintf(stdin, "%s\n", toolsReq); err != nil {
					ch <- result{r: IntrospectResult{OK: false, Tools: []MCPTool{}, Error: fmt.Sprintf("write tools/list: %v", err)}}
					return
				}
			} else {
				// tools/list response
				tools := parseMCPTools(msg.Result)
				ch <- result{r: IntrospectResult{
					OK:         true,
					Tools:      tools,
					ServerInfo: msg.Result,
				}}
				return
			}
		}

		if err := scanner.Err(); err != nil {
			ch <- result{r: IntrospectResult{OK: false, Tools: []MCPTool{}, Error: fmt.Sprintf("stdout read: %v", err)}}
			return
		}

		// stdout closed without a tools/list result
		ch <- result{r: IntrospectResult{OK: false, Tools: []MCPTool{}, Error: "server closed stdout without tools/list response"}}
	}()

	select {
	case res := <-ch:
		return res.r
	case <-ctx.Done():
		return IntrospectResult{
			OK:    false,
			Tools: []MCPTool{},
			Error: fmt.Sprintf("timeout after %ds", int(introspectTimeout.Seconds())),
		}
	}
}

// ── HTTP MCP client ──────────────────────────────────────────────────────────

// introspectHTTPServer connects to a streamable-HTTP MCP endpoint, performs
// initialize → tools/list via POST requests, and returns the tool list.
// It tries both <url> and <url>/mcp endpoints.
func introspectHTTPServer(cfg MCPServerConfig, serverName string) IntrospectResult {
	if cfg.URL == "" {
		return IntrospectResult{OK: false, Tools: []MCPTool{}, Error: "no URL specified"}
	}

	client := &http.Client{Timeout: introspectTimeout}
	endpoints := []string{cfg.URL, cfg.URL + "/mcp"}

	for _, endpoint := range endpoints {
		result, ok := tryHTTPEndpoint(client, endpoint, cfg.Headers)
		if ok {
			return result
		}
	}

	return IntrospectResult{OK: false, Tools: []MCPTool{}, Error: "could not connect via HTTP"}
}

func tryHTTPEndpoint(client *http.Client, endpoint string, extraHeaders map[string]string) (IntrospectResult, bool) {
	// ── Step 1: initialize ───────────────────────────────────────────────────
	initReq, err := newRequest("initialize", defaultClientInfo)
	if err != nil {
		return IntrospectResult{}, false
	}

	initHTTP, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(initReq))
	if err != nil {
		return IntrospectResult{}, false
	}
	initHTTP.Header.Set("Content-Type", "application/json")
	for k, v := range extraHeaders {
		initHTTP.Header.Set(k, v)
	}

	initResp, err := client.Do(initHTTP)
	if err != nil {
		return IntrospectResult{}, false
	}
	defer initResp.Body.Close()

	if initResp.StatusCode < 200 || initResp.StatusCode >= 300 {
		return IntrospectResult{}, false
	}

	var initData jsonRPCResponse
	if err := json.NewDecoder(initResp.Body).Decode(&initData); err != nil {
		return IntrospectResult{}, false
	}
	if initData.Result == nil {
		return IntrospectResult{}, false
	}

	// Capture optional MCP session ID
	sessionID := initResp.Header.Get("mcp-session-id")

	// ── Step 2: tools/list ───────────────────────────────────────────────────
	toolsReq, err := newRequest("tools/list", map[string]any{})
	if err != nil {
		return IntrospectResult{}, false
	}

	toolsHTTP, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(toolsReq))
	if err != nil {
		return IntrospectResult{}, false
	}
	toolsHTTP.Header.Set("Content-Type", "application/json")
	for k, v := range extraHeaders {
		toolsHTTP.Header.Set(k, v)
	}
	if sessionID != "" {
		toolsHTTP.Header.Set("mcp-session-id", sessionID)
	}

	toolsResp, err := client.Do(toolsHTTP)
	if err != nil {
		return IntrospectResult{}, false
	}
	defer toolsResp.Body.Close()

	if toolsResp.StatusCode < 200 || toolsResp.StatusCode >= 300 {
		return IntrospectResult{}, false
	}

	var toolsData jsonRPCResponse
	if err := json.NewDecoder(toolsResp.Body).Decode(&toolsData); err != nil {
		return IntrospectResult{}, false
	}

	tools := parseMCPTools(toolsData.Result)
	return IntrospectResult{
		OK:         true,
		Tools:      tools,
		ServerInfo: toolsData.Result,
	}, true
}

// ── SHA256 hashing ───────────────────────────────────────────────────────────

// HashTool computes a SHA256 fingerprint of a single tool definition.
// The hash is taken over the JSON-serialized {name, description, inputSchema}
// object — identical to the Node.js implementation's hashTool function.
func HashTool(tool MCPTool) string {
	data, _ := json.Marshal(map[string]any{
		"name":        tool.Name,
		"description": tool.Description,
		"inputSchema": tool.InputSchema,
	})
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum)
}

// HashServerTools returns a map of toolName → SHA256 hex for all tools in a
// server result, suitable for baseline comparison (rug-pull detection).
func HashServerTools(tools []MCPTool) map[string]string {
	hashes := make(map[string]string, len(tools))
	for _, t := range tools {
		hashes[t.Name] = HashTool(t)
	}
	return hashes
}

// ── Main introspection entry point ───────────────────────────────────────────

// IntrospectServers connects to all MCP servers in mcpItems concurrently
// (up to maxConcurrency = 5 at a time), retrieves their tool definitions, and
// returns enriched IntrospectResult values.  Servers with the same name+command
// (or name+url) are deduplicated before introspection.
//
// onProgress, if non-nil, is called once before each server is dialed
// (status="connecting") and once after completion (status="done"/"error").
// It is called from goroutines — the callback must be goroutine-safe.
func IntrospectServers(mcpItems []MCPItem, onProgress func(ProgressEvent)) []IntrospectResult {
	// ── Deduplicate by name + command/url ────────────────────────────────────
	seen := make(map[string]struct{}, len(mcpItems))
	unique := make([]MCPItem, 0, len(mcpItems))
	for _, item := range mcpItems {
		key := item.Name + "::"
		if item.MCPConfig.Command != "" {
			key += item.MCPConfig.Command
		} else {
			key += item.MCPConfig.URL
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, item)
	}

	// ── Fan-out with semaphore-bounded concurrency ───────────────────────────
	sem := semaphore.NewWeighted(maxConcurrency)
	results := make([]IntrospectResult, len(unique))

	// Use a WaitGroup-style pattern: acquire sem slot, launch goroutine, release
	// when done.  We collect results by index so ordering matches input.
	done := make(chan struct{})
	go func() {
		// close done when all goroutines have signalled
		defer close(done)
	}()

	type indexedResult struct {
		idx int
		r   IntrospectResult
	}
	resCh := make(chan indexedResult, len(unique))

	ctx := context.Background()

	for i, item := range unique {
		// Acquire semaphore slot (blocks when 5 goroutines are already running)
		if err := sem.Acquire(ctx, 1); err != nil {
			break // context cancelled
		}

		go func(idx int, item MCPItem) {
			defer sem.Release(1)

			if onProgress != nil {
				onProgress(ProgressEvent{ServerName: item.Name, Status: "connecting"})
			}

			cfg := item.MCPConfig
			var r IntrospectResult

			switch {
			case cfg.Command != "":
				r = introspectStdioServer(cfg, item.Name)
			case cfg.URL != "":
				r = introspectHTTPServer(cfg, item.Name)
			default:
				r = IntrospectResult{
					OK:    false,
					Tools: []MCPTool{},
					Error: "no command or URL in config",
				}
			}

			r.ServerName = item.Name
			r.ScopeID = item.ScopeID
			r.ConfigPath = item.Path
			r.Config = cfg

			if r.OK {
				r.ToolHashes = HashServerTools(r.Tools)
			} else {
				r.ToolHashes = map[string]string{}
				if r.Tools == nil {
					r.Tools = []MCPTool{}
				}
			}

			if onProgress != nil {
				evt := ProgressEvent{
					ServerName: item.Name,
					ToolCount:  len(r.Tools),
				}
				if r.OK {
					evt.Status = "done"
				} else {
					evt.Status = "error"
					evt.Error = r.Error
				}
				onProgress(evt)
			}

			resCh <- indexedResult{idx: idx, r: r}
		}(i, item)
	}

	// Drain results channel
	for range unique {
		ir := <-resCh
		results[ir.idx] = ir.r
	}

	return results
}
