// Package mcp implements the MCP server layer for Claude Code Organizer.
//
// Wraps scanner/mover/security as MCP tools so AI clients
// (Claude, Cursor, Windsurf) can discover and call them over stdio.
//
// Tools:
//   - scan_inventory
//   - move_item
//   - delete_item
//   - list_destinations
//   - audit_security
//
// Port of src/mcp-server.mjs.
package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mcpware/claude-code-organizer/internal/mover"
	"github.com/mcpware/claude-code-organizer/internal/scanner"
	"github.com/mcpware/claude-code-organizer/internal/security"
)

// ── Cached scan data ─────────────────────────────────────────────────────────

var cachedData *scanner.ScanResult

func freshScan() (*scanner.ScanResult, error) {
	data, err := scanner.Scan()
	if err != nil {
		return nil, err
	}
	cachedData = data
	return data, nil
}

func getOrScan() (*scanner.ScanResult, error) {
	if cachedData != nil {
		return cachedData, nil
	}
	return freshScan()
}

// findItem looks up an item in cached scan data by category + name + scopeId.
func findItem(category, name, scopeID string) *scanner.Item {
	if cachedData == nil {
		return nil
	}
	for i := range cachedData.Items {
		it := &cachedData.Items[i]
		if it.Category == category &&
			(it.Name == name || it.FileName == name) &&
			it.ScopeID == scopeID {
			return it
		}
	}
	return nil
}

// textResult wraps a JSON-serialised value in an MCP text content result.
func textResult(v interface{}) (*mcp.CallToolResult, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		b = []byte(fmt.Sprintf(`{"ok":false,"error":%q}`, err.Error()))
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(b)}},
	}, nil
}

func errResult(msg string) (*mcp.CallToolResult, error) {
	return textResult(map[string]interface{}{"ok": false, "error": msg})
}

// ── Tool input schemas ────────────────────────────────────────────────────────

// emptyInput is used for tools with no parameters.
type emptyInput struct{}

// itemLocator is shared by move, delete, and list_destinations.
type itemLocator struct {
	Category string `json:"category" jsonschema:"enum=memory,enum=skill,enum=mcp,enum=plan,enum=session,enum=command,enum=agent,enum=rule,description=Category of item"`
	Name     string `json:"name"     jsonschema:"description=Name of the item (as shown in scan_inventory results)"`
	ScopeID  string `json:"scopeId"  jsonschema:"description=Scope ID where the item lives"`
}

type moveInput struct {
	Category   string `json:"category"   jsonschema:"enum=memory,enum=skill,enum=mcp,enum=plan,enum=session,enum=command,enum=agent,enum=rule,description=Category of item to move"`
	Name       string `json:"name"       jsonschema:"description=Name of the item (as shown in scan_inventory results)"`
	FromScopeID string `json:"fromScopeId" jsonschema:"description=Source scope ID"`
	ToScopeID  string `json:"toScopeId"  jsonschema:"description=Destination scope ID"`
}

// ── Run ───────────────────────────────────────────────────────────────────────

// Run starts the MCP stdio server. It blocks until the server exits.
func Run() {
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "claude-code-organizer",
		Version: "0.18.1",
	}, nil)

	// ── scan_inventory ────────────────────────────────────────────────────────

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "scan_inventory",
			Description: "Scan all Claude Code configurations across Global and Project scopes. Returns memories, skills, MCP servers, hooks, configs, plugins, and plans with their file paths and metadata.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		func(ctx context.Context, req *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, emptyInput, error) {
			data, err := freshScan()
			if err != nil {
				r, _ := errResult(err.Error())
				return r, emptyInput{}, nil
			}
			r, _ := textResult(data)
			return r, emptyInput{}, nil
		},
	)

	// ── move_item ─────────────────────────────────────────────────────────────

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "move_item",
			Description: "Move a Claude Code configuration item (memory, skill, MCP server) from one scope to another. Run scan_inventory first to see available items and scope IDs.",
			InputSchema: json.RawMessage(`{
  "type": "object",
  "required": ["category","name","fromScopeId","toScopeId"],
  "properties": {
    "category":    {"type":"string","enum":["memory","skill","mcp","plan","session","command","agent","rule"],"description":"Category of item to move"},
    "name":        {"type":"string","description":"Name of the item (as shown in scan_inventory results)"},
    "fromScopeId": {"type":"string","description":"Source scope ID (e.g. \"global\" or the encoded project directory name)"},
    "toScopeId":   {"type":"string","description":"Destination scope ID"}
  }
}`),
		},
		func(ctx context.Context, req *mcp.CallToolRequest, in moveInput) (*mcp.CallToolResult, moveInput, error) {
			if _, err := getOrScan(); err != nil {
				r, _ := errResult(err.Error())
				return r, in, nil
			}
			item := findItem(in.Category, in.Name, in.FromScopeID)
			if item == nil {
				r, _ := errResult(fmt.Sprintf(
					"Item not found: %s %q in scope %q. Run scan_inventory first to see available items.",
					in.Category, in.Name, in.FromScopeID,
				))
				return r, in, nil
			}
			result := mover.MoveItem(*item, in.ToScopeID, cachedData.Scopes)
			if result.OK {
				_, _ = freshScan()
			}
			r, _ := textResult(result)
			return r, in, nil
		},
	)

	// ── delete_item ───────────────────────────────────────────────────────────

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "delete_item",
			Description: "Delete a Claude Code configuration item (memory, skill, MCP server entry). Run scan_inventory first to see available items and scope IDs.",
			InputSchema: json.RawMessage(`{
  "type": "object",
  "required": ["category","name","scopeId"],
  "properties": {
    "category": {"type":"string","enum":["memory","skill","mcp","plan","session","command","agent","rule"],"description":"Category of item to delete"},
    "name":     {"type":"string","description":"Name of the item (as shown in scan_inventory results)"},
    "scopeId":  {"type":"string","description":"Scope ID where the item lives"}
  }
}`),
		},
		func(ctx context.Context, req *mcp.CallToolRequest, in itemLocator) (*mcp.CallToolResult, itemLocator, error) {
			if _, err := getOrScan(); err != nil {
				r, _ := errResult(err.Error())
				return r, in, nil
			}
			item := findItem(in.Category, in.Name, in.ScopeID)
			if item == nil {
				r, _ := errResult(fmt.Sprintf(
					"Item not found: %s %q in scope %q. Run scan_inventory first to see available items.",
					in.Category, in.Name, in.ScopeID,
				))
				return r, in, nil
			}
			result := mover.DeleteItem(*item, cachedData.Scopes)
			if result.OK {
				_, _ = freshScan()
			}
			r, _ := textResult(result)
			return r, in, nil
		},
	)

	// ── list_destinations ─────────────────────────────────────────────────────

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "list_destinations",
			Description: "List valid destination scopes for a specific item. Shows where this item can be moved to.",
			InputSchema: json.RawMessage(`{
  "type": "object",
  "required": ["category","name","scopeId"],
  "properties": {
    "category": {"type":"string","enum":["memory","skill","mcp","plan","session","command","agent","rule"],"description":"Category of item"},
    "name":     {"type":"string","description":"Name of the item"},
    "scopeId":  {"type":"string","description":"Current scope ID of the item"}
  }
}`),
		},
		func(ctx context.Context, req *mcp.CallToolRequest, in itemLocator) (*mcp.CallToolResult, itemLocator, error) {
			if _, err := getOrScan(); err != nil {
				r, _ := errResult(err.Error())
				return r, in, nil
			}
			item := findItem(in.Category, in.Name, in.ScopeID)
			if item == nil {
				r, _ := errResult(fmt.Sprintf(
					"Item not found: %s %q in scope %q. Run scan_inventory first to see available items.",
					in.Category, in.Name, in.ScopeID,
				))
				return r, in, nil
			}
			destinations := mover.GetValidDestinations(*item, cachedData.Scopes)
			r, _ := textResult(map[string]interface{}{
				"ok":             true,
				"destinations":   destinations,
				"currentScopeId": item.ScopeID,
			})
			return r, in, nil
		},
	)

	// ── audit_security ────────────────────────────────────────────────────────

	mcp.AddTool(srv,
		&mcp.Tool{
			Name:        "audit_security",
			Description: "Scan all MCP servers for security vulnerabilities. Connects to each server, retrieves tool definitions, and runs pattern-based detection for prompt injection, tool poisoning, credential exposure, and other threats. Returns findings with severity levels and baseline comparison.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		func(ctx context.Context, req *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, emptyInput, error) {
			data, err := getOrScan()
			if err != nil {
				r, _ := errResult(err.Error())
				return r, emptyInput{}, nil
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
				r, _ := errResult(err.Error())
				return r, emptyInput{}, nil
			}

			r, _ := textResult(scanResults)
			return r, emptyInput{}, nil
		},
	)

	// ── Start stdio transport ─────────────────────────────────────────────────

	if err := srv.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		fmt.Fprintf(os.Stderr, "MCP server error: %v\n", err)
		os.Exit(1)
	}
}

// ── Security helper types ─────────────────────────────────────────────────────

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
		sd.Items = append(sd.Items, security.ScanItem{
			Category:  item.Category,
			Name:      item.Name,
			MCPConfig: mcpCfg,
		})
	}
	return sd
}
