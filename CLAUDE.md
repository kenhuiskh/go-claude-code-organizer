# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## About

A Go port of [mcpware/claude-code-organizer](https://github.com/mcpware/claude-code-organizer) (originally Node.js/TypeScript). It provides a web dashboard and MCP server for managing Claude Code configurations (memories, skills, MCP servers, plans, etc.) across Global and Project scopes.

## Commands

```bash
# Build
go build ./...

# Run tests
go test ./...

# Run a single test
go test ./internal/scanner/ -run TestResolveEncodedProjectPath

# Run the web dashboard (default port 3847)
go run main.go

# Run on a custom port
go run main.go --port 8080

# Run as MCP stdio server
go run main.go --mcp

# Distill a session JSONL file
go run main.go --distill /path/to/session.jsonl
```

## Architecture

### Entry point (`main.go`)
Parses three flags (`--mcp`, `--distill`, `--port`) to dispatch into one of three modes:
- Default: HTTP server mode — opens browser, starts `internal/server`
- `--mcp`: stdio MCP server via `cmd/mcp`
- `--distill`: one-shot session condensation via `internal/session`

On first run (HTTP mode), auto-installs a `/cco` skill to `~/.claude/commands/cco.md`.

### Core data flow
`scanner.Scan()` → `server.go` cache → HTTP API → `ui/` (vanilla JS frontend, no build step)

The scanner discovers all Claude Code customizations from the filesystem:
- **Global scope**: `~/.claude/` (memories, skills, MCP servers, configs, hooks, settings, commands, agents, rules, plans, plugins)
- **Project scopes**: `~/.claude/projects/<encoded-path>/` — one entry per project that has content

`scanner.ResolveEncodedProjectPath()` decodes Claude's lossy path encoding (replaces `/` and `_` with `-`) back to a real filesystem path using DFS backtracking.

### Packages

| Package | Responsibility |
|---|---|
| `internal/scanner` | Discovery engine — reads all Claude configs, builds `ScanResult` with `[]Scope` and `[]Item` |
| `internal/server` | HTTP server — routes only, all logic delegates to other packages; has a scan result cache with `freshScan`/`getOrScan`/`invalidateCache` |
| `internal/mover` | Move/delete items between scopes |
| `internal/security` | MCP security auditing — introspects running servers, pattern-based vulnerability detection |
| `internal/session` | Session JSONL distillation — condenses large conversation files |
| `internal/backup` | Git-based backup of Claude configs to `~/.claude-backups/` |
| `internal/tokenizer` | Token counting (via tiktoken-go) for context budget |
| `internal/effective` | Effective settings computation |
| `cmd/mcp` | MCP stdio server wrapping scanner/mover/security as 5 tools |
| `ui/` | Embedded frontend assets (vanilla JS, no build step) served via `//go:embed` |

### Key types (`internal/scanner`)
- `Scope` — represents a Claude scope (global or project), identified by `ID` (either `"global"` or the encoded project directory name)
- `Item` — a single config artifact with `Category` (memory/skill/mcp/config/hook/setting/plan/session/rule/command/agent/plugin), `ScopeID`, `Name`, `Path`, and optional fields like `McpConfig`, `Locked`, `Deletable`
- `ScanResult` — top-level response containing `[]Scope`, `[]Item`, `Counts`, `EnterpriseMcp`

### HTTP API
All endpoints are in `internal/server/server.go`. The server auto-shuts down after 5 minutes with no browser connection (or 30s after all tabs close).

Path safety: all file operations validate paths are under `$HOME` using `isPathAllowed()`.

### MCP server (`cmd/mcp`)
Uses `modelcontextprotocol/go-sdk`. The 5 tools are: `scan_inventory`, `move_item`, `delete_item`, `list_destinations`, `audit_security`.

### Platform-specific files
`internal/scanner/birthtime_*.go` — platform-specific file birth time (`ctime`) implementations for Linux, Darwin, and Windows.
