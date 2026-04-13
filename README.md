# go-cco — Claude Code Organizer (Go Port)

> A Go rewrite of [Claude Code Organizer](https://github.com/mcpware/claude-code-organizer).  
> If you find the original useful, please ⭐ it!

---

## About

This project is a **port of `claude-code-organizer` from Node.js to Go**, driven entirely by AI-assisted development. The primary goal is **learning** — specifically, how to use AI to rewrite a real-world project from one language to another.

> ⚠️ This is not 100% production-tested, but it works for personal use.

---

## Features

- **Web Dashboard** — Browser UI to manage Claude Code configurations (memories, skills, MCP servers, plans, etc.) across Global and Project scopes.
- **MCP Server Mode** — Exposes tools over stdio for AI clients (Claude, Cursor, Windsurf) to call directly. (Not being Tested)
- **Session Distiller** — Condenses large Claude session JSONL files.

### MCP Tools

| Tool | Description |
|---|---|
| `scan_inventory` | Scan all Claude Code configurations across scopes |
| `move_item` | Move a config item (memory, skill, MCP) between scopes |
| `delete_item` | Delete a config item |
| `list_destinations` | List valid destination scopes for an item |
| `audit_security` | Scan MCP servers for security vulnerabilities |

---

## Prerequisites

- **Go 1.25+** — [Install Go](https://go.dev/dl/)
- Git

---


## Project Structure

```
.
├── main.go              # Entry point — flags, routing to modes
├── cmd/mcp/             # MCP stdio server (tools: scan, move, delete, audit)
├── internal/
│   ├── scanner/         # Scans Claude configs across scopes
│   ├── mover/           # Moves / deletes config items
│   ├── security/        # MCP security auditing
│   ├── session/         # Session JSONL distillation
│   └── server/          # HTTP server for the web dashboard
└── ui/                  # Embedded frontend assets
```

---

## Learning Goals

This project demonstrates:

1. Porting a Node.js/TypeScript codebase to idiomatic Go
2. Using AI (Claude) as a pair programmer throughout the rewrite
3. Embedding static assets with `//go:embed`
4. Implementing an MCP server in Go using `modelcontextprotocol/go-sdk`

---

## Credits

- Original project: [mcpware/claude-code-organizer](https://github.com/mcpware/claude-code-organizer)
- MCP Go SDK: [modelcontextprotocol/go-sdk](https://github.com/modelcontextprotocol/go-sdk)
