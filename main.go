package main

import (
	"embed"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	mcpserver "github.com/mcpware/claude-code-organizer/cmd/mcp"
	"github.com/mcpware/claude-code-organizer/internal/server"
	"github.com/mcpware/claude-code-organizer/internal/session"
)

//go:embed ui/*
var uiFiles embed.FS

// ccoSkillContent is the /cco skill written to ~/.claude/commands/cco.md on first run.
const ccoSkillContent = `---
description: Open Claude Code Organizer dashboard to manage memories, skills, MCP servers across scopes
---

Open Claude Code Organizer:

` + "```" + `bash
cco
` + "```" + `

Or if you installed it differently:

` + "```" + `bash
npx @mcpware/claude-code-organizer
` + "```" + `
`

func main() {
	port := flag.Int("port", 3847, "HTTP server port")
	mcpMode := flag.Bool("mcp", false, "Start in MCP stdio server mode")
	distill := flag.String("distill", "", "Distill a session JSONL file")
	flag.Parse()

	switch {
	case *mcpMode:
		// Start MCP server (delegates to cmd/mcp package)
		mcpserver.Run()

	case *distill != "":
		// Distill a session JSONL file
		result, err := session.DistillSession(*distill, session.DistillOptions{})
		if err != nil {
			fmt.Fprintf(os.Stderr, "distill: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Distilled: %s\n", result.OutputPath)
		fmt.Printf("Backup:    %s\n", result.BackupPath)
		fmt.Printf("Reduction: %s\n", result.Stats.Reduction)

	default:
		// HTTP server mode
		autoInstallSkill()
		// Open browser (non-blocking)
		go openBrowser(fmt.Sprintf("http://localhost:%d", *port))
		// Start server (blocks)
		if err := server.Start(*port, uiFiles); err != nil {
			fmt.Fprintf(os.Stderr, "server: %v\n", err)
			os.Exit(1)
		}
	}
}

// autoInstallSkill writes the /cco skill to ~/.claude/commands/cco.md if it
// doesn't already exist. This is a best-effort operation; errors are silently
// ignored to avoid breaking the first-run experience.
func autoInstallSkill() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	commandsDir := filepath.Join(home, ".claude", "commands")
	skillPath := filepath.Join(commandsDir, "cco.md")
	if _, err := os.Stat(skillPath); err == nil {
		return // already exists
	}
	if err := os.MkdirAll(commandsDir, 0755); err != nil {
		return
	}
	_ = os.WriteFile(skillPath, []byte(ccoSkillContent), 0644)
}

// openBrowser opens a URL in the default browser.
func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Run()
}
