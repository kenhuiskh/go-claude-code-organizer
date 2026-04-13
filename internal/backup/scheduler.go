// Package backup — scheduler.go
// Ports src/backup-scheduler.mjs: install/remove/status for systemd timer
// (Linux) and launchd plist (macOS).
//
// kardianos/service is used for status queries and cross-platform service
// control; plist/unit files are written directly so that timer-based
// scheduling (StartInterval / OnUnitActiveSec) can be expressed precisely.
package backup

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/kardianos/service"
)

const serviceName = "claude-code-backup"

// ── helpers ──────────────────────────────────────────────────────────────────

func homeDir() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return h, nil
}

// noopProgram satisfies service.Interface so we can create a service.Service
// purely for status / control queries without actually running the service in
// this process.
type noopProgram struct{}

func (noopProgram) Start(service.Service) error { return nil }
func (noopProgram) Stop(service.Service) error  { return nil }

// newServiceHandle builds a kardianos/service handle that points to execPath
// with the given arguments.  Used for Status() queries.
func newServiceHandle(execPath string, args []string) (service.Service, error) {
	svcConfig := &service.Config{
		Name:        serviceName,
		DisplayName: "Claude Code Backup",
		Description: "Scan and push Claude Code settings to GitHub",
		Executable:  execPath,
		Arguments:   args,
		Option: service.KeyValue{
			"UserService": true,
		},
	}
	return service.New(noopProgram{}, svcConfig)
}

// ── Linux (systemd user timer) ───────────────────────────────────────────────

func systemdDir() (string, error) {
	home, err := homeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "systemd", "user"), nil
}

func systemdServiceContent(execPath string, args []string, home string) string {
	argStr := ""
	for _, a := range args {
		argStr += " " + a
	}
	return fmt.Sprintf(`[Unit]
Description=Claude Code Backup — scan and push settings to GitHub

[Service]
Type=oneshot
ExecStart=%s%s
Environment=HOME=%s
`, execPath, argStr, home)
}

func systemdTimerContent(intervalHours int) string {
	return fmt.Sprintf(`[Unit]
Description=Claude Code Backup Timer

[Timer]
OnBootSec=5min
OnUnitActiveSec=%dh
Persistent=true

[Install]
WantedBy=timers.target
`, intervalHours)
}

func installSystemd(execPath string, args []string, intervalHours int) (InstallResult, error) {
	home, err := homeDir()
	if err != nil {
		return InstallResult{}, err
	}
	dir, err := systemdDir()
	if err != nil {
		return InstallResult{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return InstallResult{}, fmt.Errorf("mkdir systemd user dir: %w", err)
	}

	servicePath := filepath.Join(dir, serviceName+".service")
	timerPath := filepath.Join(dir, serviceName+".timer")

	if err := os.WriteFile(servicePath, []byte(systemdServiceContent(execPath, args, home)), 0o644); err != nil {
		return InstallResult{}, fmt.Errorf("write service unit: %w", err)
	}
	if err := os.WriteFile(timerPath, []byte(systemdTimerContent(intervalHours)), 0o644); err != nil {
		return InstallResult{}, fmt.Errorf("write timer unit: %w", err)
	}

	if err := runCmd("systemctl", "--user", "daemon-reload"); err != nil {
		return InstallResult{}, fmt.Errorf("daemon-reload: %w", err)
	}
	if err := runCmd("systemctl", "--user", "enable", "--now", serviceName+".timer"); err != nil {
		return InstallResult{}, fmt.Errorf("enable timer: %w", err)
	}

	return InstallResult{ServicePath: servicePath, TimerPath: timerPath}, nil
}

func removeSystemd() error {
	_ = runCmd("systemctl", "--user", "disable", "--now", serviceName+".timer")

	dir, err := systemdDir()
	if err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, serviceName+".service"))
	_ = os.Remove(filepath.Join(dir, serviceName+".timer"))
	_ = runCmd("systemctl", "--user", "daemon-reload")
	return nil
}

func statusSystemd() string {
	out, err := runCmdOutput("systemctl", "--user", "status", serviceName+".timer", "--no-pager")
	if err != nil && out == "" {
		return "Timer not installed"
	}
	return out
}

func isInstalledSystemd() bool {
	dir, err := systemdDir()
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(dir, serviceName+".timer"))
	return err == nil
}

// ── macOS (launchd plist) ────────────────────────────────────────────────────

func launchdDir() (string, error) {
	home, err := homeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents"), nil
}

func plistLabel() string {
	return fmt.Sprintf("com.mcpware.%s", serviceName)
}

func plistContent(execPath string, args []string, intervalSeconds int) string {
	home, _ := homeDir()
	logPath := filepath.Join(home, ".claude-backups", "backup.log")

	argLines := fmt.Sprintf("    <string>%s</string>\n", execPath)
	for _, a := range args {
		argLines += fmt.Sprintf("    <string>%s</string>\n", a)
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
%s  </array>
  <key>StartInterval</key>
  <integer>%d</integer>
  <key>RunAtLoad</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, plistLabel(), argLines, intervalSeconds, logPath, logPath)
}

func installLaunchd(execPath string, args []string, intervalHours int) (InstallResult, error) {
	dir, err := launchdDir()
	if err != nil {
		return InstallResult{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return InstallResult{}, fmt.Errorf("mkdir LaunchAgents: %w", err)
	}

	plistPath := filepath.Join(dir, plistLabel()+".plist")
	content := plistContent(execPath, args, intervalHours*3600)
	if err := os.WriteFile(plistPath, []byte(content), 0o644); err != nil {
		return InstallResult{}, fmt.Errorf("write plist: %w", err)
	}

	// Unload first (ignore error — may not be loaded yet).
	_ = runCmd("launchctl", "unload", plistPath)
	if err := runCmd("launchctl", "load", plistPath); err != nil {
		return InstallResult{}, fmt.Errorf("launchctl load: %w", err)
	}

	return InstallResult{PlistPath: plistPath}, nil
}

func removeLaunchd() error {
	dir, err := launchdDir()
	if err != nil {
		return err
	}
	plistPath := filepath.Join(dir, plistLabel()+".plist")
	_ = runCmd("launchctl", "unload", plistPath)
	_ = os.Remove(plistPath)
	return nil
}

// statusLaunchd uses kardianos/service to query the launchd status, falling
// back to a direct launchctl call if the service handle cannot be built.
func statusLaunchd() string {
	// Try kardianos/service first for a richer status representation.
	svc, err := newServiceHandle("", nil)
	if err == nil {
		st, stErr := svc.Status()
		if stErr == nil {
			switch st {
			case service.StatusRunning:
				return fmt.Sprintf("%s: running", plistLabel())
			case service.StatusStopped:
				return fmt.Sprintf("%s: stopped (installed)", plistLabel())
			case service.StatusUnknown:
				// fall through to direct launchctl query
			}
		}
	}

	out, err2 := runCmdOutput("launchctl", "list", plistLabel())
	if err2 != nil {
		return "LaunchAgent not installed"
	}
	return out
}

func isInstalledLaunchd() bool {
	dir, err := launchdDir()
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(dir, plistLabel()+".plist"))
	return err == nil
}

// ── Public API ────────────────────────────────────────────────────────────────

// InstallResult carries the paths of files written during installation.
type InstallResult struct {
	// Linux only.
	ServicePath string
	TimerPath   string
	// macOS only.
	PlistPath string
}

// Install writes the schedule files and activates them.
// execPath is the binary to run; args are its arguments; intervalHours sets
// the repeat interval (default 4 if ≤ 0).
func Install(execPath string, args []string, intervalHours int) (InstallResult, error) {
	if intervalHours <= 0 {
		intervalHours = 4
	}
	if runtime.GOOS == "darwin" {
		return installLaunchd(execPath, args, intervalHours)
	}
	return installSystemd(execPath, args, intervalHours)
}

// Remove disables and deletes the schedule files.
func Remove() error {
	if runtime.GOOS == "darwin" {
		return removeLaunchd()
	}
	return removeSystemd()
}

// Status returns a human-readable status string for the scheduled job.
func Status() string {
	if runtime.GOOS == "darwin" {
		return statusLaunchd()
	}
	return statusSystemd()
}

// IsInstalled returns true if the scheduler files are present on disk.
func IsInstalled() bool {
	if runtime.GOOS == "darwin" {
		return isInstalledLaunchd()
	}
	return isInstalledSystemd()
}

// ── internal helpers ──────────────────────────────────────────────────────────

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	return cmd.Run()
}

func runCmdOutput(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	s := strings.TrimSpace(string(out))
	return s, err
}
