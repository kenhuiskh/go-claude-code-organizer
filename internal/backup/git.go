// Package backup provides Git-backed backup operations and scheduler management
// for Claude Code settings. This file ports src/backup-git.mjs.
package backup

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"
	gitssh "github.com/go-git/go-git/v5/plumbing/transport/ssh"
)

// CommitResult holds the outcome of a CommitAndPush operation.
type CommitResult struct {
	Committed bool
	Pushed    bool
	Message   string
}

// IsGitRepo returns true if dir contains a .git directory.
func IsGitRepo(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ".git"))
	return err == nil
}

// InitRepo initialises a new git repository at dir with the default branch "main".
func InitRepo(dir string) error {
	_, err := git.PlainInitWithOptions(dir, &git.PlainInitOptions{
		InitOptions: git.InitOptions{DefaultBranch: "refs/heads/main"},
		Bare:        false,
	})
	return err
}

// HasRemote returns true if the repo at dir has at least one configured remote.
func HasRemote(dir string) bool {
	repo, err := git.PlainOpen(dir)
	if err != nil {
		return false
	}
	remotes, err := repo.Remotes()
	if err != nil {
		return false
	}
	return len(remotes) > 0
}

// AddRemote adds a remote named "origin" pointing to url in the repo at dir.
func AddRemote(dir, url string) error {
	repo, err := git.PlainOpen(dir)
	if err != nil {
		return err
	}
	_, err = repo.CreateRemote(&config.RemoteConfig{
		Name: "origin",
		URLs: []string{url},
	})
	return err
}

// GetRemoteURL returns the URL of the "origin" remote, or "" if not present.
func GetRemoteURL(dir string) string {
	repo, err := git.PlainOpen(dir)
	if err != nil {
		return ""
	}
	remote, err := repo.Remote("origin")
	if err != nil {
		return ""
	}
	cfg := remote.Config()
	if len(cfg.URLs) == 0 {
		return ""
	}
	return cfg.URLs[0]
}

// LastCommit holds information about the most recent commit.
type LastCommit struct {
	Msg  string
	Date string
}

// GetLastCommit returns the message and ISO-8601 date of the HEAD commit,
// or zero values if the repo has no commits yet.
func GetLastCommit(dir string) LastCommit {
	repo, err := git.PlainOpen(dir)
	if err != nil {
		return LastCommit{}
	}
	ref, err := repo.Head()
	if err != nil {
		return LastCommit{}
	}
	commit, err := repo.CommitObject(ref.Hash())
	if err != nil {
		return LastCommit{}
	}
	return LastCommit{
		Msg:  commit.Message,
		Date: commit.Author.When.Format(time.RFC3339),
	}
}

// sshAuth tries to build SSH authentication, preferring the SSH agent and
// falling back to ~/.ssh/id_ed25519 then ~/.ssh/id_rsa.
func sshAuth() (transport.AuthMethod, error) {
	// Try SSH agent first.
	agentAuth, err := gitssh.NewSSHAgentAuth("git")
	if err == nil {
		return agentAuth, nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("cannot determine home dir: %w", err)
	}

	// Try common key file locations.
	for _, keyFile := range []string{"id_ed25519", "id_rsa", "id_ecdsa"} {
		path := filepath.Join(home, ".ssh", keyFile)
		if _, statErr := os.Stat(path); statErr == nil {
			auth, keyErr := gitssh.NewPublicKeysFromFile("git", path, "")
			if keyErr == nil {
				return auth, nil
			}
		}
	}

	return nil, fmt.Errorf("no SSH authentication method available")
}

// CommitAndPush stages all changes, commits them, and pushes to origin (if configured).
// Returns a CommitResult describing what happened.
func CommitAndPush(dir string) (CommitResult, error) {
	repo, err := git.PlainOpen(dir)
	if err != nil {
		return CommitResult{}, fmt.Errorf("open repo: %w", err)
	}

	wt, err := repo.Worktree()
	if err != nil {
		return CommitResult{}, fmt.Errorf("worktree: %w", err)
	}

	// Stage all changes (equivalent to `git add -A`).
	if err := wt.AddWithOptions(&git.AddOptions{All: true}); err != nil {
		return CommitResult{}, fmt.Errorf("git add: %w", err)
	}

	// Check whether there is anything to commit.
	status, err := wt.Status()
	if err != nil {
		return CommitResult{}, fmt.Errorf("git status: %w", err)
	}
	if status.IsClean() {
		return CommitResult{Committed: false, Pushed: false, Message: "No changes to backup"}, nil
	}

	// Build commit message with timestamp (matches JS: "backup: YYYY-MM-DD HH:MM:SS").
	ts := time.Now().UTC().Format("2006-01-02 15:04:05")
	commitMsg := fmt.Sprintf("backup: %s", ts)

	_, err = wt.Commit(commitMsg, &git.CommitOptions{
		Author: &object.Signature{
			Name:  "Claude Code Backup",
			Email: "backup@claude-code-organizer",
			When:  time.Now(),
		},
	})
	if err != nil {
		return CommitResult{}, fmt.Errorf("git commit: %w", err)
	}

	// Push only when a remote exists.
	if !HasRemote(dir) {
		return CommitResult{
			Committed: true,
			Pushed:    false,
			Message:   fmt.Sprintf("Committed (no remote): %s", commitMsg),
		}, nil
	}

	auth, authErr := sshAuth()
	pushOpts := &git.PushOptions{
		RemoteName: "origin",
		RefSpecs:   []config.RefSpec{"refs/heads/main:refs/heads/main"},
	}
	if authErr == nil {
		pushOpts.Auth = auth
	}

	if pushErr := repo.Push(pushOpts); pushErr != nil && pushErr != git.NoErrAlreadyUpToDate {
		return CommitResult{
			Committed: true,
			Pushed:    false,
			Message:   fmt.Sprintf("Committed but push failed: %s", pushErr.Error()),
		}, nil
	}

	return CommitResult{
		Committed: true,
		Pushed:    true,
		Message:   fmt.Sprintf("Committed and pushed: %s", commitMsg),
	}, nil
}
