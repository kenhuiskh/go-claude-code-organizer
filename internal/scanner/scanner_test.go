package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

// ── Path encoding helpers ─────────────────────────────────────────────

// buildTmpTree creates a set of directories inside a given root.
// dirs is a list of slash-separated relative paths to create.
func buildTmpTree(t *testing.T, root string, dirs []string) {
	t.Helper()
	for _, d := range dirs {
		full := filepath.Join(root, filepath.FromSlash(d))
		if err := os.MkdirAll(full, 0o755); err != nil {
			t.Fatalf("mkdirall %s: %v", full, err)
		}
	}
}

// encodeRelPath encodes a path relative to a root as Claude Code would encode it,
// but only encodes the *relative* portion (suitable for use with resolveFrom).
// prepend "-", replace "/" and "_" with "-" in the relative path.
func encodeRelPath(relPath string) string {
	result := filepath.ToSlash(relPath)
	if result == "" {
		return "-"
	}
	out := make([]byte, len(result)+1)
	out[0] = '-'
	for i := 0; i < len(result); i++ {
		c := result[i]
		if c == '/' || c == '_' {
			out[i+1] = '-'
		} else {
			out[i+1] = c
		}
	}
	return string(out)
}

// resolveFrom is a test helper that resolves an encoded relative path against root.
func resolveFrom(t *testing.T, root, encoded string) (string, error) {
	t.Helper()
	return resolveEncodedProjectPathFrom(encoded, root)
}

// ── ResolveEncodedProjectPath tests ───────────────────────────────────

// TestResolveEncodedProjectPath_SimpleCase tests a straightforward path
// with no ambiguity (no underscores or hyphens in directory names).
func TestResolveEncodedProjectPath_SimpleCase(t *testing.T) {
	root := t.TempDir()
	buildTmpTree(t, root, []string{"home/user/myproject"})

	target := filepath.Join(root, "home", "user", "myproject")
	// Encode only the relative portion; resolveFrom starts from root.
	encoded := encodeRelPath("home/user/myproject")

	got, err := resolveFrom(t, root, encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != target {
		t.Errorf("got %q, want %q", got, target)
	}
}

// TestResolveEncodedProjectPath_UnderscoreAmbiguity tests that a directory
// named "my_project" (underscore) is resolved correctly even though the
// encoding replaces underscores with hyphens, making it identical to "my-project".
func TestResolveEncodedProjectPath_UnderscoreAmbiguity(t *testing.T) {
	root := t.TempDir()
	buildTmpTree(t, root, []string{"work/my_project"})

	target := filepath.Join(root, "work", "my_project")

	// The encoding of "my_project" and "my-project" must produce the same string
	encodedUnderscore := encodeRelPath("work/my_project")
	encodedHyphen := encodeRelPath("work/my-project")
	if encodedUnderscore != encodedHyphen {
		t.Logf("NOTE: underscore encoded=%s, hyphen encoded=%s", encodedUnderscore, encodedHyphen)
	}
	// Both forms should look the same (lossiness confirmed)

	// Resolve using the encoded form — must find the actual "my_project" dir
	got, err := resolveFrom(t, root, encodedUnderscore)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != target {
		t.Errorf("got %q, want %q", got, target)
	}
}

// TestResolveEncodedProjectPath_HyphenInDirName tests a directory whose name
// contains a real hyphen (e.g. "my-company") is resolved correctly.
func TestResolveEncodedProjectPath_HyphenInDirName(t *testing.T) {
	root := t.TempDir()
	buildTmpTree(t, root, []string{"work/my-company/project"})

	target := filepath.Join(root, "work", "my-company", "project")
	encoded := encodeRelPath("work/my-company/project")

	got, err := resolveFrom(t, root, encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != target {
		t.Errorf("got %q, want %q", got, target)
	}
}

// TestResolveEncodedProjectPath_BacktrackingRequired tests that DFS
// backtracking works when a greedy initial match fails.
//
// Setup: sibling dirs "my" and "my-company" both exist at the same level.
// The encoded path for "my-company/project" looks like "...-my-company-project".
// A greedy resolver might match "my" first, then fail to find "company/project"
// and have to backtrack to try "my-company".
func TestResolveEncodedProjectPath_BacktrackingRequired(t *testing.T) {
	root := t.TempDir()
	buildTmpTree(t, root, []string{
		"my/project",       // decoy — greedy match might try "my" first
		"my-company/project", // actual target
	})

	target := filepath.Join(root, "my-company", "project")
	encoded := encodeRelPath("my-company/project")

	got, err := resolveFrom(t, root, encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != target {
		t.Errorf("got %q, want %q", got, target)
	}
}

// TestResolveEncodedProjectPath_DeepPath tests a path with many segments.
func TestResolveEncodedProjectPath_DeepPath(t *testing.T) {
	root := t.TempDir()
	buildTmpTree(t, root, []string{"a/b/c/d/e"})

	target := filepath.Join(root, "a", "b", "c", "d", "e")
	encoded := encodeRelPath("a/b/c/d/e")

	got, err := resolveFrom(t, root, encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != target {
		t.Errorf("got %q, want %q", got, target)
	}
}

// TestResolveEncodedProjectPath_CaseNormalization tests that normalisation
// is case-insensitive (both sides lowercased before comparison).
func TestResolveEncodedProjectPath_CaseNormalization(t *testing.T) {
	root := t.TempDir()
	buildTmpTree(t, root, []string{"Work/MyProject"})

	target := filepath.Join(root, "Work", "MyProject")
	encoded := encodeRelPath("Work/MyProject")

	got, err := resolveFrom(t, root, encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != target {
		t.Errorf("got %q, want %q", got, target)
	}
}

// TestResolveEncodedProjectPath_UnderscoreVsHyphenTieBreak tests that when
// both "my-project" and "my_project" exist on disk, the resolver finds one of them
// (the JS source picks the first; we just need to confirm it doesn't error).
func TestResolveEncodedProjectPath_UnderscoreVsHyphenTieBreak(t *testing.T) {
	root := t.TempDir()
	// Both exist — ambiguous, but one must be returned
	buildTmpTree(t, root, []string{"work/my-project", "work/my_project"})

	encoded := encodeRelPath("work/my-project") // same as my_project

	got, err := resolveFrom(t, root, encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Must be one of the two valid targets
	valid := map[string]bool{
		filepath.Join(root, "work", "my-project"): true,
		filepath.Join(root, "work", "my_project"): true,
	}
	if !valid[got] {
		t.Errorf("got %q, expected one of my-project or my_project under %q", got, root)
	}
}

// TestResolveEncodedProjectPath_NonExistentPath tests that an unresolvable
// path returns an error.
func TestResolveEncodedProjectPath_NonExistentPath(t *testing.T) {
	root := t.TempDir()
	// No subdirectories created — path cannot exist
	encoded := "-this-path-does-not-exist-zzz999"
	_, err := resolveFrom(t, root, encoded)
	if err == nil {
		t.Error("expected error for non-existent path, got nil")
	}
}

func TestChooseResolutionRoot_HomePrefix(t *testing.T) {
	oldHome := home
	home = "/Users/tester"
	defer func() { home = oldHome }()

	root, idx := chooseResolutionRoot([]string{"Users", "tester", "Documents", "repo"}, "/")
	if root != "/Users/tester" {
		t.Fatalf("root = %q, want %q", root, "/Users/tester")
	}
	if idx != 2 {
		t.Fatalf("idx = %d, want %d", idx, 2)
	}
}

func TestChooseResolutionRoot_RespectsExplicitFsRoot(t *testing.T) {
	oldHome := home
	home = "/Users/tester"
	defer func() { home = oldHome }()

	tmpRoot := t.TempDir()
	root, idx := chooseResolutionRoot([]string{"Users", "tester", "Documents", "repo"}, tmpRoot)
	if root != tmpRoot {
		t.Fatalf("root = %q, want %q", root, tmpRoot)
	}
	if idx != 0 {
		t.Fatalf("idx = %d, want %d", idx, 0)
	}
}

// ── formatSize tests ──────────────────────────────────────────────────

func TestFormatSize(t *testing.T) {
	tests := []struct {
		bytes int64
		want  string
	}{
		{0, "0B"},
		{512, "512B"},
		{1023, "1023B"},
		{1024, "1.0K"},
		{1536, "1.5K"},
		{1024 * 1024, "1.0MB"},
		{int64(1.5 * 1024 * 1024), "1.5MB"},
		{1024 * 1024 * 1024, "1.0GB"},
	}
	for _, tt := range tests {
		got := formatSize(tt.bytes)
		if got != tt.want {
			t.Errorf("formatSize(%d) = %q, want %q", tt.bytes, got, tt.want)
		}
	}
}

// ── parseFrontmatter tests ────────────────────────────────────────────

func TestParseFrontmatter(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    map[string]string
	}{
		{
			name:    "empty",
			content: "",
			want:    map[string]string{},
		},
		{
			name:    "no frontmatter",
			content: "# Just a heading\n\nSome content.",
			want:    map[string]string{},
		},
		{
			name:    "basic frontmatter",
			content: "---\nname: My Memory\ndescription: A test memory\ntype: reference\n---\n# Content",
			want: map[string]string{
				"name":        "My Memory",
				"description": "A test memory",
				"type":        "reference",
			},
		},
		{
			name:    "frontmatter with spaces",
			content: "---\n  name:   Padded Name  \n---\n",
			want:    map[string]string{"name": "Padded Name"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseFrontmatter(tt.content)
			if len(got) != len(tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
				return
			}
			for k, v := range tt.want {
				if got[k] != v {
					t.Errorf("key %q: got %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

// ── collapseSpaces tests ──────────────────────────────────────────────

func TestCollapseSpaces(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"hello world", "hello world"},
		{"hello  world", "hello world"},
		{"  leading", "leading"},
		{"trailing  ", "trailing"},
		{"multiple   spaces   here", "multiple spaces here"},
		{"tabs\there", "tabs here"},
		{"newline\nhere", "newline here"},
	}
	for _, tt := range tests {
		got := collapseSpaces(tt.input)
		if got != tt.want {
			t.Errorf("collapseSpaces(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}
