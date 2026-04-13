// Package effective implements per-category effective resolution logic.
//
// Pure functions. No I/O, no side effects.
// Ported from src/effective.mjs.
//
// Claude Code does not use one universal scope model. Each category
// has its own official rules for availability, precedence, and inheritance.
// This package implements those rules.
package effective

import "strings"

// EffectiveRules maps category names to their human-readable rule descriptions.
// Only categories present here participate in "Show Effective" mode.
var EffectiveRules = map[string]string{
	"skill":   "Available from Personal (~/.claude/skills), Project (.claude/skills), and installed Plugins",
	"mcp":     "Resolved by local > project > user — same-name servers use the narrower scope",
	"command": "Available from User and Project — same-name conflicts are not supported",
	"agent":   "Project-level agents override same-name User agents",
	"config":  "Resolved by precedence: managed > CLI > project local > project shared > user",
	"hook":    "Configured in settings files — resolved by settings precedence",
	"memory":  "Global memories are available in all projects; project memories are specific to this project",
}

// Scope represents a Claude Code scope (global or a project directory).
type Scope struct {
	ID      string // e.g. "global" or a project-unique identifier
	RepoDir string // absolute path to the repo/project directory; empty for global
}

// Item represents a single managed item (memory, MCP server, command, etc.).
type Item struct {
	ScopeID  string // ID of the scope this item belongs to
	Category string // "mcp", "agent", "command", "config", "memory", "skill", "hook", …
	Name     string // display/lookup name of the item
}

// KeyFn is a function that returns a unique string key for an item.
// Callers define the key strategy (e.g. "scopeID/category/name").
type KeyFn func(Item) string

// HasEffectiveRule reports whether the given category participates in Show Effective mode.
func HasEffectiveRule(category string) bool {
	_, ok := EffectiveRules[category]
	return ok
}

// GetAncestorScopes returns the scopes whose RepoDir is a path ancestor of the
// scope identified by scopeID. Results are unordered (deepest-first ordering
// is not guaranteed by this implementation, consistent with the JS source).
//
// Example: if scopeID's RepoDir is /work/company/repo-a, then a scope with
// RepoDir /work/company is considered an ancestor.
func GetAncestorScopes(scopeID string, scopes []Scope) []Scope {
	var target *Scope
	for i := range scopes {
		if scopes[i].ID == scopeID {
			target = &scopes[i]
			break
		}
	}
	if target == nil || target.RepoDir == "" {
		return nil
	}

	var ancestors []Scope
	for _, s := range scopes {
		if s.RepoDir == "" {
			continue
		}
		if s.ID == scopeID || s.ID == "global" {
			continue
		}
		if strings.HasPrefix(target.RepoDir, s.RepoDir+"/") {
			ancestors = append(ancestors, s)
		}
	}
	return ancestors
}

// EffectiveSets holds the three key-sets computed by ComputeEffectiveSets.
type EffectiveSets struct {
	ShadowedKeys map[string]struct{} // global items shadowed by a same-name project item
	ConflictKeys map[string]struct{} // command items that conflict across scopes
	AncestorKeys map[string]struct{} // config/memory items from ancestor scopes
}

// ComputeEffectiveSets computes which items are shadowed, conflicted, or from
// ancestor scopes for the given project scope.
//
//   - MCP & Agents: project-scope wins; matching global items are marked shadowed.
//   - Commands: both levels are available but same-name pairs are unsupported;
//     all items in such pairs are marked conflicted.
//   - Ancestor scopes: config and memory items from path-parent projects are
//     marked as ancestor items.
func ComputeEffectiveSets(scopeID string, allItems []Item, scopes []Scope, keyFn KeyFn) EffectiveSets {
	result := EffectiveSets{
		ShadowedKeys: make(map[string]struct{}),
		ConflictKeys: make(map[string]struct{}),
		AncestorKeys: make(map[string]struct{}),
	}

	if scopeID == "" || scopeID == "global" {
		return result
	}

	var projectItems, globalItems []Item
	for _, item := range allItems {
		switch item.ScopeID {
		case scopeID:
			projectItems = append(projectItems, item)
		case "global":
			globalItems = append(globalItems, item)
		}
	}

	// MCP & Agents: narrower scope (project) wins same-name.
	for _, cat := range []string{"mcp", "agent"} {
		projectNames := make(map[string]struct{})
		for _, item := range projectItems {
			if item.Category == cat {
				projectNames[item.Name] = struct{}{}
			}
		}
		for _, gi := range globalItems {
			if gi.Category != cat {
				continue
			}
			if _, exists := projectNames[gi.Name]; exists {
				result.ShadowedKeys[keyFn(gi)] = struct{}{}
			}
		}
	}

	// Commands: both levels available but same-name conflicts are officially unsupported.
	projCmdNames := make(map[string]struct{})
	globalCmdNames := make(map[string]struct{})
	for _, item := range projectItems {
		if item.Category == "command" {
			projCmdNames[item.Name] = struct{}{}
		}
	}
	for _, item := range globalItems {
		if item.Category == "command" {
			globalCmdNames[item.Name] = struct{}{}
		}
	}
	for name := range projCmdNames {
		if _, exists := globalCmdNames[name]; !exists {
			continue
		}
		for _, item := range append(projectItems, globalItems...) {
			if item.Category == "command" && item.Name == name {
				result.ConflictKeys[keyFn(item)] = struct{}{}
			}
		}
	}

	// Ancestor scopes: parent directories whose config/memory items are relevant.
	ancestors := GetAncestorScopes(scopeID, scopes)
	ancestorIDs := make(map[string]struct{}, len(ancestors))
	for _, a := range ancestors {
		ancestorIDs[a.ID] = struct{}{}
	}
	for _, item := range allItems {
		if _, isAncestor := ancestorIDs[item.ScopeID]; !isAncestor {
			continue
		}
		if item.Category == "config" || item.Category == "memory" {
			result.AncestorKeys[keyFn(item)] = struct{}{}
		}
	}

	return result
}

// GetEffectiveItems returns the effective items visible to a project scope.
//
// Includes:
//   - All items belonging to the given scope.
//   - Global items whose category has an effective rule.
//   - Config and memory items from ancestor (path-parent) scopes.
//
// For the "global" scope, only its own items are returned.
func GetEffectiveItems(scopeID string, allItems []Item, scopes []Scope) []Item {
	var projectItems []Item
	for _, item := range allItems {
		if item.ScopeID == scopeID {
			projectItems = append(projectItems, item)
		}
	}

	if scopeID == "global" {
		return projectItems
	}

	// Global items only for categories with official rules.
	var effectiveGlobal []Item
	for _, item := range allItems {
		if item.ScopeID == "global" && HasEffectiveRule(item.Category) {
			effectiveGlobal = append(effectiveGlobal, item)
		}
	}

	// Ancestor scope items (config + memory from path-parent scopes).
	ancestors := GetAncestorScopes(scopeID, scopes)
	ancestorIDs := make(map[string]struct{}, len(ancestors))
	for _, a := range ancestors {
		ancestorIDs[a.ID] = struct{}{}
	}
	var ancestorItems []Item
	for _, item := range allItems {
		if _, isAncestor := ancestorIDs[item.ScopeID]; !isAncestor {
			continue
		}
		if item.Category == "config" || item.Category == "memory" {
			ancestorItems = append(ancestorItems, item)
		}
	}

	result := make([]Item, 0, len(projectItems)+len(effectiveGlobal)+len(ancestorItems))
	result = append(result, projectItems...)
	result = append(result, effectiveGlobal...)
	result = append(result, ancestorItems...)
	return result
}
