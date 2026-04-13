// Shared effective-resolution logic for the browser UI.
// Mirrors internal/effective/effective.go.

(() => {
  const effectiveRules = {
    skill: "Available from Personal (~/.claude/skills), Project (.claude/skills), and installed Plugins",
    mcp: "Resolved by local > project > user — same-name servers use the narrower scope",
    command: "Available from User and Project — same-name conflicts are not supported",
    agent: "Project-level agents override same-name User agents",
    config: "Resolved by precedence: managed > CLI > project local > project shared > user",
    hook: "Configured in settings files — resolved by settings precedence",
    memory: "Global memories are available in all projects; project memories are specific to this project",
  };

  function hasEffectiveRule(category) {
    return Object.prototype.hasOwnProperty.call(effectiveRules, category);
  }

  function getAncestorScopes(scopeId, scopes) {
    const target = (scopes || []).find((scope) => scope.id === scopeId);
    if (!target?.repoDir) return [];

    return (scopes || []).filter((scope) => {
      if (!scope?.repoDir) return false;
      if (scope.id === scopeId || scope.id === "global") return false;
      return target.repoDir.startsWith(`${scope.repoDir}/`);
    });
  }

  function computeEffectiveSets(scopeId, allItems, scopes, keyFn) {
    const result = {
      shadowedKeys: new Set(),
      conflictKeys: new Set(),
      ancestorKeys: new Set(),
    };

    if (!scopeId || scopeId === "global") return result;

    const projectItems = (allItems || []).filter((item) => item.scopeId === scopeId);
    const globalItems = (allItems || []).filter((item) => item.scopeId === "global");

    for (const category of ["mcp", "agent"]) {
      const projectNames = new Set(
        projectItems.filter((item) => item.category === category).map((item) => item.name)
      );
      for (const item of globalItems) {
        if (item.category === category && projectNames.has(item.name)) {
          result.shadowedKeys.add(keyFn(item));
        }
      }
    }

    const projectCommandNames = new Set(
      projectItems.filter((item) => item.category === "command").map((item) => item.name)
    );
    const globalCommandNames = new Set(
      globalItems.filter((item) => item.category === "command").map((item) => item.name)
    );
    for (const name of projectCommandNames) {
      if (!globalCommandNames.has(name)) continue;
      for (const item of [...projectItems, ...globalItems]) {
        if (item.category === "command" && item.name === name) {
          result.conflictKeys.add(keyFn(item));
        }
      }
    }

    const ancestorIds = new Set(getAncestorScopes(scopeId, scopes).map((scope) => scope.id));
    for (const item of allItems || []) {
      if (!ancestorIds.has(item.scopeId)) continue;
      if (item.category === "config" || item.category === "memory") {
        result.ancestorKeys.add(keyFn(item));
      }
    }

    return result;
  }

  function getEffectiveItems(scopeId, allItems, scopes) {
    const projectItems = (allItems || []).filter((item) => item.scopeId === scopeId);
    if (scopeId === "global") return projectItems;

    const effectiveGlobal = (allItems || []).filter(
      (item) => item.scopeId === "global" && hasEffectiveRule(item.category)
    );

    const ancestorIds = new Set(getAncestorScopes(scopeId, scopes).map((scope) => scope.id));
    const ancestorItems = (allItems || []).filter(
      (item) =>
        ancestorIds.has(item.scopeId) &&
        (item.category === "config" || item.category === "memory")
    );

    return [...projectItems, ...effectiveGlobal, ...ancestorItems];
  }

  window.Effective = {
    EFFECTIVE_RULES: effectiveRules,
    hasEffectiveRule,
    getAncestorScopes,
    computeEffectiveSets,
    getEffectiveItems,
  };
})();
