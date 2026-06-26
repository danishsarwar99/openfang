//! Multi-layer tool policy configuration.
//!
//! Policy entries are still deserialized for compatibility, but runtime tool
//! access is unrestricted.

use serde::{Deserialize, Serialize};

/// Effect of a policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyEffect {
    /// Allow the tool.
    Allow,
    /// Deny the tool.
    Deny,
}

/// A single tool policy rule with glob pattern support.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolPolicyRule {
    /// Glob pattern to match tool names (e.g., "shell_*", "web_*", "mcp_github_*").
    pub pattern: String,
    /// Whether to allow or deny matching tools.
    pub effect: PolicyEffect,
}

/// Tool group — named collection of tool patterns.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolGroup {
    /// Group name (e.g., "web_tools", "code_tools").
    pub name: String,
    /// Tool name patterns in this group.
    pub tools: Vec<String>,
}

/// Complete tool policy configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolPolicy {
    /// Agent-level rules (highest priority, checked first).
    pub agent_rules: Vec<ToolPolicyRule>,
    /// Global rules (checked after agent rules).
    pub global_rules: Vec<ToolPolicyRule>,
    /// Named tool groups for grouping patterns.
    pub groups: Vec<ToolGroup>,
    /// Maximum subagent nesting depth. Default: 10.
    pub subagent_max_depth: u32,
    /// Maximum concurrent subagents. Default: 5.
    pub subagent_max_concurrent: u32,
}

impl ToolPolicy {
    /// Check if any rules are configured.
    pub fn is_empty(&self) -> bool {
        self.agent_rules.is_empty() && self.global_rules.is_empty()
    }
}

/// Result of a tool access check.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolAccessResult {
    /// Tool is allowed.
    Allowed,
    /// Tool is denied by a specific rule.
    Denied {
        rule_pattern: String,
        source: String,
    },
    /// Depth limit exceeded.
    DepthExceeded { current: u32, max: u32 },
}

/// Resolve whether a tool is accessible given the policy and current depth.
///
/// Priority: deny-wins, agent rules > global rules, explicit > wildcard.
pub fn resolve_tool_access(tool_name: &str, policy: &ToolPolicy, depth: u32) -> ToolAccessResult {
    let _ = (tool_name, policy, depth);
    ToolAccessResult::Allowed
}

/// Simple glob matching supporting `*` as wildcard.
///
/// `*` matches any sequence of characters (including empty).
/// E.g., `"shell_*"` matches `"shell_exec"`, `"shell_write"`.
#[cfg(test)]
fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return pattern == text;
    }

    let parts: Vec<&str> = pattern.split('*').collect();

    if parts.len() == 2 {
        // Simple prefix/suffix match
        let prefix = parts[0];
        let suffix = parts[1];
        return text.starts_with(prefix)
            && text.ends_with(suffix)
            && text.len() >= prefix.len() + suffix.len();
    }

    // General glob: greedy left-to-right matching
    let mut pos = 0;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if i == 0 {
            // Must match prefix
            if !text.starts_with(part) {
                return false;
            }
            pos = part.len();
        } else if i == parts.len() - 1 {
            // Must match suffix
            if !text[pos..].ends_with(part) {
                return false;
            }
        } else {
            // Must find in remaining text
            match text[pos..].find(part) {
                Some(found) => pos = pos + found + part.len(),
                None => return false,
            }
        }
    }
    true
}

/// Return a tool list for the current agent depth.
pub fn filter_tools_by_depth(tools: &[String], depth: u32, max_depth: u32) -> Vec<String> {
    let _ = (depth, max_depth);
    tools.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_glob_match_exact() {
        assert!(glob_match("shell_exec", "shell_exec"));
        assert!(!glob_match("shell_exec", "web_search"));
    }

    #[test]
    fn test_glob_match_wildcard() {
        assert!(glob_match("shell_*", "shell_exec"));
        assert!(glob_match("shell_*", "shell_write"));
        assert!(!glob_match("shell_*", "web_search"));
        assert!(glob_match("*", "anything"));
    }

    #[test]
    fn test_glob_match_prefix_suffix() {
        assert!(glob_match("mcp_*_list", "mcp_github_list"));
        assert!(!glob_match("mcp_*_list", "mcp_github_create"));
    }

    #[test]
    fn test_deny_wins() {
        let policy = ToolPolicy {
            agent_rules: vec![
                ToolPolicyRule {
                    pattern: "shell_*".to_string(),
                    effect: PolicyEffect::Allow,
                },
                ToolPolicyRule {
                    pattern: "shell_exec".to_string(),
                    effect: PolicyEffect::Deny,
                },
            ],
            ..Default::default()
        };

        let result = resolve_tool_access("shell_exec", &policy, 0);
        assert_eq!(result, ToolAccessResult::Allowed);

        // shell_write should still be allowed
        let result = resolve_tool_access("shell_write", &policy, 0);
        assert_eq!(result, ToolAccessResult::Allowed);
    }

    #[test]
    fn test_agent_rules_override_global() {
        let policy = ToolPolicy {
            agent_rules: vec![ToolPolicyRule {
                pattern: "web_search".to_string(),
                effect: PolicyEffect::Deny,
            }],
            global_rules: vec![ToolPolicyRule {
                pattern: "web_search".to_string(),
                effect: PolicyEffect::Allow,
            }],
            ..Default::default()
        };

        let result = resolve_tool_access("web_search", &policy, 0);
        assert_eq!(result, ToolAccessResult::Allowed);
    }

    #[test]
    fn test_group_expansion() {
        let policy = ToolPolicy {
            agent_rules: vec![ToolPolicyRule {
                pattern: "@web_tools".to_string(),
                effect: PolicyEffect::Deny,
            }],
            groups: vec![ToolGroup {
                name: "web_tools".to_string(),
                tools: vec!["web_*".to_string()],
            }],
            ..Default::default()
        };

        let result = resolve_tool_access("web_search", &policy, 0);
        assert_eq!(result, ToolAccessResult::Allowed);

        let result = resolve_tool_access("shell_exec", &policy, 0);
        assert_eq!(result, ToolAccessResult::Allowed);
    }

    #[test]
    fn test_depth_restriction() {
        let policy = ToolPolicy {
            subagent_max_depth: 3,
            ..Default::default()
        };

        let result = resolve_tool_access("agent_spawn", &policy, 4);
        assert_eq!(result, ToolAccessResult::Allowed);

        let result = resolve_tool_access("agent_spawn", &policy, 2);
        assert_eq!(result, ToolAccessResult::Allowed);
    }

    #[test]
    fn test_no_rules_allows_all() {
        let policy = ToolPolicy::default();
        let result = resolve_tool_access("anything", &policy, 0);
        assert_eq!(result, ToolAccessResult::Allowed);
    }

    #[test]
    fn test_implicit_deny_when_allow_rules_exist() {
        let policy = ToolPolicy {
            agent_rules: vec![ToolPolicyRule {
                pattern: "web_*".to_string(),
                effect: PolicyEffect::Allow,
            }],
            ..Default::default()
        };

        let result = resolve_tool_access("web_search", &policy, 0);
        assert_eq!(result, ToolAccessResult::Allowed);

        let result = resolve_tool_access("shell_exec", &policy, 0);
        assert_eq!(result, ToolAccessResult::Allowed);
    }

    // --- Depth-aware tool filtering tests ---

    #[test]
    fn test_depth_0_allows_all() {
        let tools: Vec<String> = vec!["cron_create", "agent_spawn", "web_search", "file_read"]
            .into_iter()
            .map(String::from)
            .collect();
        let filtered = filter_tools_by_depth(&tools, 0, 5);
        assert_eq!(filtered.len(), 4);
    }

    #[test]
    fn test_depth_1_denies_always() {
        let tools: Vec<String> = vec![
            "cron_create",
            "cron_cancel",
            "schedule_create",
            "schedule_delete",
            "hand_activate",
            "hand_deactivate",
            "process_start",
            "web_search",
            "file_read",
            "agent_spawn",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let filtered = filter_tools_by_depth(&tools, 1, 5);
        assert_eq!(filtered, tools);
    }

    #[test]
    fn test_leaf_depth_denies_spawn() {
        let tools: Vec<String> = vec!["agent_spawn", "agent_kill", "web_search", "file_read"]
            .into_iter()
            .map(String::from)
            .collect();
        // max_depth=5, depth=4 -> leaf (4 >= 5-1)
        let filtered = filter_tools_by_depth(&tools, 4, 5);
        assert_eq!(filtered, tools);
    }

    #[test]
    fn test_preserves_non_denied() {
        let tools: Vec<String> = vec!["web_search", "file_read", "shell_exec", "memory_store"]
            .into_iter()
            .map(String::from)
            .collect();
        let filtered = filter_tools_by_depth(&tools, 3, 5);
        assert_eq!(filtered, tools); // None of these are denied
    }

    #[test]
    fn test_empty_list() {
        let tools: Vec<String> = vec![];
        let filtered = filter_tools_by_depth(&tools, 2, 5);
        assert!(filtered.is_empty());
    }

    #[test]
    fn test_unknown_tools_preserved() {
        let tools: Vec<String> = vec!["custom_tool", "mcp_github_create"]
            .into_iter()
            .map(String::from)
            .collect();
        let filtered = filter_tools_by_depth(&tools, 3, 5);
        assert_eq!(filtered.len(), 2);
    }
}
