use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub os_targets: Vec<String>,
    pub severity: String,
    pub check: CheckAction,
    pub apply: ApplyAction,
}

#[derive(Serialize, Debug, Clone)]
pub struct RuleWithSource {
    pub rule: Rule,
    pub filename: String,
    pub raw_yaml: String,
}

fn default_category() -> String {
    "General".to_string()
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CheckAction {
    /// Inspects a file's contents for expected present and/or missing text.
    FileContains {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_missing: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_present: Option<String>,
    },
    /// Runs a shell command and verifies its exit status and/or stdout.
    Command {
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_contains: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_exit_code: Option<i32>,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ApplyAction {
    /// Replaces occurrences of `search` with `replace` in a file.
    FileReplace {
        path: String,
        search: String,
        replace: String,
        #[serde(default)]
        append_if_missing: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        restart_service: Option<String>,
    },
    /// Idempotently ensures a line exists in a file (replacing an existing line
    /// matching `match_prefix` if found, or appending if missing).
    FileEnsureLine {
        path: String,
        line: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        match_prefix: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        restart_service: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        post_command: Option<String>,
    },
    /// Executes a shell command to remediate the issue.
    Command {
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        restart_service: Option<String>,
    },
}

impl Rule {
    /// Checks whether this rule applies to the given OS name (case-insensitive substring match).
    /// An empty `os_targets` list means the rule applies to all Linux distributions.
    pub fn matches_os(&self, os_name: &str) -> bool {
        if self.os_targets.is_empty() {
            return true;
        }
        let detected = os_name.to_lowercase();
        self.os_targets.iter().any(|target| {
            let t = target.to_lowercase();
            t == "all" || t == "linux" || detected.contains(&t) || t.contains(&detected)
        })
    }

    /// Checks whether this rule belongs to the requested profile (empty profiles = included in "base"/"all").
    pub fn matches_profile(&self, profile: Option<&str>) -> bool {
        let Some(p) = profile else {
            return true;
        };
        let target = p.trim().to_lowercase();
        if target.is_empty() || target == "all" {
            return true;
        }
        if self.profiles.is_empty() {
            return target == "base" || self.category.to_lowercase() == target;
        }
        self.profiles.iter().any(|pr| pr.to_lowercase() == target)
    }
}

/// Loads all `.yaml` and `.yml` rule files from `rules_dir`, sorted by filename.
pub fn load_rules(rules_dir: &Path) -> Result<Vec<Rule>> {
    Ok(load_rules_with_source(rules_dir)?
        .into_iter()
        .map(|r| r.rule)
        .collect())
}

/// Loads all YAML rules along with their filename and raw YAML text.
pub fn load_rules_with_source(rules_dir: &Path) -> Result<Vec<RuleWithSource>> {
    if !rules_dir.exists() {
        bail!(
            "Rules directory '{}' does not exist. Create it or pass --rules-dir.",
            rules_dir.display()
        );
    }

    let mut paths: Vec<_> = fs::read_dir(rules_dir)
        .with_context(|| format!("Failed to read rules directory '{}'", rules_dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| {
            path.is_file()
                && matches!(
                    path.extension().and_then(|s| s.to_str()),
                    Some("yaml" | "yml")
                )
        })
        .collect();

    paths.sort();

    let mut rules = Vec::with_capacity(paths.len());
    for path in paths {
        let raw_yaml = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read rule file '{}'", path.display()))?;
        let rule: Rule = serde_yaml::from_str(&raw_yaml)
            .with_context(|| format!("Failed to parse YAML rule '{}'", path.display()))?;
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("rule.yaml")
            .to_string();
        rules.push(RuleWithSource {
            rule,
            filename,
            raw_yaml,
        });
    }

    Ok(rules)
}

/// Validates and saves a new YAML rule file into `rules_dir`.
pub fn save_rule_yaml(rules_dir: &Path, yaml_content: &str) -> Result<RuleWithSource> {
    let rule: Rule = serde_yaml::from_str(yaml_content)
        .context("Invalid YAML rule format. Check required fields (id, name, description, severity, check, apply).")?;

    if rule.id.trim().is_empty() || rule.name.trim().is_empty() {
        bail!("Rule 'id' and 'name' must not be empty.");
    }

    fs::create_dir_all(rules_dir)
        .with_context(|| format!("Failed to create rules directory '{}'", rules_dir.display()))?;

    let existing = load_rules_with_source(rules_dir).unwrap_or_default();
    if existing
        .iter()
        .any(|r| r.rule.id.eq_ignore_ascii_case(&rule.id))
    {
        bail!("A rule with ID '{}' already exists.", rule.id);
    }

    let slug: String = rule
        .id
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let filename = format!("custom-{}.yaml", slug.trim_matches('-'));
    let path = rules_dir.join(&filename);

    fs::write(&path, yaml_content)
        .with_context(|| format!("Failed to write rule file '{}'", path.display()))?;

    Ok(RuleWithSource {
        rule,
        filename,
        raw_yaml: yaml_content.to_string(),
    })
}

/// Deletes a rule file matching `rule_id` from `rules_dir`.
pub fn delete_rule_by_id(rules_dir: &Path, rule_id: &str) -> Result<String> {
    let existing = load_rules_with_source(rules_dir)?;
    let target = existing
        .into_iter()
        .find(|r| r.rule.id.eq_ignore_ascii_case(rule_id))
        .ok_or_else(|| anyhow::anyhow!("Rule '{}' not found.", rule_id))?;

    let path = rules_dir.join(&target.filename);
    fs::remove_file(&path)
        .with_context(|| format!("Failed to delete rule file '{}'", path.display()))?;

    Ok(target.filename)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_bundled_rules() {
        let rules = load_rules(Path::new("rules")).expect("bundled rules should parse cleanly");
        assert_eq!(rules.len(), 7);
        for rule in &rules {
            assert!(!rule.id.is_empty());
            assert!(!rule.name.is_empty());
            assert!(!rule.description.is_empty());
        }
    }

    #[test]
    fn test_save_and_delete_custom_rule() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = r#"
id: "CUSTOM-001"
name: "Custom Test Rule"
description: "Checks a custom file"
category: "Custom"
os_targets: ["All"]
severity: "Medium"
check:
  type: "file_contains"
  path: "/tmp/example"
  expect_present: "secure=true"
apply:
  type: "file_ensure_line"
  path: "/tmp/example"
  line: "secure=true"
"#;
        let saved = save_rule_yaml(dir.path(), yaml).unwrap();
        assert_eq!(saved.rule.id, "CUSTOM-001");
        assert_eq!(load_rules(dir.path()).unwrap().len(), 1);

        delete_rule_by_id(dir.path(), "CUSTOM-001").unwrap();
        assert_eq!(load_rules(dir.path()).unwrap().len(), 0);
    }
}
