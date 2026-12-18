//! Assistants silently ignore a skill or rule file whose YAML frontmatter does not parse,
//! so every generated file with frontmatter must stay valid (the drift check keeps the
//! committed files identical to what `sealmux agent-docs generate` writes).

use std::path::Path;

fn frontmatter(rel: &str) -> serde_norway::Value {
    let raw = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|e| panic!("read {rel}: {e}"));
    let raw = raw.replace("\r\n", "\n");
    let body = raw
        .strip_prefix("---\n")
        .and_then(|r| r.split_once("\n---\n"))
        .map(|(fm, _)| fm)
        .unwrap_or_else(|| panic!("{rel} has no frontmatter"));
    serde_norway::from_str(body)
        .unwrap_or_else(|e| panic!("{rel} frontmatter is invalid YAML: {e}"))
}

#[test]
fn skill_md_frontmatter_is_valid_for_claude_code_codex_and_opencode() {
    let fm = frontmatter("skills/sealmux/SKILL.md");
    assert_eq!(fm["name"].as_str(), Some("sealmux"));
    let description = fm["description"].as_str().expect("description string");
    assert!(description.starts_with("Use whenever"), "{description}");
    assert!(description.contains("eklerim"), "{description}");
    // Agent Skills spec: description is required and at most 1024 characters.
    assert!(description.len() <= 1024);
}

#[test]
fn cursor_rule_frontmatter_is_valid() {
    let fm = frontmatter(".cursor/rules/sealmux.mdc");
    assert_eq!(fm["alwaysApply"].as_bool(), Some(true));
}
