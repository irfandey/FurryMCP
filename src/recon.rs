use std::{collections::BTreeSet, fs};

use once_cell::sync::Lazy;
use regex::Regex;
use serde::Serialize;

use crate::workspace::{SkippedFile, SourceFile, Workspace};

const MAX_RISK_HITS: usize = 500;
const MAX_ENTRY_POINTS: usize = 1000;

static SOL_FUNCTION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{]*\)\s*([^\{;]*)").unwrap()
});
static VY_FUNCTION: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap());
static RUST_FUNCTION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\bpub(?:\s*\([^)]*\))?\s+(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap()
});
static MOVE_FUNCTION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b((?:public(?:\([^)]*\))?\s+)?entry\s+fun|public(?:\([^)]*\))?\s+fun)\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap()
});
static SOL_MODIFIER: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyOperator|onlyMinter|onlyGuardian|auth|authorized|whenNotPaused|nonReentrant)\b").unwrap()
});

#[derive(Debug, Serialize)]
pub struct ReconReport {
    pub target: String,
    pub ecosystems: Vec<String>,
    pub files: Vec<FileRecon>,
    pub entry_points: Vec<EntryPoint>,
    pub privileged_patterns: Vec<PatternHit>,
    pub risky_patterns: Vec<RiskHit>,
    pub skipped: Vec<SkippedFile>,
    pub truncated: bool,
    pub coverage_gaps: Vec<String>,
    pub interpretation: String,
}

#[derive(Debug, Serialize)]
pub struct FileRecon {
    pub file: String,
    pub language: String,
    pub nsloc: usize,
    pub bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct EntryPoint {
    pub file: String,
    pub line: usize,
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Serialize)]
pub struct PatternHit {
    pub file: String,
    pub line: usize,
    pub pattern: String,
    pub excerpt: String,
}

#[derive(Debug, Serialize)]
pub struct RiskHit {
    pub file: String,
    pub line: usize,
    pub rule: String,
    pub owasp: String,
    pub excerpt: String,
    pub next_check: String,
}

struct RiskRule {
    id: &'static str,
    languages: &'static [&'static str],
    needle: &'static str,
    owasp: &'static str,
    next_check: &'static str,
}

pub fn run(workspace: &Workspace, input: &str, max_files: usize) -> Result<ReconReport, String> {
    let mut collection = workspace.collect_source_files(input, max_files.clamp(1, 1000))?;
    let mut ecosystems = BTreeSet::new();
    let mut files = Vec::new();
    let mut entry_points = Vec::new();
    let mut privileged_patterns = Vec::new();
    let mut risky_patterns = Vec::new();
    let mut manifest_text = String::new();
    let mut rust_sources = Vec::new();

    for file in &collection.files {
        let source = match fs::read_to_string(&file.path) {
            Ok(source) => source,
            Err(error) => {
                collection.skipped.push(SkippedFile {
                    path: file.display_path.clone(),
                    reason: error.to_string(),
                });
                continue;
            }
        };
        if file.language == "project" {
            manifest_text.push_str(&source);
            manifest_text.push('\n');
            if file.path.file_name().and_then(|name| name.to_str()) == Some("Anchor.toml") {
                ecosystems.insert("Solana / Anchor".into());
            }
            continue;
        }
        match file.language.as_str() {
            "solidity" => {
                ecosystems.insert("EVM / Solidity".into());
            }
            "vyper" => {
                ecosystems.insert("EVM / Vyper".into());
            }
            "move" => {
                ecosystems.insert("Move (Sui/Aptos pending manifest detection)".into());
            }
            "rust" => rust_sources.push((file, source.clone())),
            _ => {}
        }
        files.push(FileRecon {
            file: file.display_path.clone(),
            language: file.language.clone(),
            nsloc: estimate_nsloc(&source, &file.language),
            bytes: file.size_bytes,
        });
        extract_entry_points(file, &source, &mut entry_points);
        extract_privileges(file, &source, &mut privileged_patterns);
        extract_risks(file, &source, &mut risky_patterns);
    }

    let lower_manifest = manifest_text.to_ascii_lowercase();
    if ecosystems.contains("Move (Sui/Aptos pending manifest detection)") {
        ecosystems.remove("Move (Sui/Aptos pending manifest detection)");
        if lower_manifest.contains("sui") {
            ecosystems.insert("Sui / Move".into());
        }
        if lower_manifest.contains("aptos") {
            ecosystems.insert("Aptos / Move".into());
        }
        if !lower_manifest.contains("sui") && !lower_manifest.contains("aptos") {
            ecosystems.insert("Move / flavor not detected".into());
        }
    }

    let joined_rust = rust_sources
        .iter()
        .map(|(_, source)| source.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if joined_rust.contains("anchor_lang") || joined_rust.contains("#[program]") {
        ecosystems.insert("Solana / Anchor".into());
    }
    if joined_rust.contains("solana_program") || joined_rust.contains("process_instruction") {
        ecosystems.insert("Solana / native Rust".into());
    }

    risky_patterns.truncate(MAX_RISK_HITS);
    entry_points.truncate(MAX_ENTRY_POINTS);
    let truncated = collection.truncated
        || risky_patterns.len() == MAX_RISK_HITS
        || entry_points.len() == MAX_ENTRY_POINTS;

    Ok(ReconReport {
        target: input.into(),
        ecosystems: ecosystems.into_iter().collect(),
        files,
        entry_points,
        privileged_patterns,
        risky_patterns,
        skipped: collection.skipped,
        truncated,
        coverage_gaps: vec![
            "Recon is lexical: expand inheritance, traits, macros, generated code, and cross-program calls manually.".into(),
            "Confirm in-scope commit/deployments and read program exclusions and known issues before hunting.".into(),
            "Trace asset, authority, object, account, oracle, and signature flows; absence of a risky-pattern hit is not assurance.".into(),
            "Validate every Medium/High/Critical candidate with a local executable proof or document why execution is impossible.".into(),
        ],
        interpretation: "nSLOC and pattern hits prioritize review; they are not vulnerability counts or proof of impact.".into(),
    })
}

pub fn markdown(report: &ReconReport) -> String {
    let mut out = String::from("# FurryMCP recon\n\n");
    out.push_str(&format!(
        "Target: `{}`\n\n",
        report.target.replace('`', "'")
    ));
    out.push_str(&format!(
        "Detected ecosystems: {}\n\n",
        if report.ecosystems.is_empty() {
            "none detected".into()
        } else {
            report.ecosystems.join(", ")
        }
    ));
    out.push_str("> nSLOC and lexical patterns prioritize manual review; they do not prove vulnerabilities.\n\n## Source inventory\n\n| File | Language | nSLOC | Bytes |\n|---|---|---:|---:|\n");
    for file in &report.files {
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            cell(&file.file),
            file.language,
            file.nsloc,
            file.bytes
        ));
    }
    out.push_str(
        "\n## External/public entry points\n\n| File:line | Entry point | Kind |\n|---|---|---|\n",
    );
    for entry in &report.entry_points {
        out.push_str(&format!(
            "| {}:{} | {} | {} |\n",
            cell(&entry.file),
            entry.line,
            cell(&entry.name),
            cell(&entry.kind)
        ));
    }
    out.push_str("\n## Privileged modifiers and account constraints\n\n| File:line | Pattern | Excerpt |\n|---|---|---|\n");
    for hit in &report.privileged_patterns {
        out.push_str(&format!(
            "| {}:{} | {} | {} |\n",
            cell(&hit.file),
            hit.line,
            cell(&hit.pattern),
            cell(&hit.excerpt)
        ));
    }
    out.push_str("\n## Risky-pattern leads\n\n| File:line | Rule | OWASP | Next check | Excerpt |\n|---|---|---|---|---|\n");
    for hit in &report.risky_patterns {
        out.push_str(&format!(
            "| {}:{} | {} | {} | {} | {} |\n",
            cell(&hit.file),
            hit.line,
            hit.rule,
            hit.owasp,
            cell(&hit.next_check),
            cell(&hit.excerpt)
        ));
    }
    out.push_str("\n## Coverage gaps\n\n");
    for gap in &report.coverage_gaps {
        out.push_str(&format!("- [ ] {gap}\n"));
    }
    out
}

fn extract_entry_points(file: &SourceFile, source: &str, output: &mut Vec<EntryPoint>) {
    for (index, line) in source.lines().enumerate() {
        let line_number = index + 1;
        match file.language.as_str() {
            "solidity" => {
                if let Some(captures) = SOL_FUNCTION.captures(line) {
                    let attributes = captures.get(2).map_or("", |value| value.as_str());
                    if attributes.contains("external") || attributes.contains("public") {
                        output.push(EntryPoint {
                            file: file.display_path.clone(),
                            line: line_number,
                            name: captures[1].into(),
                            kind: if attributes.contains("payable") {
                                "Solidity public/external payable".into()
                            } else {
                                "Solidity public/external".into()
                            },
                        });
                    }
                }
                if line.contains("receive(") || line.contains("fallback(") {
                    output.push(EntryPoint {
                        file: file.display_path.clone(),
                        line: line_number,
                        name: line.trim().into(),
                        kind: "Solidity receive/fallback".into(),
                    });
                }
            }
            "vyper" => {
                if let Some(captures) = VY_FUNCTION.captures(line) {
                    let prior = source.lines().take(index).last().unwrap_or_default();
                    if prior.contains("@external") || prior.contains("@public") {
                        output.push(EntryPoint {
                            file: file.display_path.clone(),
                            line: line_number,
                            name: captures[1].into(),
                            kind: "Vyper external".into(),
                        });
                    }
                }
            }
            "rust" => {
                if let Some(captures) = RUST_FUNCTION.captures(line) {
                    output.push(EntryPoint {
                        file: file.display_path.clone(),
                        line: line_number,
                        name: captures[1].into(),
                        kind: if source.contains("anchor_lang") || source.contains("#[program]") {
                            "Anchor public handler candidate".into()
                        } else {
                            "Rust public function candidate".into()
                        },
                    });
                }
                if line.contains("process_instruction") {
                    output.push(EntryPoint {
                        file: file.display_path.clone(),
                        line: line_number,
                        name: "process_instruction".into(),
                        kind: "Native Solana instruction entry point".into(),
                    });
                }
            }
            "move" => {
                if let Some(captures) = MOVE_FUNCTION.captures(line) {
                    output.push(EntryPoint {
                        file: file.display_path.clone(),
                        line: line_number,
                        name: captures[2].into(),
                        kind: format!("Move {}", captures[1].trim()),
                    });
                }
            }
            _ => {}
        }
    }
}

fn extract_privileges(file: &SourceFile, source: &str, output: &mut Vec<PatternHit>) {
    for (index, line) in source.lines().enumerate() {
        let mut matches = Vec::new();
        match file.language.as_str() {
            "solidity" => matches.extend(SOL_MODIFIER.find_iter(line).map(|value| value.as_str())),
            "rust" => matches.extend(
                [
                    "has_one",
                    "constraint =",
                    "Signer<'info>",
                    "owner =",
                    "require!",
                    "require_keys_eq!",
                ]
                .into_iter()
                .filter(|needle| line.contains(needle)),
            ),
            "move" => matches.extend(
                [
                    "TxContext",
                    "OwnerCap",
                    "AdminCap",
                    "borrow_global_mut",
                    "move_from",
                    "public_transfer",
                ]
                .into_iter()
                .filter(|needle| line.contains(needle)),
            ),
            "vyper" => matches.extend(
                [
                    "ownable",
                    "only_owner",
                    "assert msg.sender",
                    "access_control",
                ]
                .into_iter()
                .filter(|needle| line.contains(needle)),
            ),
            _ => {}
        }
        for pattern in matches {
            output.push(PatternHit {
                file: file.display_path.clone(),
                line: index + 1,
                pattern: pattern.into(),
                excerpt: excerpt(line),
            });
        }
    }
}

fn extract_risks(file: &SourceFile, source: &str, output: &mut Vec<RiskHit>) {
    for (index, line) in source.lines().enumerate() {
        for rule in risk_rules() {
            if rule.languages.contains(&file.language.as_str()) && line.contains(rule.needle) {
                output.push(RiskHit {
                    file: file.display_path.clone(),
                    line: index + 1,
                    rule: rule.id.into(),
                    owasp: rule.owasp.into(),
                    excerpt: excerpt(line),
                    next_check: rule.next_check.into(),
                });
            }
        }
    }
}

fn risk_rules() -> Vec<RiskRule> {
    vec![
        RiskRule { id: "EVM-DELEGATECALL", languages: &["solidity"], needle: "delegatecall", owasp: "SC10:2026 / SC06:2026", next_check: "Validate target trust, storage layout, caller authorization, and return data." },
        RiskRule { id: "EVM-LOWLEVELCALL", languages: &["solidity"], needle: ".call", owasp: "SC06:2026 / SC08:2026", next_check: "Check return value, value flow, callbacks, and state updates after the call." },
        RiskRule { id: "EVM-ORIGIN", languages: &["solidity", "vyper"], needle: "tx.origin", owasp: "SC01:2026", next_check: "Determine whether phishing can bypass origin-based authorization." },
        RiskRule { id: "EVM-SIGNATURE", languages: &["solidity", "vyper"], needle: "ecrecover", owasp: "SC05:2026", next_check: "Verify domain, chain ID, nonce, deadline, signer, and replay protection." },
        RiskRule { id: "EVM-SELFDESTRUCT", languages: &["solidity", "vyper"], needle: "selfdestruct", owasp: "SC02:2026", next_check: "Check forced Ether, authorization, and post-upgrade semantics." },
        RiskRule { id: "EVM-TIME", languages: &["solidity", "vyper"], needle: "block.timestamp", owasp: "SC02:2026", next_check: "Assess ordering, deadline, rate, and randomness assumptions." },
        RiskRule { id: "EVM-PACKED", languages: &["solidity"], needle: "abi.encodePacked", owasp: "SC05:2026", next_check: "Check dynamic-type ambiguity in signed or hashed values." },
        RiskRule { id: "VYPER-RAWCALL", languages: &["vyper"], needle: "raw_call", owasp: "SC06:2026 / SC08:2026", next_check: "Inspect delegate/value flags, response checks, and reentrancy." },
        RiskRule { id: "SOLANA-UNCHECKED", languages: &["rust"], needle: "UncheckedAccount", owasp: "SC01:2026 / SC05:2026", next_check: "Verify owner, signer, address, PDA seeds, and account data before use." },
        RiskRule { id: "SOLANA-ACCOUNTINFO", languages: &["rust"], needle: "AccountInfo", owasp: "SC01:2026 / SC05:2026", next_check: "Manually validate every account identity, owner, discriminator, and signer." },
        RiskRule { id: "SOLANA-CPI-SIGNED", languages: &["rust"], needle: "invoke_signed", owasp: "SC01:2026 / SC02:2026", next_check: "Validate program ID, accounts, seeds, bump, and authority assumptions." },
        RiskRule { id: "SOLANA-LAMPORTS", languages: &["rust"], needle: "lamports.borrow_mut", owasp: "SC02:2026 / SC07:2026", next_check: "Reconcile direct balance mutation with account ownership and checked arithmetic." },
        RiskRule { id: "SOLANA-REMAINING", languages: &["rust"], needle: "remaining_accounts", owasp: "SC05:2026", next_check: "Do not trust order or identity of variadic accounts without explicit checks." },
        RiskRule { id: "MOVE-CAPABILITY", languages: &["move"], needle: "Cap", owasp: "SC01:2026", next_check: "Trace capability creation, storage, transfer, and authorization for every privileged object operation." },
        RiskRule { id: "MOVE-GLOBAL-MUT", languages: &["move"], needle: "borrow_global_mut", owasp: "SC01:2026 / SC02:2026", next_check: "Verify object owner, type, address, capability, and accounting invariants." },
        RiskRule { id: "MOVE-TRANSFER", languages: &["move"], needle: "public_transfer", owasp: "SC01:2026 / SC02:2026", next_check: "Confirm recipient and ownership semantics; transferred objects may become irrecoverable." },
        RiskRule { id: "MOVE-DYNAMIC", languages: &["move"], needle: "dynamic_field", owasp: "SC05:2026", next_check: "Validate parent UID, key type, value type, existence, and removal authorization." },
    ]
}

fn estimate_nsloc(source: &str, language: &str) -> usize {
    let mut in_block_comment = false;
    source
        .lines()
        .filter(|line| {
            let mut cleaned = String::new();
            let mut chars = line.chars().peekable();
            while let Some(ch) = chars.next() {
                if in_block_comment {
                    if ch == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        in_block_comment = false;
                    }
                    continue;
                }
                if ch == '/' && chars.peek() == Some(&'*') && language != "vyper" {
                    chars.next();
                    in_block_comment = true;
                    continue;
                }
                if ch == '/' && chars.peek() == Some(&'/') && language != "vyper" {
                    break;
                }
                if ch == '#' && language == "vyper" {
                    break;
                }
                cleaned.push(ch);
            }
            !cleaned.trim().is_empty()
        })
        .count()
}

fn excerpt(line: &str) -> String {
    let collapsed = line.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(240).collect()
}

fn cell(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_multichain_entry_points_and_risks() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("Vault.sol"), "contract Vault { function withdraw() external onlyOwner { (bool ok,) = msg.sender.call{value: 1}(\"\"); } }").unwrap();
        fs::write(root.path().join("lib.rs"), "use anchor_lang::prelude::*;\n#[program]\nmod p { pub fn withdraw(ctx: Context<X>) -> Result<()> { Ok(()) } }\nstruct X<'info> { a: UncheckedAccount<'info> }").unwrap();
        fs::write(
            root.path().join("vault.move"),
            "module 0x1::vault { public entry fun withdraw(c: &AdminCap) {} }",
        )
        .unwrap();
        fs::write(
            root.path().join("Move.toml"),
            "[dependencies]\nSui = { git = \"https://github.com/MystenLabs/sui\" }",
        )
        .unwrap();
        let workspace = Workspace::new(vec![root.path().canonicalize().unwrap()], 1024 * 1024);
        let report = run(&workspace, ".", 20).unwrap();
        assert!(report
            .ecosystems
            .iter()
            .any(|value| value.contains("Solidity")));
        assert!(report
            .ecosystems
            .iter()
            .any(|value| value.contains("Anchor")));
        assert!(report.ecosystems.iter().any(|value| value.contains("Sui")));
        assert!(report
            .risky_patterns
            .iter()
            .any(|hit| hit.rule == "SOLANA-UNCHECKED"));
        assert!(report
            .entry_points
            .iter()
            .any(|entry| entry.name == "withdraw"));
        assert!(markdown(&report).contains("Coverage gaps"));
    }

    #[test]
    fn nsloc_ignores_blank_and_comment_only_lines() {
        assert_eq!(
            estimate_nsloc(
                "contract X {\n // c\n function f() external {}\n}\n",
                "solidity"
            ),
            3
        );
        assert_eq!(
            estimate_nsloc("# comment\n@external\ndef f():\n    pass\n", "vyper"),
            3
        );
    }
}
