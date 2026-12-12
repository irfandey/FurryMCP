use std::fs;

use once_cell::sync::Lazy;
use regex::Regex;
use serde::Serialize;

use crate::workspace::{SkippedFile, Workspace};

const MAX_FINDINGS: usize = 500;

static TX_ORIGIN: Lazy<Regex> = Lazy::new(|| Regex::new(r"\btx\s*\.\s*origin\b").unwrap());
static DELEGATECALL: Lazy<Regex> = Lazy::new(|| Regex::new(r"\.delegatecall\s*(?:\{|\()").unwrap());
static SELFDESTRUCT: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bselfdestruct\s*\(").unwrap());
static LOW_LEVEL_CALL: Lazy<Regex> = Lazy::new(|| Regex::new(r"\.call\s*(?:\{|\()").unwrap());
static FLOATING_PRAGMA: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?m)^\s*pragma\s+solidity\s+[^;]*(?:\^|>=|<=|>|<|\*)[^;]*;").unwrap()
});
static TIMESTAMP: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bblock\s*\.\s*timestamp\b").unwrap());
static ASSEMBLY: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bassembly\s*\{").unwrap());
static ECRECOVER: Lazy<Regex> = Lazy::new(|| Regex::new(r"\becrecover\s*\(").unwrap());
static ENCODE_PACKED: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\babi\s*\.\s*encodePacked\s*\(").unwrap());
static HARDCODED_SECRET: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\b(private[_-]?key|mnemonic|secret)\b\s*(?:=|:)").unwrap());
static DECLARATION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"\b(contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+is\s+([^\{]+))?\s*\{",
    )
    .unwrap()
});
static FUNCTION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?s)\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\((.*?)\)\s*([^\{;]*)[\{;]").unwrap()
});
static SPECIAL_FUNCTION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?s)\b(constructor|fallback|receive)\s*\((.*?)\)\s*([^\{;]*)[\{;]").unwrap()
});

#[derive(Debug, Serialize)]
pub struct Finding {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    pub confidence: &'static str,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub description: &'static str,
    pub recommendation: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ScanReport {
    pub scanner: &'static str,
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    pub skipped: Vec<SkippedFile>,
    pub truncated: bool,
    pub limitations: &'static str,
}

#[derive(Debug, Serialize)]
pub struct DeclarationOutline {
    pub kind: String,
    pub name: String,
    pub line: usize,
    pub inherits: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct FunctionOutline {
    pub kind: String,
    pub name: String,
    pub line: usize,
    pub parameters: String,
    pub visibility: String,
    pub mutability: String,
    pub attributes: String,
}

#[derive(Debug, Serialize)]
pub struct FileOutline {
    pub file: String,
    pub declarations: Vec<DeclarationOutline>,
    pub functions: Vec<FunctionOutline>,
}

#[derive(Debug, Serialize)]
pub struct OutlineReport {
    pub files: Vec<FileOutline>,
    pub skipped: Vec<SkippedFile>,
    pub truncated: bool,
    pub limitations: &'static str,
}

pub fn scan(workspace: &Workspace, input: &str, max_files: usize) -> Result<ScanReport, String> {
    let mut collection = workspace.collect_solidity_files(input, max_files.clamp(1, 1000))?;
    let mut findings = Vec::new();
    let mut files_scanned = 0;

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
        files_scanned += 1;
        let sanitized = sanitize_source(&source);

        for rule in rules() {
            for matched in rule.pattern.find_iter(&sanitized) {
                if findings.len() >= MAX_FINDINGS {
                    collection.truncated = true;
                    break;
                }
                findings.push(make_finding(
                    &rule,
                    &file.display_path,
                    &source,
                    matched.start(),
                    false,
                ));
            }
        }
        for matched in HARDCODED_SECRET.find_iter(&source) {
            if findings.len() >= MAX_FINDINGS {
                collection.truncated = true;
                break;
            }
            let rule = secret_rule();
            findings.push(make_finding(
                &rule,
                &file.display_path,
                &source,
                matched.start(),
                true,
            ));
        }
        if findings.len() >= MAX_FINDINGS {
            collection.truncated = true;
            break;
        }
    }

    Ok(ScanReport {
        scanner: "built-in heuristic scanner",
        files_scanned,
        findings,
        skipped: collection.skipped,
        truncated: collection.truncated,
        limitations: "Heuristics are review leads, not proof of exploitability. Comments and strings are ignored except for the secret detector. Run Slither and manual review for data-flow and authorization analysis.",
    })
}

pub fn outline(
    workspace: &Workspace,
    input: &str,
    max_files: usize,
) -> Result<OutlineReport, String> {
    let mut collection = workspace.collect_solidity_files(input, max_files.clamp(1, 1000))?;
    let mut outlines = Vec::new();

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
        let sanitized = sanitize_source(&source);
        let declarations = DECLARATION
            .captures_iter(&sanitized)
            .map(|captures| {
                let whole = captures.get(0).unwrap();
                DeclarationOutline {
                    kind: captures[1].to_string(),
                    name: captures[2].to_string(),
                    line: line_number(&sanitized, whole.start()),
                    inherits: captures
                        .get(3)
                        .map(|value| {
                            value
                                .as_str()
                                .split(',')
                                .map(collapse_whitespace)
                                .filter(|item| !item.is_empty())
                                .collect()
                        })
                        .unwrap_or_default(),
                }
            })
            .collect();

        let mut functions = Vec::new();
        for captures in FUNCTION.captures_iter(&sanitized) {
            functions.push(function_outline(
                &sanitized,
                &captures,
                "function",
                &captures[1],
            ));
        }
        for captures in SPECIAL_FUNCTION.captures_iter(&sanitized) {
            let kind = captures[1].to_string();
            functions.push(function_outline(&sanitized, &captures, &kind, &kind));
        }
        functions.sort_by_key(|function| function.line);

        outlines.push(FileOutline {
            file: file.display_path.clone(),
            declarations,
            functions,
        });
    }

    Ok(OutlineReport {
        files: outlines,
        skipped: collection.skipped,
        truncated: collection.truncated,
        limitations: "This lightweight outline is not a full Solidity parser. Verify unusual syntax and generated code with solc, Slither, or Foundry.",
    })
}

struct Rule {
    id: &'static str,
    title: &'static str,
    severity: &'static str,
    confidence: &'static str,
    description: &'static str,
    recommendation: &'static str,
    pattern: &'static Regex,
}

fn rules() -> [Rule; 9] {
    [
        Rule { id: "WA001", title: "tx.origin dependency", severity: "medium", confidence: "high", description: "tx.origin can enable phishing-based authorization bypasses and breaks account-abstraction assumptions.", recommendation: "Use msg.sender for authorization unless tx.origin is strictly required and documented.", pattern: &TX_ORIGIN },
        Rule { id: "WA002", title: "Delegatecall requires review", severity: "medium", confidence: "medium", description: "Delegatecall executes external code in the caller's storage and authorization context.", recommendation: "Verify target trust, storage-layout compatibility, access control, and reentrancy behavior.", pattern: &DELEGATECALL },
        Rule { id: "WA003", title: "Selfdestruct requires authorization review", severity: "high", confidence: "medium", description: "Contract destruction or forced Ether transfer can affect funds, liveness, and upgrade assumptions.", recommendation: "Confirm the behavior is intended, strictly authorized, and safe under the compiler version in use.", pattern: &SELFDESTRUCT },
        Rule { id: "WA004", title: "Low-level external call", severity: "medium", confidence: "medium", description: "Low-level calls do not automatically revert on failure and can introduce reentrancy.", recommendation: "Check the returned status, apply checks-effects-interactions, and review all state changes after the call.", pattern: &LOW_LEVEL_CALL },
        Rule { id: "WA005", title: "Floating Solidity pragma", severity: "low", confidence: "high", description: "A floating pragma allows builds with different compiler semantics and fixes.", recommendation: "Pin deployment sources to an exact, reviewed compiler version.", pattern: &FLOATING_PRAGMA },
        Rule { id: "WA006", title: "Block timestamp dependency", severity: "info", confidence: "high", description: "Timestamps have validator tolerance and are unsafe as a source of unpredictable randomness.", recommendation: "Check deadline tolerances and never use timestamps for security-critical randomness.", pattern: &TIMESTAMP },
        Rule { id: "WA007", title: "Inline assembly", severity: "info", confidence: "high", description: "Assembly bypasses several Solidity safety checks and can hide memory or storage mistakes.", recommendation: "Manually verify memory safety, storage slots, call conventions, and compiler assumptions.", pattern: &ASSEMBLY },
        Rule { id: "WA008", title: "ecrecover signature handling", severity: "info", confidence: "high", description: "Signature verification commonly requires replay, malleability, and zero-address checks.", recommendation: "Review chain ID, domain separation, nonce, deadline, low-s enforcement, and recovered-address validation.", pattern: &ECRECOVER },
        Rule { id: "WA009", title: "Packed encoding requires hash review", severity: "info", confidence: "high", description: "Packed dynamic values can be ambiguous when concatenated before hashing.", recommendation: "Check whether dynamic types can produce collisions; prefer abi.encode where appropriate.", pattern: &ENCODE_PACKED },
    ]
}

fn secret_rule() -> Rule {
    Rule {
        id: "WA010",
        title: "Possible hardcoded secret",
        severity: "high",
        confidence: "medium",
        description: "A private-key, mnemonic, or secret-like assignment was found. Source contents are redacted.",
        recommendation: "Remove the secret from source control, rotate it if real, and use an approved secret manager.",
        pattern: &HARDCODED_SECRET,
    }
}

fn make_finding(rule: &Rule, file: &str, source: &str, offset: usize, redact: bool) -> Finding {
    let line = line_number(source, offset);
    let snippet = if redact {
        "<sensitive source line redacted>".into()
    } else {
        source
            .lines()
            .nth(line.saturating_sub(1))
            .map(|line| truncate(collapse_whitespace(line), 240))
            .unwrap_or_default()
    };
    Finding {
        id: rule.id,
        title: rule.title,
        severity: rule.severity,
        confidence: rule.confidence,
        file: file.into(),
        line,
        snippet,
        description: rule.description,
        recommendation: rule.recommendation,
    }
}

fn function_outline(
    source: &str,
    captures: &regex::Captures<'_>,
    kind: &str,
    name: &str,
) -> FunctionOutline {
    let attributes = captures
        .get(3)
        .map(|value| collapse_whitespace(value.as_str()))
        .unwrap_or_default();
    let visibility = ["external", "public", "internal", "private"]
        .into_iter()
        .find(|candidate| has_token(&attributes, candidate))
        .unwrap_or("unspecified")
        .to_string();
    let mutability = ["pure", "view", "payable", "nonpayable"]
        .into_iter()
        .find(|candidate| has_token(&attributes, candidate))
        .unwrap_or("nonpayable")
        .to_string();
    FunctionOutline {
        kind: kind.into(),
        name: name.into(),
        line: line_number(source, captures.get(0).unwrap().start()),
        parameters: captures
            .get(2)
            .map(|value| collapse_whitespace(value.as_str()))
            .unwrap_or_default(),
        visibility,
        mutability,
        attributes,
    }
}

fn has_token(attributes: &str, token: &str) -> bool {
    attributes
        .split(|character: char| !(character.is_alphanumeric() || character == '_'))
        .any(|candidate| candidate == token)
}

fn line_number(source: &str, offset: usize) -> usize {
    source.as_bytes()[..offset.min(source.len())]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
        + 1
}

fn collapse_whitespace(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate(mut value: String, max_chars: usize) -> String {
    if value.chars().count() > max_chars {
        value = value.chars().take(max_chars).collect();
        value.push('…');
    }
    value
}

/// Replaces comments and string contents with spaces while preserving byte offsets and newlines.
fn sanitize_source(source: &str) -> String {
    #[derive(Clone, Copy)]
    enum State {
        Code,
        LineComment,
        BlockComment,
        SingleQuote,
        DoubleQuote,
    }

    let bytes = source.as_bytes();
    let mut output = bytes.to_vec();
    let mut state = State::Code;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied();
        match state {
            State::Code => match (byte, next) {
                (b'/', Some(b'/')) => {
                    output[index] = b' ';
                    output[index + 1] = b' ';
                    index += 2;
                    state = State::LineComment;
                    continue;
                }
                (b'/', Some(b'*')) => {
                    output[index] = b' ';
                    output[index + 1] = b' ';
                    index += 2;
                    state = State::BlockComment;
                    continue;
                }
                (b'\'', _) => {
                    output[index] = b' ';
                    state = State::SingleQuote;
                }
                (b'"', _) => {
                    output[index] = b' ';
                    state = State::DoubleQuote;
                }
                _ => {}
            },
            State::LineComment => {
                if byte == b'\n' {
                    state = State::Code;
                } else {
                    output[index] = b' ';
                }
            }
            State::BlockComment => {
                if byte == b'*' && next == Some(b'/') {
                    output[index] = b' ';
                    output[index + 1] = b' ';
                    index += 2;
                    state = State::Code;
                    continue;
                }
                if byte != b'\n' {
                    output[index] = b' ';
                }
            }
            State::SingleQuote | State::DoubleQuote => {
                let quote = if matches!(state, State::SingleQuote) {
                    b'\''
                } else {
                    b'"'
                };
                if byte == b'\\' && next.is_some() {
                    output[index] = b' ';
                    if bytes[index + 1] != b'\n' {
                        output[index + 1] = b' ';
                    }
                    index += 2;
                    continue;
                }
                if byte != b'\n' {
                    output[index] = b' ';
                }
                if byte == quote {
                    state = State::Code;
                }
            }
        }
        index += 1;
    }
    String::from_utf8(output).expect("sanitization preserves UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_comments_and_strings_for_code_rules() {
        let source = r#"
// tx.origin and selfdestruct(msg.sender)
contract Example {
    string constant NOTE = "tx.origin";
    function check() external view returns (bool) {
        return msg.sender == tx.origin;
    }
}
"#;
        let sanitized = sanitize_source(source);
        assert_eq!(TX_ORIGIN.find_iter(&sanitized).count(), 1);
        assert_eq!(SELFDESTRUCT.find_iter(&sanitized).count(), 0);
        assert_eq!(
            line_number(&sanitized, TX_ORIGIN.find(&sanitized).unwrap().start()),
            6
        );
    }

    #[test]
    fn scanner_redacts_possible_secrets() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("Secret.sol"),
            r#"contract C { string PRIVATE_KEY = "do-not-return-this"; }"#,
        )
        .unwrap();
        let workspace = Workspace::new(vec![root.path().canonicalize().unwrap()], 1024 * 1024);
        let report = scan(&workspace, ".", 10).unwrap();
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.id == "WA010")
            .unwrap();
        assert!(!finding.snippet.contains("do-not-return-this"));
    }

    #[test]
    fn extracts_declarations_and_functions() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("Vault.sol"),
            "pragma solidity 0.8.24; contract Vault is Base, IVault { function withdraw(uint256 amount) external nonReentrant { } receive() external payable {} }",
        )
        .unwrap();
        let workspace = Workspace::new(vec![root.path().canonicalize().unwrap()], 1024 * 1024);
        let report = outline(&workspace, ".", 10).unwrap();
        assert_eq!(report.files[0].declarations[0].name, "Vault");
        assert_eq!(report.files[0].declarations[0].inherits.len(), 2);
        assert_eq!(report.files[0].functions.len(), 2);
    }
}
