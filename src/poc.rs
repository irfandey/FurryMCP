use std::{fs, path::Path, time::Duration};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{process, workspace::Workspace};

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScaffoldPocInput {
    /// foundry, anchor, sui, or aptos.
    pub ecosystem: String,
    /// Existing local project root inside an allowed root.
    pub project_path: String,
    /// Stable finding ID, for example F-001. Used in the filename.
    pub finding_id: String,
    pub title: String,
    /// Critical, High, Medium, Low, or Informational.
    pub severity: String,
    /// Optional new file path. Defaults to test/poc/ for Foundry and tests/poc/ or tests/ otherwise.
    pub output_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunPocInput {
    /// foundry, anchor, sui, or aptos.
    pub ecosystem: String,
    /// Existing local project root inside an allowed root.
    pub project_path: String,
    /// Optional PoC source path inside the project. Foundry uses --match-path; other runners execute the project suite.
    pub poc_path: Option<String>,
    /// Optional test-name filter (not a shell command).
    pub match_test: Option<String>,
    /// Foundry only: HTTP(S) RPC used for local fork simulation. It is never a broadcast endpoint.
    pub fork_url: Option<String>,
    /// Foundry only: use FURRYMCP_RPC_URL for a local fork when fork_url is omitted. Defaults to false.
    #[serde(default)]
    pub use_configured_fork: bool,
    /// Foundry only: optional pinned fork block for reproducibility.
    pub fork_block_number: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ScaffoldResult {
    pub path: String,
    pub ecosystem: String,
    pub finding_id: String,
    pub status: &'static str,
    pub adaptation_required: bool,
    pub exact_run_command: String,
    pub proof_warning: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ExecutionResult {
    pub ecosystem: String,
    pub status: String,
    pub executed: bool,
    pub observed_pass: bool,
    pub process: Option<process::ProcessOutput>,
    pub error: Option<String>,
    pub exact_run_command: String,
    pub proof_warning: &'static str,
}

pub fn scaffold(workspace: &Workspace, input: ScaffoldPocInput) -> Result<ScaffoldResult, String> {
    let ecosystem = normalize_ecosystem(&input.ecosystem)?;
    let project = workspace.resolve(&input.project_path)?;
    if !project.is_dir() {
        return Err("project_path must be an existing directory".into());
    }
    validate_text("finding_id", &input.finding_id, 64)?;
    validate_text("title", &input.title, 300)?;
    if !["critical", "high", "medium", "low", "informational", "info"]
        .contains(&input.severity.trim().to_ascii_lowercase().as_str())
    {
        return Err("invalid severity".into());
    }
    let slug = slugify(&input.finding_id)?;
    let test_name = slugify(&format!("{}_{}", input.finding_id, input.title))?;
    let default_path = match ecosystem.as_str() {
        "foundry" => format!("test/poc/{slug}.t.sol"),
        "anchor" => format!("tests/poc/{slug}.ts"),
        "sui" | "aptos" => format!("tests/{slug}.move"),
        _ => unreachable!(),
    };
    let relative_output = input.output_path.unwrap_or(default_path);
    let output = if Path::new(&relative_output).is_absolute() {
        relative_output
    } else {
        project
            .join(&relative_output)
            .to_string_lossy()
            .into_owned()
    };
    let content = match ecosystem.as_str() {
        "foundry" => foundry_template(&input.finding_id, &input.title, &test_name),
        "anchor" => anchor_template(&input.finding_id, &input.title, &test_name),
        "sui" => move_template(&input.finding_id, &input.title, &test_name, "sui move test"),
        "aptos" => move_template(
            &input.finding_id,
            &input.title,
            &test_name,
            "aptos move test",
        ),
        _ => unreachable!(),
    };
    let written = workspace.write_new_text_file(&output, &content)?;
    let display = workspace.display_path(&written);
    let command = exact_command(
        &ecosystem,
        &input.project_path,
        Some(&display),
        None,
        None,
        false,
    );
    Ok(ScaffoldResult {
        path: display,
        ecosystem,
        finding_id: input.finding_id,
        status: "not_executed",
        adaptation_required: true,
        exact_run_command: command,
        proof_warning: "This is a deliberately failing scaffold, not a vulnerability proof. Replace the TODO/abort with target-specific setup, an unprivileged attack path, and balance/invariant assertions; then execute it. A scaffold or unexecuted test must never be reported as passing.",
    })
}

pub async fn run_local(
    workspace: &Workspace,
    input: RunPocInput,
    configured_rpc_url: Option<String>,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<ExecutionResult, String> {
    let ecosystem = normalize_ecosystem(&input.ecosystem)?;
    let project = workspace.resolve(&input.project_path)?;
    if !project.is_dir() {
        return Err("project_path must be an existing directory".into());
    }
    if let Some(filter) = &input.match_test {
        validate_filter(filter)?;
    }
    if input.fork_block_number.is_some()
        && input.fork_url.is_none()
        && (!input.use_configured_fork || configured_rpc_url.is_none())
    {
        return Err(
            "fork_block_number requires fork_url or use_configured_fork with FURRYMCP_RPC_URL"
                .into(),
        );
    }

    let poc_path = if let Some(path) = &input.poc_path {
        let candidate = if Path::new(path).is_absolute() {
            path.clone()
        } else {
            project.join(path).to_string_lossy().into_owned()
        };
        let resolved = workspace.resolve(&candidate)?;
        if !resolved.starts_with(&project) || !resolved.is_file() {
            return Err("poc_path must be an existing file inside project_path".into());
        }
        Some(resolved)
    } else {
        None
    };

    let (program, args, secret) = match ecosystem.as_str() {
        "foundry" => {
            let mut args = vec![
                "test".into(),
                "--root".into(),
                project.to_string_lossy().into_owned(),
                "--color".into(),
                "never".into(),
                "-vvv".into(),
            ];
            if let Some(path) = &poc_path {
                args.extend(["--match-path".into(), path.to_string_lossy().into_owned()]);
            }
            if let Some(filter) = &input.match_test {
                args.extend(["--match-test".into(), filter.clone()]);
            }
            let rpc = input.fork_url.clone().or_else(|| {
                input
                    .use_configured_fork
                    .then_some(configured_rpc_url)
                    .flatten()
            });
            if let Some(url) = &rpc {
                crate::evm::validate_rpc_url(url)?;
                args.extend(["--fork-url".into(), url.clone()]);
            }
            if let Some(block) = input.fork_block_number {
                args.extend(["--fork-block-number".into(), block.to_string()]);
            }
            ("forge", args, rpc)
        }
        "anchor" => {
            ensure_anchor_localnet(&project)?;
            if poc_path.is_some() {
                // The path was validated above; Anchor still runs its configured local suite.
            }
            ("anchor", vec!["test".into()], None)
        }
        "sui" => {
            let mut args = vec![
                "move".into(),
                "test".into(),
                "--path".into(),
                project.to_string_lossy().into_owned(),
            ];
            if let Some(filter) = &input.match_test {
                args.push(filter.clone());
            }
            ("sui", args, None)
        }
        "aptos" => {
            let mut args = vec![
                "move".into(),
                "test".into(),
                "--package-dir".into(),
                project.to_string_lossy().into_owned(),
            ];
            if let Some(filter) = &input.match_test {
                args.extend(["--filter".into(), filter.clone()]);
            }
            ("aptos", args, None)
        }
        _ => unreachable!(),
    };

    let command = exact_command(
        &ecosystem,
        &input.project_path,
        input.poc_path.as_deref(),
        input.match_test.as_deref(),
        input.fork_block_number,
        secret.is_some(),
    );
    match process::run(program, &args, Some(&project), timeout, max_output_bytes).await {
        Ok(mut output) => {
            if secret.is_some() {
                for argument in &mut output.args {
                    if secret.as_ref().is_some_and(|secret| argument == secret) {
                        *argument = "<redacted-rpc-url>".into();
                    }
                }
            }
            let passed = output.success;
            Ok(ExecutionResult {
                ecosystem,
                status: if passed { "executed_passed".into() } else { "executed_failed".into() },
                executed: true,
                observed_pass: passed,
                process: Some(output),
                error: None,
                exact_run_command: command,
                proof_warning: "executed_passed means this local test process exited successfully; it does not independently prove exploitability. Confirm the test reaches the in-scope code, uses an unprivileged attacker, and asserts concrete before/after loss, profit, or the broken invariant. A failed/scaffold test is not a passing PoC.",
            })
        }
        Err(error) => Ok(ExecutionResult {
            ecosystem,
            status: "not_executed".into(),
            executed: false,
            observed_pass: false,
            process: None,
            error: Some(error),
            exact_run_command: command,
            proof_warning: "The PoC did not execute. Install the required local toolchain, adapt the scaffold, run the exact command, and record observed output before claiming validation.",
        }),
    }
}

fn foundry_template(id: &str, title: &str, test_name: &str) -> String {
    format!(
        r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {{Test}} from "forge-std/Test.sol";

/// FURRYMCP SCAFFOLD — NOT EXECUTED — ADAPTATION REQUIRED
/// Finding: {id} — {title}
/// Required evidence:
/// 1. Recreate the in-scope state locally (or use a pinned fork via --fork-url/--fork-block-number).
/// 2. Use only an unprivileged attacker and document all preconditions.
/// 3. Snapshot attacker/victim/protocol balances before and after.
/// 4. Assert concrete profit/loss, insolvency, unauthorized state, or the broken invariant.
/// 5. Remove the deliberate revert only after the complete exploit and negative control exist.
contract FurryMcp{clean_name}PoC is Test {{
    address internal constant ATTACKER = address(0xA77AC7);
    address internal constant VICTIM = address(0xB1C7);

    function test_{test_name}() public {{
        vm.startPrank(ATTACKER);
        // TODO: deploy/connect the target, recreate preconditions, and execute the local attack path.
        // uint256 attackerBefore = ATTACKER.balance;
        // uint256 protocolBefore = address(target).balance;
        // ... attack calls ...
        // assertGt(ATTACKER.balance - attackerBefore, attackCosts);
        // assertEq(protocolBefore - address(target).balance, attackerProfit);
        vm.stopPrank();
        revert("FURRYMCP_SCAFFOLD: adapt the PoC; this is not a passing proof");
    }}
}}
"#,
        clean_name = upper_camel(test_name)
    )
}

fn anchor_template(id: &str, title: &str, test_name: &str) -> String {
    format!(
        r#"// FURRYMCP SCAFFOLD — NOT EXECUTED — ADAPTATION REQUIRED
// Finding: {id} — {title}
// Run only with [provider] cluster = "localnet" in Anchor.toml.
import * as anchor from "@coral-xyz/anchor";

describe("FurryMCP {id}", () => {{
  it("{test_name}", async () => {{
    const provider = anchor.AnchorProvider.env();
    anchor.setProvider(provider);
    const attacker = anchor.web3.Keypair.generate();
    const victim = anchor.web3.Keypair.generate();
    void attacker;
    void victim;

    // TODO: initialize realistic local state, fund accounts on localnet only,
    // substitute the unauthorized account/signature/PDA, and execute the instruction.
    // Snapshot attacker/victim/vault token and lamport balances before and after.
    // Assert exact profit/loss or the broken account/authority invariant.
    // Add a negative control proving the correctly authorized path still works.
    throw new Error("FURRYMCP_SCAFFOLD: adapt this local PoC; it is not a passing proof");
  }});
}});
"#
    )
}

fn move_template(id: &str, title: &str, test_name: &str, runner: &str) -> String {
    format!(
        r#"// FURRYMCP SCAFFOLD — NOT EXECUTED — ADAPTATION REQUIRED
// Finding: {id} — {title}
// Runner: {runner}
// TODO: create distinct attacker and authorized signers, realistic objects/resources,
// execute the unauthorized object/capability/account substitution, and assert concrete
// asset/authority impact. Add a negative control. The deliberate abort prevents a
// scaffold from ever being mistaken for a passing proof.
#[test_only]
module 0xF1777::furrymcp_{module_name} {{
    #[test]
    fun test_{test_name}() {{
        // TODO: adapt to the target package and import its types/functions.
        abort 9001
    }}
}}
"#,
        module_name = slugify(id).unwrap_or_else(|_| "poc".into())
    )
}

fn ensure_anchor_localnet(project: &Path) -> Result<(), String> {
    let manifest_path = project.join("Anchor.toml");
    let manifest = fs::read_to_string(&manifest_path).map_err(|error| {
        format!("Anchor tests require a readable Anchor.toml with a localnet provider: {error}")
    })?;
    let provider_section = manifest
        .split("[provider]")
        .nth(1)
        .and_then(|tail| tail.split('[').next())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let cluster = provider_section.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        if key.trim() != "cluster" {
            return None;
        }
        Some(
            value
                .split('#')
                .next()
                .unwrap_or_default()
                .trim()
                .trim_matches(['\'', '"'])
                .to_ascii_lowercase(),
        )
    });
    let local_url = cluster.as_deref().is_some_and(|value| {
        url::Url::parse(value).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "::1"))
        })
    });
    let local = matches!(
        cluster.as_deref(),
        Some("localnet" | "localhost" | "127.0.0.1")
    ) || local_url;
    if !local {
        return Err("refusing anchor test: [provider] cluster must be localnet, 127.0.0.1, or localhost; mainnet/devnet/testnet execution is not allowed".into());
    }
    Ok(())
}

fn exact_command(
    ecosystem: &str,
    project: &str,
    poc_path: Option<&str>,
    filter: Option<&str>,
    fork_block: Option<u64>,
    uses_rpc: bool,
) -> String {
    let quoted_project = shell_quote_for_documentation(project);
    match ecosystem {
        "foundry" => {
            let mut command = format!("forge test --root {quoted_project} -vvv");
            if let Some(path) = poc_path {
                command.push_str(&format!(
                    " --match-path {}",
                    shell_quote_for_documentation(path)
                ));
            }
            if let Some(filter) = filter {
                command.push_str(&format!(
                    " --match-test {}",
                    shell_quote_for_documentation(filter)
                ));
            }
            if uses_rpc {
                command.push_str(" --fork-url \"$FURRYMCP_RPC_URL\"");
            }
            if let Some(block) = fork_block {
                command.push_str(&format!(" --fork-block-number {block}"));
            }
            command
        }
        "anchor" => format!("cd {quoted_project} && anchor test"),
        "sui" => {
            let mut command = format!("sui move test --path {quoted_project}");
            if let Some(filter) = filter {
                command.push_str(&format!(" {}", shell_quote_for_documentation(filter)));
            }
            command
        }
        "aptos" => {
            let mut command = format!("aptos move test --package-dir {quoted_project}");
            if let Some(filter) = filter {
                command.push_str(&format!(
                    " --filter {}",
                    shell_quote_for_documentation(filter)
                ));
            }
            command
        }
        _ => String::new(),
    }
}

fn normalize_ecosystem(value: &str) -> Result<String, String> {
    let normalized = value.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "foundry" | "forge" | "evm" | "solidity" => Ok("foundry".into()),
        "anchor" | "solana" => Ok("anchor".into()),
        "sui" | "sui-move" => Ok("sui".into()),
        "aptos" | "aptos-move" => Ok("aptos".into()),
        _ => Err("ecosystem must be foundry, anchor, sui, or aptos".into()),
    }
}

fn slugify(value: &str) -> Result<String, String> {
    let mut slug = String::new();
    let mut previous_separator = false;
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            previous_separator = false;
        } else if !previous_separator && !slug.is_empty() {
            slug.push('_');
            previous_separator = true;
        }
    }
    while slug.ends_with('_') {
        slug.pop();
    }
    if slug.is_empty() || slug.len() > 100 || slug.starts_with("0x") && slug.len() == 2 {
        return Err("finding/title must contain usable ASCII letters or digits".into());
    }
    if slug.len() > 80 {
        slug.truncate(80);
        while slug.ends_with('_') {
            slug.pop();
        }
    }
    Ok(slug)
}

fn upper_camel(value: &str) -> String {
    value
        .split('_')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            chars
                .next()
                .map(|first| first.to_ascii_uppercase().to_string() + chars.as_str())
                .unwrap_or_default()
        })
        .collect()
}

fn validate_filter(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 256 || value.starts_with('-') || value.contains('\0') {
        return Err("test filter must be 1-256 bytes and must not start with '-'".into());
    }
    Ok(())
}

fn validate_text(name: &str, value: &str, maximum: usize) -> Result<(), String> {
    if value.trim().is_empty() || value.len() > maximum || value.contains('\0') {
        return Err(format!(
            "{name} must be non-empty and at most {maximum} bytes"
        ));
    }
    Ok(())
}

fn shell_quote_for_documentation(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_deliberately_unexecuted_foundry_and_move_scaffolds() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("foundry.toml"), "[profile.default]").unwrap();
        fs::write(root.path().join("Move.toml"), "[package]\nname='x'").unwrap();
        let workspace = Workspace::new(vec![root.path().canonicalize().unwrap()], 1024 * 1024);
        for ecosystem in ["foundry", "sui"] {
            let result = scaffold(
                &workspace,
                ScaffoldPocInput {
                    ecosystem: ecosystem.into(),
                    project_path: ".".into(),
                    finding_id: "F-001".into(),
                    title: "Unauthorized withdrawal".into(),
                    severity: "High".into(),
                    output_path: None,
                },
            )
            .unwrap();
            assert_eq!(result.status, "not_executed");
            assert!(result.adaptation_required);
            let source = fs::read_to_string(root.path().join(&result.path)).unwrap();
            assert!(source.contains("NOT EXECUTED"));
            assert!(source.contains("abort 9001") || source.contains("revert("));
        }
    }

    #[test]
    fn rejects_nonlocal_anchor_provider() {
        let root = tempfile::tempdir().unwrap();
        for manifest in [
            "[provider]\ncluster = \"mainnet\"",
            "[provider]\ncluster = \"mainnet\" # localnet is only a comment",
            "[provider]\ncluster = \"http://localhost.evil.example:8899\"",
        ] {
            fs::write(root.path().join("Anchor.toml"), manifest).unwrap();
            assert!(
                ensure_anchor_localnet(root.path()).is_err(),
                "accepted {manifest}"
            );
        }
        for manifest in [
            "[provider]\ncluster = \"localnet\"",
            "[provider]\ncluster = \"http://127.0.0.1:8899\"",
            "[provider]\ncluster = \"http://localhost:8899\"",
        ] {
            fs::write(root.path().join("Anchor.toml"), manifest).unwrap();
            assert!(
                ensure_anchor_localnet(root.path()).is_ok(),
                "rejected {manifest}"
            );
        }
    }

    #[test]
    fn slugs_do_not_become_option_injection() {
        assert_eq!(slugify("F-001: bad/path").unwrap(), "f_001_bad_path");
        assert!(slugify("---").is_err());
    }
}
