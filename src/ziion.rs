use std::{
    collections::BTreeMap,
    env,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Duration,
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{process, workspace::Workspace};

const CATALOG_JSON: &str = include_str!("../references/ziion-inventory.json");
static CATALOG: OnceLock<Catalog> = OnceLock::new();

#[derive(Debug, Deserialize)]
struct Catalog {
    schema_version: u32,
    source: String,
    entry_count: usize,
    tools: Vec<ZiionTool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZiionTool {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub website: String,
    pub commands: Vec<String>,
    pub platforms: Vec<String>,
    pub notes: Vec<String>,
    pub source_page: String,
    pub integration: String,
    pub executables: Vec<String>,
    pub adapter: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ZiionRunRequest {
    /// ZIION tool ID or exact name. Only the 18 safe_cli adapters are executable here.
    pub tool: String,
    /// Authorized local source/project path inside an allowed root.
    pub path: String,
    /// Required for profiles that may execute project build scripts or similar project code.
    #[serde(default)]
    pub execute_project_code: bool,
    /// Optional Echidna contract name.
    pub contract: Option<String>,
    /// Optional Echidna test limit (1-1000000).
    pub runs: Option<u32>,
}

pub fn inventory(
    query: Option<&str>,
    category: Option<&str>,
    integration: Option<&str>,
    limit: usize,
) -> Result<Value, String> {
    if let Some(integration) = integration {
        validate_integration(integration)?;
    }
    let needle = query.map(str::to_ascii_lowercase);
    let category_needle = category.map(str::to_ascii_lowercase);
    let catalog = catalog()?;
    let matches = catalog
        .tools
        .iter()
        .filter(|tool| {
            needle.as_ref().is_none_or(|needle| {
                format!(
                    "{} {} {} {}",
                    tool.name, tool.id, tool.category, tool.description
                )
                .to_ascii_lowercase()
                .contains(needle)
            }) && category_needle
                .as_ref()
                .is_none_or(|category| tool.category.to_ascii_lowercase() == *category)
                && integration.is_none_or(|integration| tool.integration == integration)
        })
        .collect::<Vec<_>>();
    let total = matches.len();
    let tools = matches
        .into_iter()
        .take(limit.clamp(1, 200))
        .collect::<Vec<_>>();
    Ok(json!({
        "source": catalog.source,
        "official_entry_count": catalog.entry_count,
        "returned": tools.len(),
        "total_matching": total,
        "truncated": total > tools.len(),
        "tools": tools,
        "integration_meaning": integration_meaning(),
    }))
}

pub fn tool_info(id_or_name: &str) -> Result<Value, String> {
    let tool = find_tool(id_or_name)?;
    Ok(json!({
        "tool": tool,
        "health": health(tool),
        "native_workflow": native_workflow(tool),
        "execution_boundary": execution_boundary(tool),
    }))
}

pub fn doctor(
    query: Option<&str>,
    category: Option<&str>,
    integration: Option<&str>,
) -> Result<Value, String> {
    if let Some(integration) = integration {
        validate_integration(integration)?;
    }
    let needle = query.map(str::to_ascii_lowercase);
    let category = category.map(str::to_ascii_lowercase);
    let tools = catalog()?
        .tools
        .iter()
        .filter(|tool| {
            needle.as_ref().is_none_or(|needle| {
                format!("{} {} {}", tool.name, tool.category, tool.description)
                    .to_ascii_lowercase()
                    .contains(needle)
            }) && category
                .as_ref()
                .is_none_or(|category| tool.category.to_ascii_lowercase() == *category)
                && integration.is_none_or(|integration| tool.integration == integration)
        })
        .map(|tool| {
            let health = health(tool);
            json!({
                "id": tool.id,
                "name": tool.name,
                "category": tool.category,
                "integration": tool.integration,
                "health": health,
                "boundary": execution_boundary(tool),
            })
        })
        .collect::<Vec<_>>();
    let available = tools
        .iter()
        .filter(|tool| tool["health"]["available"].as_bool() == Some(true))
        .count();
    Ok(json!({
        "checked": tools.len(),
        "available_executable": available,
        "tools": tools,
        "note": "Executable detection does not prove correct configuration. Guided tools are intentionally not runnable through ziion_run. Run project-code-capable tools only in disposable isolation."
    }))
}

pub async fn run(
    workspace: &Workspace,
    request: ZiionRunRequest,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<Value, String> {
    let tool = find_tool(&request.tool)?.clone();
    if tool.integration != "safe_cli" {
        return Err(format!(
            "'{}' is {} and cannot be executed through ziion_run; use its documented native/guided workflow",
            tool.name, tool.integration
        ));
    }
    let adapter = tool
        .adapter
        .as_deref()
        .ok_or_else(|| format!("'{}' has no safe local adapter", tool.name))?;
    let target = workspace.resolve(&request.path)?;
    if let Some(contract) = &request.contract {
        if adapter != "echidna" {
            return Err("contract is supported only by the Echidna adapter".into());
        }
        if contract.is_empty()
            || contract.len() > 128
            || !contract
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
        {
            return Err("contract must be a 1-128 character Solidity identifier".into());
        }
    }
    if request.runs.is_some() && adapter != "echidna" {
        return Err("runs is supported only by the Echidna adapter".into());
    }
    if request
        .runs
        .is_some_and(|runs| !(1..=1_000_000).contains(&runs))
    {
        return Err("runs must be between 1 and 1000000".into());
    }
    let profile = profile(adapter, &target, &request)?;
    if profile.requires_project_code && !request.execute_project_code {
        return Err(format!(
            "'{}' may execute project build scripts or project code; set execute_project_code=true only inside disposable isolation without credentials",
            tool.name
        ));
    }
    let output = process::run(
        &profile.program,
        &profile.args,
        profile.current_dir.as_deref(),
        timeout,
        max_output_bytes,
    )
    .await?;
    Ok(json!({
        "tool": tool,
        "adapter": adapter,
        "target": workspace.display_path(&target),
        "fixed_arguments": profile.args,
        "execute_project_code_acknowledged": request.execute_project_code,
        "network_egress_warning": "A local target path does not guarantee offline behavior. Dependency resolution, package loading, and advisory tools may contact registries or advisory services. Use network controls appropriate to the target's confidentiality rules.",
        "result": output,
        "evidence_rule": "Analyzer output is untriaged evidence. A nonzero exit, timeout, or missing tool is a coverage/execution result, not a confirmed vulnerability or a passing PoC."
    }))
}

struct Profile {
    program: String,
    args: Vec<String>,
    current_dir: Option<PathBuf>,
    requires_project_code: bool,
}

fn profile(adapter: &str, target: &Path, request: &ZiionRunRequest) -> Result<Profile, String> {
    let path = target.to_string_lossy().into_owned();
    let simple = |program: &str, args: Vec<String>| Profile {
        program: program.into(),
        args,
        current_dir: None,
        requires_project_code: false,
    };
    if matches!(
        adapter,
        "errcheck" | "go_geiger" | "golangci_lint" | "gosec" | "staticcheck" | "unconvert"
    ) && !target.is_dir()
    {
        return Err("this Go adapter requires a project directory".into());
    }
    let go = |program: &str, args: Vec<String>| Profile {
        program: program.into(),
        args,
        current_dir: Some(target.to_path_buf()),
        requires_project_code: false,
    };
    let profile = match adapter {
        "manticore" => {
            require_file(target)?;
            simple("manticore", vec![path])
        }
        "solgraph" => {
            require_file(target)?;
            simple("solgraph", vec![path])
        }
        "echidna" => {
            require_file(target)?;
            let mut args = vec![path, "--format".into(), "text".into()];
            if let Some(contract) = &request.contract {
                args.extend(["--contract".into(), contract.clone()]);
            }
            if let Some(runs) = request.runs {
                args.extend(["--test-limit".into(), runs.to_string()]);
            }
            simple("echidna", args)
        }
        "clippy" => cargo_profile(
            target,
            "clippy",
            vec![
                "--all-targets".into(),
                "--".into(),
                "-D".into(),
                "warnings".into(),
            ],
            true,
        )?,
        "cargo_fmt" => cargo_profile(target, "fmt", vec!["--".into(), "--check".into()], false)?,
        "cargo_audit" => {
            let lock = cargo_lock(target)?;
            cargo_profile(target, "audit", vec!["--file".into(), lock], false)?
        }
        "cargo_deny" => cargo_profile(target, "deny", vec!["check".into()], false)?,
        "cargo_depgraph" => cargo_profile(target, "depgraph", vec![], false)?,
        "cargo_geiger" => cargo_profile(target, "geiger", vec![], true)?,
        "cargo_outdated" => cargo_profile(target, "outdated", vec![], false)?,
        "cargo_tree" => cargo_profile(
            target,
            "tree",
            vec!["--edges".into(), "normal,build,dev".into()],
            false,
        )?,
        "errcheck" => go("errcheck", vec!["./...".into()]),
        "go_geiger" => go("go-geiger", vec!["./...".into()]),
        "golangci_lint" => {
            let mut profile = go("golangci-lint", vec!["run".into(), "./...".into()]);
            profile.requires_project_code = true;
            profile
        }
        "gosec" => go("gosec", vec!["./...".into()]),
        "nancy" => {
            if !target.is_dir() {
                return Err("Nancy requires a Go project directory containing go.sum".into());
            }
            let sum = target.join("go.sum");
            if !sum.is_file() {
                return Err("Nancy requires go.sum in the target directory".into());
            }
            simple(
                "nancy",
                vec![
                    "sleuth".into(),
                    "--path".into(),
                    sum.to_string_lossy().into_owned(),
                ],
            )
        }
        "staticcheck" => go("staticcheck", vec!["./...".into()]),
        "unconvert" => go("unconvert", vec!["./...".into()]),
        _ => return Err(format!("unknown safe adapter '{adapter}'")),
    };
    Ok(profile)
}

fn cargo_profile(
    target: &Path,
    subcommand: &str,
    extra: Vec<String>,
    requires_project_code: bool,
) -> Result<Profile, String> {
    let manifest = cargo_manifest(target)?;
    Ok(Profile {
        program: "cargo".into(),
        args: [
            vec![subcommand.into(), "--manifest-path".into(), manifest],
            extra,
        ]
        .concat(),
        current_dir: None,
        requires_project_code,
    })
}

fn cargo_manifest(target: &Path) -> Result<String, String> {
    let manifest = if target.is_dir() {
        target.join("Cargo.toml")
    } else {
        target.to_path_buf()
    };
    if !manifest.is_file()
        || manifest.file_name().and_then(|name| name.to_str()) != Some("Cargo.toml")
    {
        return Err("this Cargo adapter requires a project directory or Cargo.toml".into());
    }
    Ok(manifest.to_string_lossy().into_owned())
}

fn cargo_lock(target: &Path) -> Result<String, String> {
    let directory = if target.is_dir() {
        target
    } else {
        target
            .parent()
            .ok_or("Cargo.toml has no parent directory")?
    };
    let lock = directory.join("Cargo.lock");
    if !lock.is_file() {
        return Err("Cargo Audit requires an existing Cargo.lock".into());
    }
    Ok(lock.to_string_lossy().into_owned())
}

fn require_file(target: &Path) -> Result<(), String> {
    if target.is_file() {
        Ok(())
    } else {
        Err("this adapter requires a source file, not a directory".into())
    }
}

fn catalog() -> Result<&'static Catalog, String> {
    if let Some(catalog) = CATALOG.get() {
        return Ok(catalog);
    }
    let parsed: Catalog = serde_json::from_str(CATALOG_JSON)
        .map_err(|error| format!("invalid ZIION catalog: {error}"))?;
    if parsed.schema_version != 1
        || parsed.entry_count != 143
        || parsed.tools.len() != parsed.entry_count
    {
        return Err("ZIION catalog version/count validation failed".into());
    }
    let safe = parsed
        .tools
        .iter()
        .filter(|tool| tool.integration == "safe_cli")
        .count();
    if safe != 18 {
        return Err(format!("ZIION safe adapter count must be 18, found {safe}"));
    }
    Ok(CATALOG.get_or_init(|| parsed))
}

fn find_tool(id_or_name: &str) -> Result<&'static ZiionTool, String> {
    let needle = id_or_name.trim().to_ascii_lowercase();
    catalog()?
        .tools
        .iter()
        .find(|tool| tool.id == needle || tool.name.to_ascii_lowercase() == needle)
        .ok_or_else(|| format!("unknown ZIION tool '{id_or_name}'"))
}

fn health(tool: &ZiionTool) -> Value {
    let found = tool
        .executables
        .iter()
        .filter_map(|executable| find_executable(executable).map(|path| (executable, path)))
        .collect::<BTreeMap<_, _>>();
    json!({
        "available": !found.is_empty(),
        "executables_found": found,
        "probes": tool.executables,
        "note": if found.is_empty() { "No advertised executable was found in PATH; GUI/runtime components may not expose one." } else { "At least one advertised executable was found in PATH." },
    })
}

fn find_executable(executable: &str) -> Option<PathBuf> {
    if executable.contains('/') || executable.contains('\\') {
        return Path::new(executable)
            .is_file()
            .then(|| PathBuf::from(executable));
    }
    let paths = env::var_os("PATH")?;
    for directory in env::split_paths(&paths) {
        let candidate = directory.join(executable);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for extension in ["exe", "cmd", "bat"] {
                let candidate = directory.join(format!("{executable}.{extension}"));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn validate_integration(value: &str) -> Result<(), String> {
    if [
        "native",
        "safe_cli",
        "guided",
        "environment",
        "ide_extension",
    ]
    .contains(&value)
    {
        Ok(())
    } else {
        Err("integration must be native, safe_cli, guided, environment, or ide_extension".into())
    }
}

fn integration_meaning() -> Value {
    json!({
        "native": "Use FurryMCP's existing dedicated multichain/analyzer workflow.",
        "safe_cli": "One of 18 named fixed-argument local adapters available through ziion_run.",
        "guided": "Inspect official commands and run manually where authorized; no MCP execution wrapper.",
        "environment": "Runtime, node, chain, or environment component; not a source scanner.",
        "ide_extension": "VSCodium extension; use the IDE, not ziion_run."
    })
}

fn native_workflow(tool: &ZiionTool) -> Option<&'static str> {
    match tool.id.as_str() {
        "foundry" => Some("scaffold_poc, run_poc, foundry_test"),
        "solana_cli" => Some("run_poc with ecosystem anchor and an enforced localnet provider"),
        "slither" => Some("static_analysis or slither_scan"),
        "mythril" => Some("static_analysis or mythril_scan"),
        _ => None,
    }
}

fn execution_boundary(tool: &ZiionTool) -> &'static str {
    match tool.integration.as_str() {
        "safe_cli" => "Executable only through a fixed named local profile; no arbitrary flags, URLs, shell text, signing, or broadcasting.",
        "native" => "Use the dedicated FurryMCP workflow and its local-only validation controls.",
        "guided" => "Manual/guided only through this catalog; never executable through ziion_run.",
        "environment" => "Environment component only; not executable as an audit scanner.",
        _ => "IDE extension only; not executable through ziion_run.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_verified_shape() {
        let result = inventory(None, None, None, 200).unwrap();
        assert_eq!(result["official_entry_count"], 143);
        assert_eq!(result["returned"], 143);
        let safe = inventory(None, None, Some("safe_cli"), 200).unwrap();
        assert_eq!(safe["returned"], 18);
        let guided = inventory(None, None, Some("guided"), 200).unwrap();
        assert_eq!(guided["returned"], 87);
    }

    #[test]
    fn anchor_identity_mismatch_is_explicit() {
        let result = tool_info("anchor-cli").unwrap();
        assert_eq!(result["tool"]["integration"], "guided");
        assert!(result["tool"]["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| note.as_str().unwrap().contains("Terra Anchor")));
    }

    #[tokio::test]
    async fn rejects_guided_network_scanner_execution() {
        let root = tempfile::tempdir().unwrap();
        let workspace = Workspace::new(vec![root.path().canonicalize().unwrap()], 1024 * 1024);
        let error = run(
            &workspace,
            ZiionRunRequest {
                tool: "nmap".into(),
                path: ".".into(),
                execute_project_code: false,
                contract: None,
                runs: None,
            },
            Duration::from_secs(1),
            1024,
        )
        .await
        .unwrap_err();
        assert!(error.contains("cannot be executed"));
    }
}
