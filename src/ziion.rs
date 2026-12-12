use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    process::{self, ProcessOutput},
    workspace::Workspace,
};

const CATALOG_JSON: &str = include_str!("../references/ziion-inventory.json");
static CATALOG: OnceLock<Catalog> = OnceLock::new();

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Catalog {
    pub schema_version: u16,
    pub verified_on: String,
    pub inventory_source: String,
    pub release_baseline: String,
    pub entry_count: usize,
    pub category_count: usize,
    pub categories: Vec<ZiionCategory>,
    pub coverage_note: String,
    pub tools: Vec<ZiionTool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ZiionCategory {
    pub id: String,
    pub name: String,
    pub source_page: String,
    pub entries: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ZiionTool {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub website: String,
    pub official_commands: Vec<String>,
    pub platforms: Vec<String>,
    #[serde(default)]
    pub notes: Vec<String>,
    pub source_page: String,
    pub executables: Vec<String>,
    pub detection: String,
    pub detection_note: String,
    pub kind: String,
    pub integration: String,
    pub mcp_integration: String,
    pub integration_note: String,
    #[serde(default)]
    pub adapter: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ToolSummary {
    pub id: String,
    pub name: String,
    pub category: String,
    pub kind: String,
    pub integration: String,
    pub mcp_integration: String,
    pub executables: Vec<String>,
}

impl From<&ZiionTool> for ToolSummary {
    fn from(tool: &ZiionTool) -> Self {
        Self {
            id: tool.id.clone(),
            name: tool.name.clone(),
            category: tool.category.clone(),
            kind: tool.kind.clone(),
            integration: tool.integration.clone(),
            mcp_integration: tool.mcp_integration.clone(),
            executables: tool.executables.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct InventoryResult {
    pub schema_version: u16,
    pub verified_on: String,
    pub inventory_source: String,
    pub release_baseline: String,
    pub official_entry_count: usize,
    pub official_category_count: usize,
    pub total_matches: usize,
    pub returned: usize,
    pub categories: Vec<ZiionCategory>,
    pub integration_counts: BTreeMap<String, usize>,
    pub coverage_note: String,
    pub tools: Vec<ToolSummary>,
}

#[derive(Debug, Serialize)]
pub struct ToolHealth {
    pub id: String,
    pub name: String,
    pub category: String,
    pub integration: String,
    pub mcp_integration: String,
    pub detection_status: String,
    pub detected_executables: Vec<String>,
    pub missing_executables: Vec<String>,
    pub detection_note: String,
}

#[derive(Debug, Serialize)]
pub struct DoctorResult {
    pub ziion_os_marker_detected: bool,
    pub os_detection_note: String,
    pub official_entry_count: usize,
    pub total_matches: usize,
    pub status_counts: BTreeMap<String, usize>,
    pub tools: Vec<ToolHealth>,
    pub safety_note: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ZiionRunRequest {
    /// Safe-CLI tool ID from ziion_inventory, such as go-tools-gosec.
    pub tool: String,
    /// Local source file or project directory inside an allowed root.
    pub path: String,
    /// Required for profiles that compile the project and may execute build scripts.
    #[serde(default)]
    pub execute_project_code: bool,
    /// Echidna contract name. Solidity identifier only; no arbitrary CLI options.
    pub contract: Option<String>,
    /// Echidna test limit (1-1000000). Defaults to 10000.
    pub runs: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct ZiionRunResult {
    pub tool_id: String,
    pub tool_name: String,
    pub adapter: String,
    pub target: String,
    pub execution_state: String,
    pub artifact_directory: Option<String>,
    pub process: Option<ProcessOutput>,
    pub error: Option<String>,
    pub interpretation: String,
    pub next_step: String,
}

struct Invocation {
    program: String,
    args: Vec<String>,
    current_dir: PathBuf,
    requires_project_code_execution: bool,
    artifact_directory: Option<PathBuf>,
}

pub fn catalog() -> &'static Catalog {
    CATALOG.get_or_init(|| {
        serde_json::from_str(CATALOG_JSON).expect("embedded ZIION catalog must be valid JSON")
    })
}

pub fn inventory(
    query: Option<&str>,
    category: Option<&str>,
    integration: Option<&str>,
    limit: usize,
) -> Result<InventoryResult, String> {
    validate_integration(integration)?;
    let selected = select(query, category, integration)?;
    let total_matches = selected.len();
    let mut integration_counts = BTreeMap::new();
    for tool in &selected {
        *integration_counts
            .entry(tool.integration.clone())
            .or_insert(0) += 1;
    }
    let tools = selected
        .into_iter()
        .take(limit.clamp(1, 200))
        .map(ToolSummary::from)
        .collect::<Vec<_>>();
    let catalog = catalog();
    Ok(InventoryResult {
        schema_version: catalog.schema_version,
        verified_on: catalog.verified_on.clone(),
        inventory_source: catalog.inventory_source.clone(),
        release_baseline: catalog.release_baseline.clone(),
        official_entry_count: catalog.entry_count,
        official_category_count: catalog.category_count,
        total_matches,
        returned: tools.len(),
        categories: catalog.categories.clone(),
        integration_counts,
        coverage_note: catalog.coverage_note.clone(),
        tools,
    })
}

pub fn tool_info(id_or_name: &str) -> Result<(ZiionTool, ToolHealth), String> {
    let tool = find(id_or_name).ok_or_else(|| {
        format!("unknown ZIION entry '{id_or_name}'; call ziion_inventory to see valid IDs")
    })?;
    Ok((tool.clone(), health(tool)))
}

pub fn doctor(
    query: Option<&str>,
    category: Option<&str>,
    integration: Option<&str>,
) -> Result<DoctorResult, String> {
    validate_integration(integration)?;
    let selected = select(query, category, integration)?;
    let mut status_counts = BTreeMap::new();
    let tools = selected
        .into_iter()
        .map(|tool| {
            let health = health(tool);
            *status_counts
                .entry(health.detection_status.clone())
                .or_insert(0) += 1;
            health
        })
        .collect::<Vec<_>>();
    let os_release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let ziion_os_marker_detected =
        env::var_os("ZIION_VERSION").is_some() || os_release.to_ascii_lowercase().contains("ziion");
    Ok(DoctorResult {
        ziion_os_marker_detected,
        os_detection_note: "The catalog and adapters also work outside ZIION. A false OS marker only means ZIION was not identified; individual PATH results remain useful.".into(),
        official_entry_count: catalog().entry_count,
        total_matches: tools.len(),
        status_counts,
        tools,
        safety_note: "Detection does not execute scanners, inspect credentials, start services, or prove a tool works. IDE extensions and installed application trees may require the listed manual check.".into(),
    })
}

fn select(
    query: Option<&str>,
    category: Option<&str>,
    integration: Option<&str>,
) -> Result<Vec<&'static ZiionTool>, String> {
    if let Some(category) = category {
        if !catalog().categories.iter().any(|entry| {
            entry.id.eq_ignore_ascii_case(category) || entry.name.eq_ignore_ascii_case(category)
        }) {
            return Err(format!(
                "unknown ZIION category '{category}'; use a category ID or exact name"
            ));
        }
    }
    let query = query.map(str::trim).map(str::to_ascii_lowercase);
    let selected = catalog()
        .tools
        .iter()
        .filter(|tool| {
            category.is_none_or(|category| {
                tool.category.eq_ignore_ascii_case(category)
                    || catalog().categories.iter().any(|entry| {
                        entry.id.eq_ignore_ascii_case(category)
                            && entry.name.eq_ignore_ascii_case(&tool.category)
                    })
            }) && integration.is_none_or(|integration| tool.integration == integration)
                && query.as_ref().is_none_or(|query| {
                    tool.id.to_ascii_lowercase().contains(query)
                        || tool.name.to_ascii_lowercase().contains(query)
                        || tool.description.to_ascii_lowercase().contains(query)
                        || tool
                            .official_commands
                            .iter()
                            .any(|command| command.to_ascii_lowercase().contains(query))
                })
        })
        .collect();
    Ok(selected)
}

fn validate_integration(integration: Option<&str>) -> Result<(), String> {
    if integration.is_some_and(|integration| {
        ![
            "native",
            "safe_cli",
            "guided",
            "environment",
            "ide_extension",
        ]
        .contains(&integration)
    }) {
        return Err(
            "integration must be native, safe_cli, guided, environment, or ide_extension".into(),
        );
    }
    Ok(())
}

fn find(id_or_name: &str) -> Option<&'static ZiionTool> {
    catalog().tools.iter().find(|tool| {
        tool.id.eq_ignore_ascii_case(id_or_name) || tool.name.eq_ignore_ascii_case(id_or_name)
    })
}

fn health(tool: &ZiionTool) -> ToolHealth {
    let mut detected = Vec::new();
    let mut missing = Vec::new();
    for executable in &tool.executables {
        if executable_on_path(executable).is_some() {
            detected.push(executable.clone());
        } else {
            missing.push(executable.clone());
        }
    }
    let detection_status = if tool.executables.is_empty() {
        "manual_check_required"
    } else if missing.is_empty() || (tool.detection == "path_any" && !detected.is_empty()) {
        "detected"
    } else if detected.is_empty() {
        "not_detected"
    } else {
        "partially_detected"
    };
    ToolHealth {
        id: tool.id.clone(),
        name: tool.name.clone(),
        category: tool.category.clone(),
        integration: tool.integration.clone(),
        mcp_integration: tool.mcp_integration.clone(),
        detection_status: detection_status.into(),
        detected_executables: detected,
        missing_executables: missing,
        detection_note: tool.detection_note.clone(),
    }
}

fn executable_on_path(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for directory in env::split_paths(&path) {
        let candidate = directory.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let candidate = directory.join(format!("{name}.exe"));
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

pub async fn run(
    workspace: &Workspace,
    request: ZiionRunRequest,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<ZiionRunResult, String> {
    let tool =
        find(&request.tool).ok_or_else(|| format!("unknown ZIION entry '{}'", request.tool))?;
    if tool.integration != "safe_cli" {
        return Err(format!(
            "'{}' uses {} integration through {}; ziion_run accepts only safe_cli entries",
            tool.name, tool.integration, tool.mcp_integration
        ));
    }
    let adapter = tool
        .adapter
        .as_deref()
        .ok_or_else(|| format!("safe_cli entry '{}' has no adapter", tool.id))?;
    let target = workspace.resolve(&request.path)?;
    if request.contract.is_some() && adapter != "echidna" {
        return Err("contract is supported only by the Echidna adapter".into());
    }
    if request.runs.is_some() && adapter != "echidna" {
        return Err("runs is supported only by the Echidna adapter".into());
    }
    if let Some(contract) = &request.contract {
        if contract.is_empty()
            || contract.len() > 128
            || !contract
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
        {
            return Err("contract must be a 1-128 character Solidity identifier".into());
        }
    }
    if request
        .runs
        .is_some_and(|runs| !(1..=1_000_000).contains(&runs))
    {
        return Err("runs must be between 1 and 1000000".into());
    }

    let invocation = build_invocation(
        workspace,
        adapter,
        &target,
        request.contract.as_deref(),
        request.runs,
    )?;
    if invocation.requires_project_code_execution && !request.execute_project_code {
        return Err(
            "this profile may compile the project and execute build scripts; review the project, use a disposable VM, and set execute_project_code=true to continue"
                .into(),
        );
    }

    let artifact_directory = invocation
        .artifact_directory
        .as_ref()
        .map(|path| workspace.display_path(path));
    let current_dir = invocation.current_dir.clone();
    let program = invocation.program.clone();
    match process::run(
        &invocation.program,
        &invocation.args,
        Some(&invocation.current_dir),
        timeout,
        max_output_bytes,
    )
    .await
    {
        Ok(output) => {
            let execution_state = if output.timed_out {
                "timed_out"
            } else {
                "executed"
            };
            Ok(ZiionRunResult {
                tool_id: tool.id.clone(),
                tool_name: tool.name.clone(),
                adapter: adapter.into(),
                target: workspace.display_path(&target),
                execution_state: execution_state.into(),
                artifact_directory,
                process: Some(output),
                error: None,
                interpretation: "The exit status describes the tool process, not whether code is safe and not whether a PoC passed. Scanner output is untrusted and may contain findings, invariant failures, or setup errors.".into(),
                next_step: "Review raw output and configuration, confirm or dismiss every security-relevant candidate with evidence, and preserve missing/failed tool coverage as a gap.".into(),
            })
        }
        Err(error) => Ok(ZiionRunResult {
            tool_id: tool.id.clone(),
            tool_name: tool.name.clone(),
            adapter: adapter.into(),
            target: workspace.display_path(&target),
            execution_state: "not_executed".into(),
            artifact_directory,
            process: None,
            error: Some(format!("{program} could not be started in {}: {error}", current_dir.display())),
            interpretation: "No scan result was produced. This is not a passing scan or proof of safety.".into(),
            next_step: "Install or repair the ZIION tool, restart the MCP client so its PATH is refreshed, and record the missing coverage until the run succeeds.".into(),
        }),
    }
}

fn build_invocation(
    workspace: &Workspace,
    adapter: &str,
    target: &Path,
    contract: Option<&str>,
    runs: Option<u32>,
) -> Result<Invocation, String> {
    let simple = |program: &str, args: Vec<String>, current_dir: PathBuf| Invocation {
        program: program.into(),
        args,
        current_dir,
        requires_project_code_execution: false,
        artifact_directory: None,
    };
    match adapter {
        "solgraph" => {
            let source = solidity_file(target)?;
            let directory = source
                .parent()
                .ok_or_else(|| "Solidity source has no parent directory".to_string())?
                .to_path_buf();
            Ok(simple(
                "solgraph",
                vec![source.to_string_lossy().into_owned()],
                directory,
            ))
        }
        "echidna" => {
            let source = solidity_file(target)?;
            let directory = source
                .parent()
                .ok_or_else(|| "Solidity source has no parent directory".to_string())?
                .to_path_buf();
            let artifacts = new_artifact_directory(workspace, &directory, "echidna")?;
            let mut args = vec![
                source.to_string_lossy().into_owned(),
                "--test-limit".into(),
                runs.unwrap_or(10_000).to_string(),
                "--corpus-dir".into(),
                artifacts.to_string_lossy().into_owned(),
            ];
            if let Some(contract) = contract {
                args.extend(["--contract".into(), contract.into()]);
            }
            Ok(Invocation {
                artifact_directory: Some(artifacts),
                ..simple("echidna", args, directory)
            })
        }
        "manticore" => {
            let source = solidity_file(target)?;
            let directory = source
                .parent()
                .ok_or_else(|| "Solidity source has no parent directory".to_string())?
                .to_path_buf();
            let artifacts = new_artifact_directory(workspace, &directory, "manticore")?;
            Ok(Invocation {
                artifact_directory: Some(artifacts.clone()),
                ..simple(
                    "manticore",
                    vec![
                        source.to_string_lossy().into_owned(),
                        "--workspace".into(),
                        artifacts.to_string_lossy().into_owned(),
                    ],
                    directory,
                )
            })
        }
        "cargo_audit" => {
            let (directory, lockfile) = project_file(workspace, target, "Cargo.lock")?;
            Ok(simple(
                "cargo",
                vec![
                    "audit".into(),
                    "--file".into(),
                    lockfile.to_string_lossy().into_owned(),
                    "--json".into(),
                ],
                directory,
            ))
        }
        "cargo_deny" => {
            let (directory, manifest) = project_file(workspace, target, "Cargo.toml")?;
            Ok(simple(
                "cargo",
                vec![
                    "deny".into(),
                    "--manifest-path".into(),
                    manifest.to_string_lossy().into_owned(),
                    "--format".into(),
                    "json".into(),
                    "check".into(),
                    "advisories".into(),
                ],
                directory,
            ))
        }
        "cargo_depgraph" => {
            let (directory, manifest) = project_file(workspace, target, "Cargo.toml")?;
            Ok(simple(
                "cargo",
                vec![
                    "depgraph".into(),
                    "--locked".into(),
                    "--manifest-path".into(),
                    manifest.to_string_lossy().into_owned(),
                    "--all-deps".into(),
                ],
                directory,
            ))
        }
        "cargo_geiger" => {
            let (directory, manifest) = project_file(workspace, target, "Cargo.toml")?;
            Ok(simple(
                "cargo",
                vec![
                    "geiger".into(),
                    "--locked".into(),
                    "--manifest-path".into(),
                    manifest.to_string_lossy().into_owned(),
                    "--output-format".into(),
                    "Json".into(),
                ],
                directory,
            ))
        }
        "cargo_outdated" => {
            let (directory, manifest) = project_file(workspace, target, "Cargo.toml")?;
            Ok(simple(
                "cargo",
                vec![
                    "outdated".into(),
                    "--manifest-path".into(),
                    manifest.to_string_lossy().into_owned(),
                    "--format".into(),
                    "json".into(),
                ],
                directory,
            ))
        }
        "cargo_tree" => {
            let (directory, manifest) = project_file(workspace, target, "Cargo.toml")?;
            Ok(simple(
                "cargo",
                vec![
                    "tree".into(),
                    "--locked".into(),
                    "--manifest-path".into(),
                    manifest.to_string_lossy().into_owned(),
                    "--edges".into(),
                    "normal,build".into(),
                    "--prefix".into(),
                    "none".into(),
                ],
                directory,
            ))
        }
        "cargo_fmt" => {
            let (directory, manifest) = project_file(workspace, target, "Cargo.toml")?;
            Ok(simple(
                "cargo",
                vec![
                    "fmt".into(),
                    "--manifest-path".into(),
                    manifest.to_string_lossy().into_owned(),
                    "--all".into(),
                    "--".into(),
                    "--check".into(),
                ],
                directory,
            ))
        }
        "cargo_clippy" => {
            let (directory, manifest) = project_file(workspace, target, "Cargo.toml")?;
            Ok(Invocation {
                requires_project_code_execution: true,
                ..simple(
                    "cargo",
                    vec![
                        "clippy".into(),
                        "--locked".into(),
                        "--manifest-path".into(),
                        manifest.to_string_lossy().into_owned(),
                        "--all-targets".into(),
                        "--".into(),
                        "-D".into(),
                        "warnings".into(),
                    ],
                    directory,
                )
            })
        }
        "gosec" | "go_geiger" | "golangci_lint" | "errcheck" | "staticcheck" | "unconvert" => {
            let (directory, _) = project_file(workspace, target, "go.mod")?;
            let (program, args) = match adapter {
                "gosec" => ("gosec", vec!["-fmt=json".into(), "./...".into()]),
                "go_geiger" => ("go-geiger", vec!["./...".into()]),
                "golangci_lint" => ("golangci-lint", vec!["run".into(), "./...".into()]),
                "errcheck" => ("errcheck", vec!["./...".into()]),
                "staticcheck" => ("staticcheck", vec!["./...".into()]),
                "unconvert" => ("unconvert", vec!["./...".into()]),
                _ => unreachable!(),
            };
            Ok(simple(program, args, directory))
        }
        "nancy" => {
            let (directory, module) = project_file(workspace, target, "go.mod")?;
            Ok(simple(
                "nancy",
                vec![
                    "sleuth".into(),
                    "-p".into(),
                    module.to_string_lossy().into_owned(),
                ],
                directory,
            ))
        }
        _ => Err(format!("unsupported ZIION adapter '{adapter}'")),
    }
}

fn solidity_file(target: &Path) -> Result<PathBuf, String> {
    if !target.is_file() || target.extension().and_then(|value| value.to_str()) != Some("sol") {
        return Err("this adapter requires one local .sol source file".into());
    }
    Ok(target.to_path_buf())
}

fn project_file(
    workspace: &Workspace,
    target: &Path,
    file_name: &str,
) -> Result<(PathBuf, PathBuf), String> {
    if target.is_file() {
        if target.file_name().and_then(|value| value.to_str()) != Some(file_name) {
            return Err(format!("expected a project directory or {file_name}"));
        }
        let directory = target
            .parent()
            .ok_or_else(|| format!("{file_name} has no parent directory"))?
            .to_path_buf();
        return Ok((directory, target.to_path_buf()));
    }
    if !target.is_dir() {
        return Err("project target must be a directory or the named project file".into());
    }
    let candidate = target.join(file_name);
    let resolved = workspace.resolve(&candidate.to_string_lossy())?;
    Ok((target.to_path_buf(), resolved))
}

fn new_artifact_directory(
    workspace: &Workspace,
    project: &Path,
    adapter: &str,
) -> Result<PathBuf, String> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock error: {error}"))?
        .as_nanos();
    let candidate = project
        .join(".furrymcp")
        .join("ziion")
        .join(format!("{adapter}-{}-{nonce}", std::process::id()));
    workspace.create_new_directory(&candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_is_complete_and_unique() {
        let catalog = catalog();
        assert_eq!(catalog.entry_count, 143);
        assert_eq!(catalog.category_count, 14);
        assert_eq!(catalog.tools.len(), 143);
        let mut ids = catalog
            .tools
            .iter()
            .map(|tool| &tool.id)
            .collect::<Vec<_>>();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 143);
        assert!(catalog
            .tools
            .iter()
            .all(|tool| !tool.integration.is_empty()));
        assert_eq!(
            catalog
                .tools
                .iter()
                .filter(|tool| tool.integration == "safe_cli")
                .count(),
            18
        );
    }

    #[test]
    fn inventory_filters_and_tool_identity_work() {
        let result = inventory(Some("gosec"), None, Some("safe_cli"), 200).unwrap();
        assert_eq!(result.total_matches, 1);
        assert_eq!(result.tools[0].id, "go-tools-gosec");
        let (tool, _) = tool_info("GoSec").unwrap();
        assert_eq!(tool.adapter.as_deref(), Some("gosec"));
        assert!(tool_info("not-a-ziion-tool").is_err());
    }

    #[test]
    fn guided_and_external_tools_cannot_use_safe_runner() {
        let root = tempfile::tempdir().unwrap();
        let workspace = Workspace::new(vec![root.path().canonicalize().unwrap()], 1024 * 1024);
        let request = ZiionRunRequest {
            tool: "web-audit-tools-nmap".into(),
            path: ".".into(),
            execute_project_code: false,
            contract: None,
            runs: None,
        };
        let error = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(run(&workspace, request, Duration::from_secs(1), 4096))
            .unwrap_err();
        assert!(error.contains("safe_cli"));
    }
}
