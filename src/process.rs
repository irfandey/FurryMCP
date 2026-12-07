use std::{
    path::Path,
    process::Stdio,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use serde::Serialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
};

#[derive(Debug, Serialize)]
pub struct ProcessOutput {
    pub program: String,
    pub args: Vec<String>,
    pub success: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u128,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct ToolStatus {
    pub name: &'static str,
    pub available: bool,
    pub version: Option<String>,
    pub detail: Option<String>,
}

pub async fn run(
    program: &str,
    args: &[String],
    current_dir: Option<&Path>,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<ProcessOutput, String> {
    let started = Instant::now();
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(directory) = current_dir {
        command.current_dir(directory);
    }

    let mut child = command.spawn().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            format!("required executable '{program}' was not found in PATH")
        } else {
            format!("failed to start '{program}': {error}")
        }
    })?;
    let stdout = child
        .stdout
        .take()
        .ok_or("failed to capture child stdout")?;
    let stderr = child
        .stderr
        .take()
        .ok_or("failed to capture child stderr")?;
    let consumed = Arc::new(AtomicUsize::new(0));
    let stdout_task = tokio::spawn(read_capped(stdout, max_output_bytes, Arc::clone(&consumed)));
    let stderr_task = tokio::spawn(read_capped(stderr, max_output_bytes, Arc::clone(&consumed)));

    let (status, timed_out) = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(status) => (
            Some(status.map_err(|error| format!("failed waiting for {program}: {error}"))?),
            false,
        ),
        Err(_) => {
            child
                .kill()
                .await
                .map_err(|error| format!("failed to kill timed-out {program}: {error}"))?;
            (None, true)
        }
    };

    let stdout = stdout_task
        .await
        .map_err(|error| format!("stdout reader failed: {error}"))?
        .map_err(|error| format!("stdout read failed: {error}"))?;
    let stderr = stderr_task
        .await
        .map_err(|error| format!("stderr reader failed: {error}"))?
        .map_err(|error| format!("stderr read failed: {error}"))?;

    Ok(ProcessOutput {
        program: program.into(),
        args: args.to_vec(),
        success: !timed_out && status.is_some_and(|status| status.success()),
        exit_code: status.and_then(|status| status.code()),
        timed_out,
        duration_ms: started.elapsed().as_millis(),
        stdout: String::from_utf8_lossy(&stdout.bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr.bytes).into_owned(),
        stdout_truncated: stdout.truncated,
        stderr_truncated: stderr.truncated,
    })
}

pub async fn toolchain_status(max_output_bytes: usize) -> Vec<ToolStatus> {
    let mut tools = Vec::new();
    for name in [
        "slither",
        "aderyn",
        "myth",
        "forge",
        "cast",
        "anvil",
        "solc",
        "vyper",
        "echidna",
        "medusa",
        "halmos",
        "cargo",
        "anchor",
        "solana-test-validator",
        "sui",
        "aptos",
        "node",
    ] {
        let args = vec!["--version".to_string()];
        match run(
            name,
            &args,
            None,
            Duration::from_secs(8),
            max_output_bytes.min(64 * 1024),
        )
        .await
        {
            Ok(output) => {
                let version = if output.stdout.trim().is_empty() {
                    output
                        .stderr
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_string()
                } else {
                    output
                        .stdout
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_string()
                };
                tools.push(ToolStatus {
                    name,
                    available: output.success,
                    version: Some(version),
                    detail: output.timed_out.then(|| "version check timed out".into()),
                });
            }
            Err(error) => tools.push(ToolStatus {
                name,
                available: false,
                version: None,
                detail: Some(error),
            }),
        }
    }
    tools
}

struct Captured {
    bytes: Vec<u8>,
    truncated: bool,
}

async fn read_capped<R>(
    mut reader: R,
    limit: usize,
    consumed: Arc<AtomicUsize>,
) -> std::io::Result<Captured>
where
    R: AsyncRead + Unpin,
{
    let mut captured = Vec::new();
    let mut truncated = false;
    let mut buffer = [0_u8; 8192];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        let previous = consumed.fetch_add(count, Ordering::Relaxed);
        let remaining = limit.saturating_sub(previous);
        let retained = remaining.min(count);
        captured.extend_from_slice(&buffer[..retained]);
        truncated |= retained < count;
    }
    Ok(Captured {
        bytes: captured,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn captures_version_output() {
        let output = run(
            "rustc",
            &["--version".into()],
            None,
            Duration::from_secs(10),
            4096,
        )
        .await
        .unwrap();
        assert!(output.success);
        assert!(output.stdout.contains("rustc"));
    }
}
