//! Automatic SSH adoption of UniFi switches via the `set-inform` command.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::process::Command;

/// Overall timeout for executing the remote SSH command.
const SSH_CMD_TIMEOUT: Duration = Duration::from_secs(12);

/// SSH options for compatibility with factory-default UniFi switches on Linux and macOS.
const SSH_COMPAT_OPTS: &[&str] = &[
    "-o",
    "StrictHostKeyChecking=no",
    "-o",
    "UserKnownHostsFile=/dev/null",
    "-o",
    "ConnectTimeout=5",
    "-o",
    "KexAlgorithms=+diffie-hellman-group14-sha1",
    "-o",
    "HostKeyAlgorithms=+ssh-rsa",
];

/// Validates and single-quotes a string for POSIX shells to prevent shell injection.
pub fn shell_quote(value: &str) -> Result<String> {
    if value.is_empty() {
        bail!("empty value is not valid for shell_quote");
    }
    if value.chars().any(|c| c.is_control()) {
        bail!("control characters are not allowed in shell arguments");
    }
    Ok(format!("'{}'", value.replace('\'', "'\\''")))
}

/// Validates an SSH host or username to prevent option injection or disallowed characters.
fn validate_ssh_token(label: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        bail!("{label} is missing");
    }
    if value.starts_with('-')
        || value.contains('@')
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("{label} contains invalid characters");
    }
    Ok(())
}

/// Searches for an executable in the system PATH.
fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Checks whether the path exists and is an executable file.
fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Connects via SSH to a UniFi switch (default `ubnt`/`ubnt`) and sends `set-inform`.
pub async fn send_set_inform(
    ip: &str,
    inform_url: &str,
    user: &str,
    pass: &str,
) -> Result<String> {
    let ip = ip.trim();
    let inform_url = inform_url.trim();
    if ip.is_empty() || inform_url.is_empty() {
        bail!("ip or inform_url is missing");
    }
    let user = if user.trim().is_empty() {
        "ubnt"
    } else {
        user.trim()
    };
    let pass = if pass.is_empty() { "ubnt" } else { pass };

    validate_ssh_token("ip", ip)?;
    validate_ssh_token("SSH user", user)?;

    let quoted_url = shell_quote(inform_url).context("invalid inform_url")?;
    let remote_cmd = format!("mca-cli-op set-inform {quoted_url} || set-inform {quoted_url}");
    let target = format!("{user}@{ip}");

    let ssh_bin = find_in_path("ssh")
        .ok_or_else(|| anyhow!("ssh client not found in system PATH"))?;

    if let Some(sshpass_bin) = find_in_path("sshpass") {
        let mut cmd = Command::new(sshpass_bin);
        cmd.arg("-p")
            .arg(pass)
            .arg(&ssh_bin)
            .args(SSH_COMPAT_OPTS)
            .arg(&target)
            .arg(&remote_cmd);
        let (ok, output) = run_command_with_timeout(cmd, &target).await?;
        if ok {
            return Ok(output);
        }
        bail!("SSH adoption of {target} failed: {output}");
    }

    // Fallback without sshpass: try non-interactive key auth, otherwise guide the user
    let mut cmd = Command::new(&ssh_bin);
    cmd.args(SSH_COMPAT_OPTS)
        .args(["-o", "BatchMode=yes"])
        .arg(&target)
        .arg(&remote_cmd);
    let (ok, output) = run_command_with_timeout(cmd, &target).await?;
    if ok {
        return Ok(output);
    }

    bail!(
        "sshpass not found in PATH and passwordless SSH authentication failed on {target}. \
         Install sshpass (Linux: `sudo apt install sshpass`, macOS: `brew install hudochenkov/sshpass/sshpass`) \
         or run manually: ssh {target} \"{remote_cmd}\" (details: {output})"
    );
}

/// Runs an async command with a timeout and collects combined stdout/stderr.
async fn run_command_with_timeout(mut cmd: Command, target: &str) -> Result<(bool, String)> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn SSH process to {target}"))?;

    let output = tokio::time::timeout(SSH_CMD_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| anyhow!("SSH connection to {target} timed out"))?
        .with_context(|| format!("failed to read SSH output from {target}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = match (stdout.trim(), stderr.trim()) {
        ("", "") => String::new(),
        (out, "") => out.to_string(),
        ("", err) => err.to_string(),
        (out, err) => format!("{out}\n{err}"),
    };

    Ok((output.status.success(), combined))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quote_protects_metacharacters_and_quotes() {
        assert_eq!(
            shell_quote("http://192.168.1.10:8080/inform").unwrap(),
            "'http://192.168.1.10:8080/inform'"
        );
        assert_eq!(
            shell_quote("http://host/a'b").unwrap(),
            "'http://host/a'\\''b'"
        );
        assert_eq!(
            shell_quote("http://host/$(id);rm -rf /").unwrap(),
            "'http://host/$(id);rm -rf /'"
        );
    }

    #[test]
    fn shell_quote_rejects_empty_and_control_inputs() {
        assert!(shell_quote("").is_err());
        assert!(shell_quote("http://10.0.0.1/inform\nid").is_err());
        assert!(shell_quote("http://10.0.0.1/\0inform").is_err());
    }

    #[test]
    fn validate_ssh_token_blocks_injections() {
        assert!(validate_ssh_token("ip", "192.168.1.20").is_ok());
        assert!(validate_ssh_token("ip", "fe80::1").is_ok());
        assert!(validate_ssh_token("ip", "-oProxyCommand=id").is_err());
        assert!(validate_ssh_token("ip", "192.168.1.20 extra").is_err());
        assert!(validate_ssh_token("SSH user", "ubnt@evil").is_err());
    }

    #[tokio::test]
    async fn send_set_inform_rejects_missing_or_invalid_params() {
        assert!(send_set_inform("", "http://10.0.0.1:8080/inform", "", "").await.is_err());
        assert!(send_set_inform("192.168.1.20", "", "", "").await.is_err());
        assert!(
            send_set_inform("-oProxyCommand=id", "http://10.0.0.1:8080/inform", "ubnt", "ubnt")
                .await
                .is_err()
        );
    }
}
