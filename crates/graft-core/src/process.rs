//! Bounded subprocess execution with concurrent pipe draining.
//!
//! Shared by the Data Plane (`git`) and Control Plane (`gh api`) runners so
//! every external command obeys the same deadline, output-drain, and
//! process-group termination behavior.

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// Upper bound preventing `Instant::now() + timeout` overflow on extreme env values.
pub const MAX_TIMEOUT_SECS: u64 = 86_400;

/// Parse a positive timeout-seconds environment value, clamping to `max_secs`.
#[must_use]
pub fn parse_timeout_secs(raw: Option<&str>, default_secs: u64, max_secs: u64) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&s| s > 0)
        .map_or(default_secs, |s| s.min(max_secs))
}

fn terminate_child(child: &mut Child) {
    #[cfg(unix)]
    {
        let pgid = child.id();
        if pgid > 0 {
            let kill_bin = if std::path::Path::new("/usr/bin/kill").exists() {
                "/usr/bin/kill"
            } else {
                "/bin/kill"
            };
            let _ = Command::new(kill_bin)
                .args(["-KILL", "--", &format!("-{pgid}")])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
) -> Option<Receiver<std::io::Result<Vec<u8>>>> {
    let mut pipe = pipe?;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let res = pipe.read_to_end(&mut buf).map(|_| buf);
        let _ = tx.send(res);
    });
    Some(rx)
}

fn recv_pipe_by_deadline(
    rx: Option<Receiver<std::io::Result<Vec<u8>>>>,
    deadline: Instant,
    child: &mut Child,
    program: &str,
    label: &str,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let Some(rx) = rx else {
        return Ok(Vec::new());
    };
    let wait_for = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(wait_for) {
        Ok(Ok(buf)) => Ok(buf),
        Ok(Err(e)) => {
            terminate_child(child);
            Err(format!("{program} {label} read failed: {e}"))
        }
        Err(RecvTimeoutError::Timeout) => {
            terminate_child(child);
            Err(format!(
                "{program} timeout: timed out after {timeout:?} waiting for {label} pipe"
            ))
        }
        Err(RecvTimeoutError::Disconnected) => {
            terminate_child(child);
            Err(format!("{program} {label} reader panicked"))
        }
    }
}

/// Run a command with an optional stdin payload, concurrently draining stdin,
/// stdout and stderr via detached threads so large pipe payloads never deadlock
/// and surviving grandchildren cannot hang timeout returns.
pub fn run_command_with_timeout(
    mut cmd: Command,
    stdin: Option<&[u8]>,
    timeout: Duration,
    program: &str,
) -> Result<std::process::Output, String> {
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(MAX_TIMEOUT_SECS));
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {program}: {e}"))?;

    if let Some((data, mut sin)) = stdin.zip(child.stdin.take()) {
        let owned = data.to_vec();
        std::thread::spawn(move || {
            let _ = sin.write_all(&owned);
        });
    }
    let stdout_rx = spawn_pipe_reader(child.stdout.take());
    let stderr_rx = spawn_pipe_reader(child.stderr.take());

    // Drain pipes before reaping the leader so the kernel keeps `pgid == child.id()`
    // reserved until any timeout-triggered process-group kill has completed.
    let stdout =
        recv_pipe_by_deadline(stdout_rx, deadline, &mut child, program, "stdout", timeout)?;
    let stderr =
        recv_pipe_by_deadline(stderr_rx, deadline, &mut child, program, "stderr", timeout)?;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    terminate_child(&mut child);
                    return Err(format!(
                        "{program} timeout: command timed out after {timeout:?}"
                    ));
                }
                std::thread::sleep((deadline - now).min(Duration::from_millis(10)));
            }
            Err(e) => {
                terminate_child(&mut child);
                return Err(format!("{program} wait failed: {e}"));
            }
        }
    };
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}
