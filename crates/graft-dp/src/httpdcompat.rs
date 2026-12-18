//! `graftd httpd-compat`: Apache-compatible CLI (`-v`, `-d`, `-c "Listen ..."`,
//! `-k start|stop`, `-DSSL|-DPROXY|-DDAV`, `--daemon`) backed by the pure-Rust
//! Smart/Dumb Git HTTP + WebDAV engine.
//!
//! This is the library entry point used by the single `graftd` daemon binary.
//! It preserves byte-for-byte compatibility with the upstream Git v2.52.0
//! `t/lib-httpd.sh` conformance suites.

mod cgi;
mod dav;
mod dispatch;
mod h2;
mod hpack;
mod huffman_table;
mod server;
pub(crate) mod smart;
mod state;
mod staticfile;

use std::collections::BTreeSet;
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use graft_core::tls;

use state::{CompatFeature, State};

/// Foreground starter vs. detached `--daemon` child.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RunMode {
    #[default]
    Foreground,
    Daemon,
}

/// Parsed Apache-compatible command line. No Cartesian product of booleans:
/// the `-D...` toggles live in a closed feature set.
#[derive(Debug)]
pub struct Config {
    pub root_dir: String,
    pub listen_addr: String,
    pub action: String,
    pub run_mode: RunMode,
    pub features: BTreeSet<CompatFeature>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            root_dir: String::new(),
            listen_addr: String::new(),
            action: String::new(),
            run_mode: RunMode::Foreground,
            features: BTreeSet::new(),
        }
    }
}

/// Parse the argument vector. `-v`/`-V` are handled as an early return code.
fn parse_args(args: &[String]) -> Result<Config, i32> {
    let mut cfg = Config::default();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-v" | "-V" => {
                println!("Server version: Apache/2.4.99 (Graft)");
                return Err(0);
            }
            "-d" if i + 1 < args.len() => {
                i += 1;
                cfg.root_dir = args[i].clone();
            }
            "-f" if i + 1 < args.len() => {
                i += 1; // config file accepted and ignored
            }
            "-c" if i + 1 < args.len() => {
                i += 1;
                let val = args[i].trim();
                if let Some(rest) = val.strip_prefix("Listen ") {
                    cfg.listen_addr = rest.trim().to_string();
                } else if let Some(rest) = val.strip_prefix("Listen\t") {
                    cfg.listen_addr = rest.trim().to_string();
                }
            }
            "-k" if i + 1 < args.len() => {
                i += 1;
                cfg.action = args[i].clone();
            }
            "-DSSL" => {
                cfg.features.insert(CompatFeature::Ssl);
            }
            "-DHTTP2" => {
                cfg.features.insert(CompatFeature::Http2);
            }
            "-DPROXY" => {
                cfg.features.insert(CompatFeature::Proxy);
            }
            "-DDAV" => {
                cfg.features.insert(CompatFeature::Dav);
            }
            "--daemon" => cfg.run_mode = RunMode::Daemon,
            _ => {}
        }
        i += 1;
    }
    Ok(cfg)
}

/// Entry point for `graftd httpd-compat ...`. Accepts either the raw
/// Apache-style flags or a leading `httpd-compat` subcommand token.
pub fn run_cli(args: &[String]) -> i32 {
    let args: Vec<String> = match args.first().map(String::as_str) {
        Some("httpd-compat") => args[1..].to_vec(),
        _ => args.to_vec(),
    };
    let cfg = match parse_args(&args) {
        Ok(c) => c,
        Err(code) => return code,
    };

    if cfg.root_dir.is_empty() {
        eprintln!("graftd httpd-compat: missing -d <root>");
        return 2;
    }
    let root = PathBuf::from(&cfg.root_dir);
    let pid_file = root.join("httpd.pid");

    match cfg.action.as_str() {
        "stop" => stop_daemon(&pid_file),
        "start" => {
            if cfg.run_mode == RunMode::Foreground {
                spawn_compat_daemon(&cfg)
            } else {
                serve_compat_daemon(&cfg, &pid_file)
            }
        }
        other => {
            eprintln!("graftd httpd-compat: unsupported action {other:?}");
            2
        }
    }
}

fn stop_daemon(pid_file: &Path) -> i32 {
    let Ok(raw) = std::fs::read_to_string(pid_file) else {
        return 0;
    };
    let Ok(pid) = raw.trim().parse::<i32>() else {
        return 0;
    };
    if pid <= 0 {
        return 0;
    }
    // Deliver SIGTERM via the system kill binary (no unsafe/libc dependency).
    let _ = Command::new("/usr/bin/kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status();

    let deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < deadline {
        if !pid_alive(pid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = std::fs::remove_file(pid_file);
    0
}

fn pid_alive(pid: i32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

fn spawn_compat_daemon(cfg: &Config) -> i32 {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    let mut daemon_args: Vec<String> = vec![
        "httpd-compat".to_string(),
        "--daemon".to_string(),
        "-d".to_string(),
        cfg.root_dir.clone(),
        "-c".to_string(),
        format!("Listen {}", cfg.listen_addr),
        "-k".to_string(),
        "start".to_string(),
    ];
    if cfg.features.contains(&CompatFeature::Ssl) {
        daemon_args.push("-DSSL".to_string());
    }
    if cfg.features.contains(&CompatFeature::Http2) {
        daemon_args.push("-DHTTP2".to_string());
    }
    if cfg.features.contains(&CompatFeature::Proxy) {
        daemon_args.push("-DPROXY".to_string());
    }
    if cfg.features.contains(&CompatFeature::Dav) {
        daemon_args.push("-DDAV".to_string());
    }

    let err_log_path = PathBuf::from(&cfg.root_dir).join("error.log");
    let err_log = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&err_log_path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("failed to open error.log: {e}");
            return 1;
        }
    };
    let err_log2 = err_log.try_clone().ok();

    let mut cmd = Command::new(exe);
    cmd.args(&daemon_args);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::from(err_log));
    if let Some(e2) = err_log2 {
        cmd.stderr(Stdio::from(e2));
    } else {
        cmd.stderr(Stdio::null());
    }
    // Detach into a new process group so the daemon survives the starter.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to start graftd httpd-compat: {e}");
            return 1;
        }
    };
    // Drop the child handle without killing it; it is a detached daemon.
    drop(child);

    let deadline = Instant::now() + Duration::from_secs(5);
    let addr = cfg.listen_addr.clone();
    while Instant::now() < deadline {
        if let Ok(sa) = addr.parse::<std::net::SocketAddr>() {
            if TcpStream::connect_timeout(&sa, Duration::from_millis(100)).is_ok() {
                return 0;
            }
        } else if let Ok(mut it) = addr.to_socket_addrs()
            && let Some(sa) = it.next()
            && TcpStream::connect_timeout(&sa, Duration::from_millis(100)).is_ok()
        {
            return 0;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    eprintln!("graftd httpd-compat timed out waiting for {addr}");
    1
}

fn serve_compat_daemon(cfg: &Config, pid_file: &Path) -> i32 {
    let addr = if cfg.listen_addr.is_empty() {
        "127.0.0.1:8080".to_string()
    } else {
        cfg.listen_addr.clone()
    };
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("listen failed: {e}");
            return 1;
        }
    };
    let _ = listener.set_nonblocking(false);

    if let Err(e) = std::fs::write(pid_file, format!("{}\n", std::process::id())) {
        eprintln!("failed to write pidfile: {e}");
    }

    let root = PathBuf::from(&cfg.root_dir);
    let state = Arc::new(State::new(root.clone(), cfg.features.clone()));

    let tls_config = if cfg.features.contains(&CompatFeature::Ssl) {
        // Upstream lib-httpd writes a combined PEM (cert + key) to
        // `$HTTPD_ROOT_PATH/httpd.pem`; the same file is valid for both slots.
        let pem = root.join("httpd.pem");
        let alpn: Vec<&[u8]> = if cfg.features.contains(&CompatFeature::Http2) {
            vec![b"h2".as_slice(), b"http/1.1".as_slice()]
        } else {
            vec![b"http/1.1".as_slice()]
        };
        match tls::load_server_config(&pem, &pem, &alpn) {
            Ok(cfg_tls) => {
                eprintln!(
                    "graftd httpd-compat: native TLS enabled (ALPN {}) from {}",
                    alpn.iter()
                        .map(|p| String::from_utf8_lossy(p).into_owned())
                        .collect::<Vec<_>>()
                        .join(","),
                    pem.display()
                );
                Some(cfg_tls)
            }
            Err(e) => {
                eprintln!("graftd httpd-compat: TLS requested but config failed: {e}");
                return 1;
            }
        }
    } else {
        None
    };

    if let Err(e) = server::serve(listener, state, tls_config) {
        eprintln!("serve error: {e}");
        return 1;
    }
    0
}
