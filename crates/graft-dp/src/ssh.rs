//! SSH Git transport for `graftd ssh-serve` / OpenSSH `ForceCommand` (#10).
//!
//! The closed [`SshGitService`] ADT and [`parse_ssh_command`] parser accept
//! exactly the standard OpenSSH Git client invocations and fail closed on
//! anything else (unknown commands, extra arguments, shell metacharacters,
//! `..` traversal, invalid owner/repo segments). The parsed command is then
//! authorized through the same CP `AuthorizeGit` verdict as Smart HTTP and
//! executed with inherited stdio for zero-copy streaming.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::{Command, Stdio};

use graft_core::model::valid_segment;

use crate::gitexec;

/// Closed set of Git SSH services. Empty struct variants keep the ADT closed
/// and match the repository's `Variant {}` convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshGitService {
    UploadPack {},
    ReceivePack {},
    UploadArchive {},
}

impl SshGitService {
    /// Parse either the `git-<svc>` token or the bare `<svc>` subcommand.
    pub fn from_wire(word: &str) -> Option<Self> {
        match word {
            "git-upload-pack" | "upload-pack" => Some(Self::UploadPack {}),
            "git-receive-pack" | "receive-pack" => Some(Self::ReceivePack {}),
            "git-upload-archive" | "upload-archive" => Some(Self::UploadArchive {}),
            _ => None,
        }
    }

    /// Git subcommand appended after the shared `-c` config prefix.
    #[must_use]
    pub fn subcommand(self) -> &'static str {
        match self {
            Self::UploadPack {} => "upload-pack",
            Self::ReceivePack {} => "receive-pack",
            Self::UploadArchive {} => "upload-archive",
        }
    }

    /// Canonical CP/Smart-HTTP service wire name used for `AuthorizeGit`.
    #[must_use]
    pub fn wire_service(self) -> &'static str {
        match self {
            Self::UploadPack {} => "git-upload-pack",
            Self::ReceivePack {} => "git-receive-pack",
            Self::UploadArchive {} => "git-upload-archive",
        }
    }
}

/// Virtual ref view, identical in semantics to Smart HTTP's `/all/` view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitView {
    Default {},
    All {},
}

impl Default for GitView {
    fn default() -> Self {
        Self::Default {}
    }
}

impl GitView {
    #[must_use]
    pub fn is_all(self) -> bool {
        matches!(self, Self::All {})
    }
}

/// A validated SSH Git invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCommand {
    pub service: SshGitService,
    pub owner: String,
    pub repo: String,
    pub view: GitView,
}

/// Split a command line into tokens, honouring single/double quotes.
///
/// Quotes are grouping only and are removed from the resulting tokens; an
/// unterminated quote is an error.
fn tokenize(raw: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut active = false;
    for c in raw.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    active = true;
                }
                c if c.is_whitespace() => {
                    if active {
                        tokens.push(std::mem::take(&mut cur));
                        active = false;
                    }
                }
                _ => {
                    cur.push(c);
                    active = true;
                }
            },
        }
    }
    if quote.is_some() {
        return Err("unterminated quote in SSH command".to_string());
    }
    if active {
        tokens.push(cur);
    }
    Ok(tokens)
}

/// Parse and strictly validate an `SSH_ORIGINAL_COMMAND` value.
pub fn parse_ssh_command(raw: &str) -> Result<SshCommand, String> {
    if raw.trim().is_empty() {
        return Err("empty SSH_ORIGINAL_COMMAND".to_string());
    }
    // Strict character allowlist. Every legitimate client invocation uses only
    // ASCII alphanumerics, whitespace, `/ . _ -` and quote characters; this
    // rejects `;`, `|`, `&`, `$`, backticks, newlines and every other shell
    // metacharacter before tokenisation.
    for c in raw.chars() {
        let allowed =
            c.is_ascii_alphanumeric() || matches!(c, ' ' | '/' | '.' | '-' | '_' | '\'' | '"');
        if !allowed {
            return Err(format!("forbidden character {c:?} in SSH command"));
        }
    }
    let tokens = tokenize(raw)?;
    let (service, path) = if tokens.len() == 2 && tokens[0].starts_with("git-") {
        let service = SshGitService::from_wire(&tokens[0])
            .ok_or_else(|| format!("unknown SSH command: {}", tokens[0]))?;
        (service, tokens[1].clone())
    } else if tokens.len() == 3 && tokens[0] == "git" {
        let service = SshGitService::from_wire(&tokens[1])
            .ok_or_else(|| format!("unknown git subcommand: {}", tokens[1]))?;
        (service, tokens[2].clone())
    } else {
        return Err("unsupported SSH command shape".to_string());
    };
    let (view, owner, repo) = parse_repo_path(&path)?;
    Ok(SshCommand {
        service,
        owner,
        repo,
        view,
    })
}

/// Parse `[ /all/ ]<owner>/<repo>[.git]` into a view + validated segments.
fn parse_repo_path(raw: &str) -> Result<(GitView, String, String), String> {
    let mut segs: Vec<&str> = raw.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return Err("empty repository path".to_string());
    }
    let mut view = GitView::Default {};
    if segs.first().copied() == Some("all") {
        view = GitView::All {};
        segs.remove(0);
    }
    if segs.len() != 2 {
        return Err(format!("expected owner/repo path, got {raw:?}"));
    }
    let owner = segs[0];
    let mut repo = segs[1].to_string();
    if let Some(stripped) = repo.strip_suffix(".git") {
        repo = stripped.to_string();
    }
    if owner == "." || owner == ".." || repo == "." || repo == ".." {
        return Err("repository path traversal is forbidden".to_string());
    }
    if !valid_segment(owner) || !valid_segment(&repo) {
        return Err(format!("invalid owner/repo segment in {raw:?}"));
    }
    Ok((view, owner.to_string(), repo))
}

/// Execute the validated Git service against the local bare repository with
/// stdin/stdout/stderr inherited so SSH streaming is immediate and zero-copy.
///
/// The hideRefs/view and bundle `-c` pairs come from the shared
/// [`gitexec::service_config_args`] builder; `hook_env` carries the canonical
/// `GRAFT_HOOK_*` callback assignments from the shared env builder.
pub fn run_service_inherited(
    command: &SshCommand,
    git_dir: &Path,
    hide_ref_prefixes: &[String],
    bundle_uri: &str,
    hook_env: &[(String, String)],
) -> Result<i32, String> {
    if !git_dir.join("HEAD").exists() {
        return Err(format!("bare repository not found: {}", git_dir.display()));
    }
    let subcmd = command.service.subcommand();
    let mut buffered_stdin: Option<Vec<u8>> = None;
    if matches!(command.service, SshGitService::UploadArchive {}) {
        // Always bound the pkt-line request read (1 MiB cap) regardless of
        // view; the `/all/` view only skips hidden-ref filtering, never the
        // request-size limit.
        let request = read_archive_request_from_stdin()?;
        if !command.view.is_all()
            && let Some(reason) =
                gitexec::upload_archive_hidden_ref_in(git_dir, &request, hide_ref_prefixes)
        {
            use std::io::Write;
            let line = format!("ERR {reason}\n");
            let pkt = format!("{:04x}{line}", line.len() + 4);
            let mut out = std::io::stdout();
            let _ = out.write_all(pkt.as_bytes());
            let _ = out.flush();
            return Ok(1);
        }
        buffered_stdin = Some(request);
    }
    let mut args =
        gitexec::service_config_args(subcmd, hide_ref_prefixes, command.view.is_all(), bundle_uri);
    args.push(subcmd.to_string());
    args.push(git_dir.display().to_string());

    let mut cmd = Command::new("git");
    cmd.args(&args);
    cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("LC_ALL", "C");
    for (k, v) in hook_env {
        cmd.env(k, v);
    }
    if let Some(request) = buffered_stdin {
        use std::io::Write;
        cmd.stdin(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn git {subcmd}: {e}"))?;
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(&request);
        }
        let status = child
            .wait()
            .map_err(|e| format!("failed to wait for git {subcmd}: {e}"))?;
        return Ok(status.code().unwrap_or(1));
    }
    cmd.stdin(Stdio::inherit());
    let status = cmd
        .status()
        .map_err(|e| format!("failed to spawn git {subcmd}: {e}"))?;
    Ok(status.code().unwrap_or(1))
}

/// Read the pkt-line framed `git-upload-archive` request from stdin, bounded
/// to 1 MiB so a malicious peer cannot force unbounded buffering.
fn read_archive_request_from_stdin() -> Result<Vec<u8>, String> {
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    read_archive_request_from(&mut lock)
}

/// Bounded pkt-line `git-upload-archive` request reader shared by stdin and
/// unit tests.
fn read_archive_request_from<R: std::io::Read>(src: &mut R) -> Result<Vec<u8>, String> {
    const MAX_ARCHIVE_REQUEST_BYTES: usize = gitexec::MAX_ARCHIVE_REQUEST_BYTES;
    let mut out = Vec::new();
    loop {
        let mut hdr = [0u8; 4];
        src.read_exact(&mut hdr)
            .map_err(|e| format!("read archive request header: {e}"))?;
        let len_str =
            std::str::from_utf8(&hdr).map_err(|e| format!("invalid archive pkt-line: {e}"))?;
        let len = usize::from_str_radix(len_str, 16)
            .map_err(|e| format!("invalid archive pkt-line length: {e}"))?;
        out.extend_from_slice(&hdr);
        if len == 0 {
            return Ok(out);
        }
        if len < 4 || out.len().saturating_add(len - 4) > MAX_ARCHIVE_REQUEST_BYTES {
            return Err("archive request too large or malformed".to_string());
        }
        let mut payload = vec![0u8; len - 4];
        src.read_exact(&mut payload)
            .map_err(|e| format!("read archive request payload: {e}"))?;
        out.extend_from_slice(&payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_standard_client_invocations() {
        let cases = [
            (
                "git-upload-pack 'owner/repo.git'",
                SshGitService::UploadPack {},
            ),
            (
                "git upload-pack 'owner/repo.git'",
                SshGitService::UploadPack {},
            ),
            (
                "git-receive-pack '/owner/repo.git'",
                SshGitService::ReceivePack {},
            ),
            (
                "git receive-pack '/all/owner/repo.git'",
                SshGitService::ReceivePack {},
            ),
            (
                "git-upload-archive 'owner/repo.git'",
                SshGitService::UploadArchive {},
            ),
            (
                "git upload-archive '/all/owner/repo'",
                SshGitService::UploadArchive {},
            ),
            (
                "git-upload-pack owner/repo.git",
                SshGitService::UploadPack {},
            ),
            (
                "git-upload-pack \"owner/repo.git\"",
                SshGitService::UploadPack {},
            ),
        ];
        for (raw, service) in cases {
            let cmd = parse_ssh_command(raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
            assert_eq!(cmd.service, service, "raw={raw}");
        }
        let all = parse_ssh_command("git-upload-pack '/all/owner/repo.git'").unwrap();
        assert_eq!(all.view, GitView::All {});
        assert_eq!(all.owner, "owner");
        assert_eq!(all.repo, "repo");
        let def = parse_ssh_command("git-upload-pack 'owner/repo'").unwrap();
        assert_eq!(def.view, GitView::Default {});
    }

    #[test]
    fn rejects_metacharacters_traversal_and_extra_args() {
        let bad = [
            "rm -rf /",
            "git-upload-pack '../etc'",
            "git-upload-pack 'owner/repo.git; rm -rf /'",
            "git-upload-pack 'owner/repo.git' | cat",
            "git-upload-pack 'owner/repo.git' && id",
            "git-upload-pack 'owner/repo.git' $(id)",
            "git-upload-pack `id`",
            "git-upload-pack 'owner/repo.git'\nid",
            "git-upload-pack owner/repo.git --strict",
            "git-upload-pack",
            "git frobnicate 'owner/repo.git'",
            "git-upload-pack 'owner/repo.git' extra",
            "git-upload-pack 'owner/../repo.git'",
        ];
        for raw in bad {
            assert!(parse_ssh_command(raw).is_err(), "should reject: {raw:?}");
        }
    }

    #[test]
    fn boundary_segments_are_validated_by_core_helper() {
        // The parser only validates segments; the boundary overlap proof lives
        // in graft_core::model::path_prefix_overlaps. Here we ensure dot
        // segments and malformed paths fail closed.
        assert!(parse_ssh_command("git-upload-pack 'a/b/../c.git'").is_err());
        assert!(parse_ssh_command("git-upload-pack 'a//b.git'").is_ok());
        assert!(parse_ssh_command("git-upload-pack '/a/b.git/'").is_ok());
    }

    fn pkt_line(payload: &[u8]) -> Vec<u8> {
        let len = payload.len() + 4;
        let mut out = format!("{len:04x}").into_bytes();
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn archive_request_reader_enforces_one_mib_cap() {
        // Well-formed request parses and preserves pkt-lines.
        let mut ok = pkt_line(b"argument main\n");
        ok.extend_from_slice(b"0000");
        assert_eq!(
            read_archive_request_from(&mut ok.as_slice()).unwrap(),
            ok.as_slice()
        );

        // Truncated/invalid pkt-lines fail closed.
        assert!(read_archive_request_from(&mut b"0010".as_slice()).is_err());
        assert!(read_archive_request_from(&mut b"0003".as_slice()).is_err());

        // A single 64 KiB pkt-line repeated past 1 MiB must be rejected by the
        // byte cap even before a flush packet arrives.
        let mut oversize = Vec::new();
        let payload = vec![b'a'; 65531]; // 4-byte header + payload = 65535 (ffff)
        let line = pkt_line(&payload);
        for _ in 0..17 {
            // 16 lines = 1,048,560 bytes (< 1 MiB); the 17th crosses the cap.
            oversize.extend_from_slice(&line);
        }
        let err = read_archive_request_from(&mut oversize.as_slice())
            .expect_err("archive request exceeding 1 MiB must be rejected");
        assert!(
            err.contains("too large") || err.contains("malformed"),
            "{err}"
        );
    }
}
