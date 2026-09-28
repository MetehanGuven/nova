//! Lifecycle of the local Python engine process.
//!
//! Nothing here is a generic process runner. It starts ONE known module --
//! `bugbounty_ai.app.desktop_backend` -- with a Python interpreter resolved
//! from a short, explicit list, and it passes no argument that came from the
//! web view. There is no command string, no shell, and no `sh -c`.
//!
//! The launch token lives in this struct and in the request headers built by
//! `loopback`. It is never sent to the web view, never written to a file,
//! never logged and never included in an error returned to the frontend.
//!
//! DEVELOPMENT ONLY. The interpreter and the engine source are located
//! relative to the repository this binary was compiled in. A distributed
//! `Nova.app` on another machine has neither, so `start()` fails cleanly and
//! the UI stays honestly disconnected. Shipping a Python runtime inside the
//! bundle is a separate packaging problem and is not solved here.

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The repository this binary was built from. Present in development; on a
/// machine that only has the bundled app it simply will not exist.
const BUILD_REPO: &str = env!("CARGO_MANIFEST_DIR");

const MODULE: &str = "bugbounty_ai.app.desktop_backend";
const ENGINE_MARKER: &str = "bugbounty_ai/app/desktop_backend.py";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
// Upper bound on the diagnostic tail captured from the engine's stderr.
// The launcher never writes the launch token to stderr (see
// desktop_backend.py), so this tail is safe to show the operator.
const MAX_STDERR_TAIL: usize = 800;

pub struct Backend {
    child: Child,
    pub port: u16,
    token: String,
}

impl Backend {
    /// Borrow the token for the duration of one request. There is no getter
    /// that hands it out, and it is not `Clone`.
    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Close the lifeline, then make sure the child is gone.
    ///
    /// Dropping stdin closes the pipe the launcher reads; that is its normal
    /// shutdown path. `kill` is the backstop for a process that ignores it.
    pub fn shutdown(&mut self) {
        drop(self.child.stdin.take());
        for _ in 0..30 {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                Err(_) => break,
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn repo_root() -> Option<PathBuf> {
    let root = Path::new(BUILD_REPO).parent()?.to_path_buf();
    root.join(ENGINE_MARKER).is_file().then_some(root)
}

/// Resolve an interpreter: an explicit override, then the repository venv,
/// then whatever `python3` the environment provides.
fn python_for(root: &Path) -> PathBuf {
    if let Some(explicit) = std::env::var_os("NOVA_PYTHON") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return path;
        }
    }
    let venv = root.join(".venv/bin/python3");
    if venv.is_file() {
        return venv;
    }
    PathBuf::from("python3")
}

/// An acceptance copy carries its paths in the bundle, not transient launcher
/// environment. GUI automation may reopen a closed app without that environment.
fn acceptance_paths(exe: &Path) -> Result<Option<(PathBuf, PathBuf)>, String> {
    let contents = exe.parent().and_then(Path::parent);
    let Some(contents) = contents else { return Ok(None); };
    let marker = contents.join("Resources/nova-acceptance.json");
    let acceptance = contents.parent().and_then(Path::file_name)
        .is_some_and(|name| name == "NovaAcceptance.app");
    if !acceptance && !marker.exists() { return Ok(None); }
    let fail = || "Acceptance isolation is missing or invalid; engine was not started.".to_string();
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(&marker).map_err(|_| fail())?)
        .map_err(|_| fail())?;
    let root = PathBuf::from(value.get("root").and_then(|v| v.as_str()).ok_or_else(fail)?);
    let canonical = root.canonicalize().map_err(|_| fail())?;
    let temp = std::env::temp_dir().canonicalize().map_err(|_| fail())?;
    let alternative = Path::new("/private/tmp");
    if root != canonical || !(canonical.starts_with(temp) || canonical.starts_with(alternative))
        || !canonical.file_name().is_some_and(|n| n.to_string_lossy().starts_with("nova-acceptance-"))
        || std::fs::read_to_string(canonical.join(".nova-acceptance")).ok().as_deref() != Some("isolated acceptance\n") {
        return Err(fail());
    }
    // Fixed children; a marker cannot select arbitrary databases/control paths.
    for name in ["nova.db", "control"] {
        let child = canonical.join(name);
        if child.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) { return Err(fail()); }
    }
    Ok(Some((canonical.join("nova.db"), canonical.join("control"))))
}

/// Start the engine and complete the handshake, or fail with a message that
/// is safe to show the operator.
pub fn start() -> Result<Backend, String> {
    let root = repo_root().ok_or_else(|| {
        "No local Nova engine was found. This build starts the engine from the \
         repository it was compiled in; a packaged Python runtime is not included yet."
            .to_string()
    })?;

    let isolation = acceptance_paths(&std::env::current_exe().map_err(|_| "Cannot resolve application path")?)?;
    let mut command = Command::new(python_for(&root));
    if let Some((db, control)) = isolation {
        command.env("NOVA_DB_PATH", db).env("NOVA_CONTROL_DIR", control);
    }
    let mut child = command
        .arg("-u")           // unbuffered: the handshake line arrives immediately
        .arg("-m")
        .arg(MODULE)
        .current_dir(&root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // Captured, not discarded: when the engine fails to start (an import
        // error, a permission denial reading the source, a crash) its ONLY
        // account of why is on stderr. Discarding it turned every such failure
        // into the same opaque "unreadable handshake". The token is never
        // written here, so the tail is safe to surface.
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "The Nova engine could not be started.".to_string())?;

    let stdout = match child.stdout.take() {
        Some(pipe) => pipe,
        None => {
            let _ = child.kill();
            return Err("The Nova engine produced no handshake.".into());
        }
    };

    // Drain stderr on its own thread into a bounded, shared buffer, so a
    // diagnostic is available whichever way startup fails.
    let stderr_buf: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    if let Some(err_pipe) = child.stderr.take() {
        let sink = Arc::clone(&stderr_buf);
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = BufReader::new(err_pipe).read_to_string(&mut text);
            if let Ok(mut guard) = sink.lock() {
                *guard = text;
            }
        });
    }

    // Read the single handshake line on a worker thread so a launcher that
    // never speaks cannot hang the desktop app's startup. `read_line` returns
    // Ok(0) at EOF, i.e. an empty String, which is how a crashed engine looks.
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = tx.send(line);
    });

    let line = match rx.recv_timeout(HANDSHAKE_TIMEOUT) {
        Ok(line) => line,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(fail("The Nova engine did not respond in time.",
                            &mut child, &stderr_buf));
        }
    };

    let trimmed = line.trim();
    if trimmed.is_empty() {
        let _ = child.wait();
        // No handshake at all: the engine exited before printing one.
        return Err(fail("The Nova engine exited before it was ready.",
                        &mut child, &stderr_buf));
    }

    let parsed: serde_json::Value = match serde_json::from_str(trimmed) {
        Ok(value) => value,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(fail("The Nova engine sent an unreadable handshake.",
                            &mut child, &stderr_buf));
        }
    };

    let port = parsed.get("port").and_then(|v| v.as_u64());
    let token = parsed.get("token").and_then(|v| v.as_str());
    match (port, token) {
        (Some(port), Some(token)) if port > 0 && port <= u16::MAX as u64 && !token.is_empty() => {
            Ok(Backend { child, port: port as u16, token: token.to_string() })
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            // Deliberately does not echo the handshake: it carries the token.
            Err("The Nova engine sent an incomplete handshake.".into())
        }
    }
}

/// Build a failure message that includes WHY, from the engine's own stderr and
/// its exit status. The stderr tail is bounded and single-lined; the launch
/// token is never written to stderr, so it cannot appear here.
fn fail(headline: &str, child: &mut Child, stderr_buf: &Arc<Mutex<String>>) -> String {
    // Give the stderr-drain thread a moment to flush after the process ended.
    std::thread::sleep(Duration::from_millis(100));
    let code = match child.try_wait() {
        Ok(Some(status)) => status.code().map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string()),
        _ => "running".to_string(),
    };
    let tail = stderr_buf.lock().ok().map(|g| g.clone()).unwrap_or_default();
    let mut compact: String = tail.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.len() > MAX_STDERR_TAIL {
        // Keep the END: a Python traceback names the actual error on its last line.
        compact = compact[compact.len() - MAX_STDERR_TAIL..].to_string();
    }
    if compact.is_empty() {
        format!("{headline} (engine exit: {code})")
    } else {
        format!("{headline} (engine exit: {code}) — {compact}")
    }
}

#[cfg(test)]
mod acceptance_tests {
    use super::*;
    #[test]
    fn reopening_requires_persistent_isolation_and_rejects_symlinks() {
        let root = std::env::temp_dir().join(format!("nova-acceptance-rust-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let exe = root.join("NovaAcceptance.app/Contents/MacOS/nova");
        let resources = root.join("NovaAcceptance.app/Contents/Resources");
        std::fs::create_dir_all(&resources).unwrap();
        assert!(acceptance_paths(&exe).is_err()); // never falls back to ~/.nova
        std::fs::write(resources.join("nova-acceptance.json"), serde_json::json!({"root": root}).to_string()).unwrap();
        assert!(acceptance_paths(&exe).is_err());
        std::fs::write(root.join(".nova-acceptance"), "isolated acceptance\n").unwrap();
        let (db, control) = acceptance_paths(&exe).unwrap().unwrap();
        assert_eq!(db, root.join("nova.db"));
        assert_eq!(control, root.join("control"));
        assert_eq!(acceptance_paths(&exe).unwrap().unwrap(), (db, control));
        #[cfg(unix)] {
            std::os::unix::fs::symlink(root.join("unowned"), root.join("nova.db")).unwrap();
            assert!(acceptance_paths(&exe).is_err());
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
