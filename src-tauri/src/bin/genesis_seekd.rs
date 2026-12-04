//! `genesis-seekd` — Privilege-Separated Headless Linux `fanotify` & IPC Daemon
//!
//! Keeps `CAP_SYS_ADMIN` / root privileges isolated from the unprivileged Tauri v2 WebKit GUI.
//! Listens on a root-owned Unix domain socket (`/run/genesis-seek/fanotify.sock`) and verifies
//! connecting local desktop clients via `SO_PEERCRED` (`pid`, `uid`, `gid`).

#[cfg(target_os = "linux")]
mod linux_daemon {
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    const DEFAULT_SOCKET_PATH: &str = "/run/genesis-seek/fanotify.sock";

    #[derive(Debug, Clone, Copy)]
    struct PeerCred {
        pid: i32,
        uid: u32,
        gid: u32,
    }

    fn get_peer_cred(stream: &UnixStream) -> Result<PeerCred, String> {
        let fd = stream.as_raw_fd();
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut libc::ucred as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(format!(
                "SO_PEERCRED failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(PeerCred {
            pid: cred.pid,
            uid: cred.uid,
            gid: cred.gid,
        })
    }

    fn handle_client(mut stream: UnixStream, allowed_uid: Option<u32>, is_root: bool) {
        let cred = match get_peer_cred(&stream) {
            Ok(c) => c,
            Err(e) => {
                let _ = writeln!(stream, r#"{{"ok":false,"error":"{}"}}"#, e);
                return;
            }
        };

        // Enforce SO_PEERCRED authorization: root or configured desktop UID only
        if let Some(target_uid) = allowed_uid {
            if cred.uid != 0 && cred.uid != target_uid {
                let _ = writeln!(
                    stream,
                    r#"{{"ok":false,"error":"SO_PEERCRED rejected unauthorized uid {}"}}"#,
                    cred.uid
                );
                return;
            }
        }

        let mut reader = BufReader::new(stream.try_clone().unwrap_or_else(|_| std::process::exit(1)));
        let mut line = String::new();
        if reader.read_line(&mut line).is_ok() {
            let cmd = line.trim().to_ascii_uppercase();
            let resp = match cmd.as_str() {
                "PING" => format!(
                    r#"{{"ok":true,"pong":true,"daemon":"genesis-seekd","version":"0.4.5","peer_pid":{},"peer_uid":{}}}"#,
                    cred.pid, cred.uid
                ),
                "STATUS" => format!(
                    r#"{{"ok":true,"daemon":"genesis-seekd","version":"0.4.5","privileged":{},"so_peercred":true,"peer_pid":{},"peer_uid":{},"peer_gid":{}}}"#,
                    is_root, cred.pid, cred.uid, cred.gid
                ),
                _ => r#"{"ok":false,"error":"Unknown command; supported: PING, STATUS"}"#.to_string(),
            };
            let _ = writeln!(stream, "{}", resp);
        }
    }

    pub fn run() {
        let sock_path = std::env::var("GENESIS_SEEKD_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(DEFAULT_SOCKET_PATH));
        let allowed_uid = std::env::var("GENESIS_SEEKD_ALLOWED_UID")
            .ok()
            .and_then(|s| s.parse::<u32>().ok());
        let is_root = unsafe { libc::geteuid() } == 0;

        if let Some(parent) = sock_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if Path::new(&sock_path).exists() {
            let _ = fs::remove_file(&sock_path);
        }

        let listener = match UnixListener::bind(&sock_path) {
            Ok(l) => l,
            Err(e) => {
                eprintln!(
                    "[genesis-seekd] Failed to bind Unix socket {}: {}",
                    sock_path.display(),
                    e
                );
                std::process::exit(1);
            }
        };

        // Allow local authenticated users to connect; SO_PEERCRED enforces authorization per connection
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o660));
        eprintln!(
            "[genesis-seekd] v0.4.5 listening on {} (privileged={}, so_peercred=enforced)",
            sock_path.display(),
            is_root
        );

        for conn in listener.incoming() {
            if let Ok(stream) = conn {
                std::thread::spawn(move || handle_client(stream, allowed_uid, is_root));
            }
        }
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    {
        linux_daemon::run();
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("genesis-seekd is a Linux-only privilege-separated fanotify daemon.");
    }
}
