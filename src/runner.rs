use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_TAIL_BYTES: usize = 2048;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceUsage {
    pub wall_ms: u64,
    pub user_ms: u64,
    pub sys_ms: u64,
    pub peak_rss_kb: u64,
    pub minor_page_faults: u64,
    pub major_page_faults: u64,
    pub voluntary_ctx_switches: u64,
    pub involuntary_ctx_switches: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamDigest {
    pub bytes: u64,
    pub sha256: String,
    pub tail_utf8: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOutcome {
    pub argv: Vec<String>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub rusage: ResourceUsage,
    pub stdout: StreamDigest,
    pub stderr: StreamDigest,
}

pub fn run_measured(
    argv: &[String],
    cwd: &Path,
    timeout_ms: Option<u64>,
    stream_to_terminal: bool,
) -> Result<ExecOutcome, String> {
    if argv.is_empty() {
        return Err("command argv cannot be empty".to_string());
    }

    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Place child in its own process group so timeout and teardown kill the entire tree cleanly.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let start = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn '{}': {}", argv[0], e))?;

    let pid = child.id() as libc::pid_t;
    let child_stdout = child.stdout.take().expect("stdout piped");
    let child_stderr = child.stderr.take().expect("stderr piped");

    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = out_tx.send(drain_stream(child_stdout, stream_to_terminal, false));
    });
    thread::spawn(move || {
        let _ = err_tx.send(drain_stream(child_stderr, stream_to_terminal, true));
    });

    let mut status: libc::c_int = 0;
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    let mut timed_out = false;

    let mut poll_us: u64 = 200;

    loop {
        let flags = if timeout_ms.is_some() { libc::WNOHANG } else { 0 };
        let res = unsafe { libc::wait4(pid, &mut status, flags, &mut ru) };
        if res == pid {
            break;
        }
        if res < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("wait4 failed for pid {}: {}", pid, err));
        }

        // res == 0 (still running, WNOHANG active)
        if let Some(limit) = timeout_ms
            && start.elapsed().as_millis() as u64 >= limit
        {
            timed_out = true;
            // Brief SIGTERM grace so tracers (strace) can flush logs before SIGKILL
            unsafe {
                libc::kill(-pid, libc::SIGTERM);
            }
            let grace_start = Instant::now();
            let mut reaped = false;
            while grace_start.elapsed() < Duration::from_millis(50) {
                let r = unsafe { libc::wait4(pid, &mut status, libc::WNOHANG, &mut ru) };
                if r == pid {
                    reaped = true;
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            if !reaped {
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                    libc::kill(pid, libc::SIGKILL);
                }
                loop {
                    let reap = unsafe { libc::wait4(pid, &mut status, 0, &mut ru) };
                    if reap == pid {
                        break;
                    }
                    if reap < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }
                }
            }
            break;
        }
        thread::sleep(Duration::from_micros(poll_us));
        poll_us = (poll_us * 2).min(5_000);
    }

    // Reap/terminate any lingering orphaned descendants in the child process group so they
    // cannot keep stdout/stderr pipes open and hang stream draining.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }

    let wall_ms = start.elapsed().as_millis() as u64;
    // Bounded recv avoids hanging forever if a setsid() orphan inherited stdout/stderr pipes
    let stdout = out_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_else(|_| empty_stream_digest());
    let stderr = err_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_else(|_| empty_stream_digest());

    let (exit_code, signal) = decode_wait_status(status);
    let rusage = ResourceUsage {
        wall_ms,
        user_ms: timeval_to_ms(ru.ru_utime),
        sys_ms: timeval_to_ms(ru.ru_stime),
        peak_rss_kb: ru.ru_maxrss.max(0) as u64,
        minor_page_faults: ru.ru_minflt.max(0) as u64,
        major_page_faults: ru.ru_majflt.max(0) as u64,
        voluntary_ctx_switches: ru.ru_nvcsw.max(0) as u64,
        involuntary_ctx_switches: ru.ru_nivcsw.max(0) as u64,
    };

    Ok(ExecOutcome {
        argv: argv.to_vec(),
        exit_code,
        signal,
        timed_out,
        rusage,
        stdout,
        stderr,
    })
}

pub(crate) fn drain_stream<R: Read>(mut reader: R, echo: bool, is_stderr: bool) -> StreamDigest {
    let mut hasher = Sha256::new();
    let mut total_bytes: u64 = 0;
    let mut tail = Vec::<u8>::new();
    let mut buf = [0u8; 8192];

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let slice = &buf[..n];
                hasher.update(slice);
                total_bytes = total_bytes.saturating_add(n as u64);
                if echo {
                    use std::io::Write;
                    if is_stderr {
                        let _ = std::io::stderr().write_all(slice);
                    } else {
                        let _ = std::io::stdout().write_all(slice);
                    }
                }
                if n >= MAX_TAIL_BYTES {
                    tail.clear();
                    tail.extend_from_slice(&slice[n - MAX_TAIL_BYTES..]);
                } else {
                    tail.extend_from_slice(slice);
                    if tail.len() > MAX_TAIL_BYTES {
                        let excess = tail.len() - MAX_TAIL_BYTES;
                        tail.drain(0..excess);
                    }
                }
            }
            Err(_) => break,
        }
    }

    StreamDigest {
        bytes: total_bytes,
        sha256: hex::encode(hasher.finalize()),
        tail_utf8: String::from_utf8_lossy(&tail).into_owned(),
    }
}

pub(crate) fn empty_stream_digest() -> StreamDigest {
    StreamDigest {
        bytes: 0,
        sha256: hex::encode(Sha256::digest(b"")),
        tail_utf8: String::new(),
    }
}

pub(crate) fn timeval_to_ms(tv: libc::timeval) -> u64 {
    let secs = tv.tv_sec.max(0) as u64;
    let usecs = tv.tv_usec.max(0) as u64;
    secs.saturating_mul(1000).saturating_add(usecs / 1000)
}

pub(crate) fn decode_wait_status(status: libc::c_int) -> (Option<i32>, Option<i32>) {
    if libc::WIFEXITED(status) {
        (Some(libc::WEXITSTATUS(status)), None)
    } else if libc::WIFSIGNALED(status) {
        (None, Some(libc::WTERMSIG(status)))
    } else {
        (None, None)
    }
}
