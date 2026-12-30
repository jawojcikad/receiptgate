use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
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
    #[serde(default)]
    pub truncated: bool,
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

pub(crate) struct LiveStreamState {
    pub hasher: Sha256,
    pub bytes: u64,
    pub tail: Vec<u8>,
}

impl LiveStreamState {
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            bytes: 0,
            tail: Vec::new(),
        }
    }

    pub fn snapshot(&self, truncated: bool) -> StreamDigest {
        StreamDigest {
            bytes: self.bytes,
            sha256: hex::encode(self.hasher.clone().finalize()),
            tail_utf8: String::from_utf8_lossy(&self.tail).into_owned(),
            truncated,
        }
    }
}

/// Marks all inherited file descriptors >= 3 as O_CLOEXEC in `pre_exec` so they are
/// atomically closed on `execvp()` without disrupting Rust's internal CLOEXEC spawn error pipe.
pub(crate) unsafe fn close_inherited_fds_on_exec() {
    #[cfg(target_os = "linux")]
    {
        const CLOSE_RANGE_CLOEXEC: usize = 4;
        let r = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3usize,
                u32::MAX as usize,
                CLOSE_RANGE_CLOEXEC,
            )
        };
        if r == 0 {
            return;
        }
    }
    for fd in 3..1024 {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
    }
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

    // Enable child subreaper outside parallel unit tests so double-forked grandchildren are
    // reparented to receiptgate (capturing their rusage and allowing clean timeout teardown).
    #[cfg(all(target_os = "linux", not(test)))]
    let subreaper_active =
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } == 0;
    #[cfg(not(all(target_os = "linux", not(test))))]
    let subreaper_active = false;

    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            close_inherited_fds_on_exec();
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

    let out_state = Arc::new(Mutex::new(LiveStreamState::new()));
    let err_state = Arc::new(Mutex::new(LiveStreamState::new()));
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    {
        let st = Arc::clone(&out_state);
        thread::spawn(move || {
            let d = drain_stream_live(child_stdout, stream_to_terminal, false, &st);
            let _ = out_tx.send(d);
        });
    }
    {
        let st = Arc::clone(&err_state);
        thread::spawn(move || {
            let d = drain_stream_live(child_stderr, stream_to_terminal, true, &st);
            let _ = err_tx.send(d);
        });
    }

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

        if let Some(limit) = timeout_ms
            && start.elapsed().as_millis() as u64 >= limit
        {
            timed_out = true;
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

    // Tear down process group
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }

    // Fold any double-forked / reparented orphan descendants via PR_SET_CHILD_SUBREAPER
    let mut extra_max_rss: u64 = 0;
    let mut extra_user_ms: u64 = 0;
    let mut extra_sys_ms: u64 = 0;
    let mut extra_minflt: u64 = 0;
    let mut extra_majflt: u64 = 0;
    let mut extra_nvcsw: u64 = 0;
    let mut extra_nivcsw: u64 = 0;

    if subreaper_active {
        let mut orphan_poll_us: u64 = 500;
        loop {
            let mut ost: libc::c_int = 0;
            let mut oru: libc::rusage = unsafe { std::mem::zeroed() };
            let r = unsafe { libc::wait4(-1, &mut ost, libc::WNOHANG, &mut oru) };
            if r > 0 {
                extra_max_rss = extra_max_rss.max(oru.ru_maxrss.max(0) as u64);
                extra_user_ms = extra_user_ms.saturating_add(timeval_to_ms(oru.ru_utime));
                extra_sys_ms = extra_sys_ms.saturating_add(timeval_to_ms(oru.ru_stime));
                extra_minflt = extra_minflt.saturating_add(oru.ru_minflt.max(0) as u64);
                extra_majflt = extra_majflt.saturating_add(oru.ru_majflt.max(0) as u64);
                extra_nvcsw = extra_nvcsw.saturating_add(oru.ru_nvcsw.max(0) as u64);
                extra_nivcsw = extra_nivcsw.saturating_add(oru.ru_nivcsw.max(0) as u64);
                continue;
            }
            if r < 0 {
                // ECHILD: zero living reparented descendants remain
                break;
            }
            // r == 0: reparented orphan(s) still running!
            if timed_out
                || timeout_ms
                    .map(|l| start.elapsed().as_millis() as u64 >= l)
                    .unwrap_or(false)
            {
                timed_out = true;
                kill_direct_subreaped_children();
                thread::sleep(Duration::from_millis(2));
                continue;
            }
            thread::sleep(Duration::from_micros(orphan_poll_us));
            orphan_poll_us = (orphan_poll_us * 2).min(5_000);
        }
    }

    let wall_ms = start.elapsed().as_millis() as u64;
    let stdout = out_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_else(|_| out_state.lock().unwrap().snapshot(true));
    let stderr = err_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_else(|_| err_state.lock().unwrap().snapshot(true));

    let (exit_code, signal) = decode_wait_status(status);
    let rusage = ResourceUsage {
        wall_ms,
        user_ms: timeval_to_ms(ru.ru_utime).saturating_add(extra_user_ms),
        sys_ms: timeval_to_ms(ru.ru_stime).saturating_add(extra_sys_ms),
        peak_rss_kb: (ru.ru_maxrss.max(0) as u64).max(extra_max_rss),
        minor_page_faults: (ru.ru_minflt.max(0) as u64).saturating_add(extra_minflt),
        major_page_faults: (ru.ru_majflt.max(0) as u64).saturating_add(extra_majflt),
        voluntary_ctx_switches: (ru.ru_nvcsw.max(0) as u64).saturating_add(extra_nvcsw),
        involuntary_ctx_switches: (ru.ru_nivcsw.max(0) as u64).saturating_add(extra_nivcsw),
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

fn kill_direct_subreaped_children() {
    let my_pid = std::process::id();
    if let Ok(entries) = std::fs::read_dir(format!("/proc/{}/task", my_pid)) {
        for entry in entries.flatten() {
            let children_path = entry.path().join("children");
            if let Ok(raw) = std::fs::read_to_string(children_path) {
                for tok in raw.split_whitespace() {
                    if let Ok(cpid) = tok.parse::<libc::pid_t>()
                        && cpid > 0
                    {
                        unsafe {
                            libc::kill(-cpid, libc::SIGKILL);
                            libc::kill(cpid, libc::SIGKILL);
                        }
                    }
                }
            }
        }
    }
}

pub(crate) fn drain_stream_live<R: Read>(
    mut reader: R,
    echo: bool,
    is_stderr: bool,
    state: &Arc<Mutex<LiveStreamState>>,
) -> StreamDigest {
    let mut buf = [0u8; 8192];

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let slice = &buf[..n];
                if echo {
                    use std::io::Write;
                    if is_stderr {
                        let _ = std::io::stderr().write_all(slice);
                    } else {
                        let _ = std::io::stdout().write_all(slice);
                    }
                }
                if let Ok(mut st) = state.lock() {
                    st.hasher.update(slice);
                    st.bytes = st.bytes.saturating_add(n as u64);
                    if n >= MAX_TAIL_BYTES {
                        st.tail.clear();
                        st.tail.extend_from_slice(&slice[n - MAX_TAIL_BYTES..]);
                    } else {
                        st.tail.extend_from_slice(slice);
                        if st.tail.len() > MAX_TAIL_BYTES {
                            let excess = st.tail.len() - MAX_TAIL_BYTES;
                            st.tail.drain(0..excess);
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }

    state.lock().unwrap().snapshot(false)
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
