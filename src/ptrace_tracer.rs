#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_x86_64 {
    use crate::runner::{
        ExecOutcome, ResourceUsage, decode_wait_status, drain_stream, empty_stream_digest,
        timeval_to_ms,
    };
    use crate::trace::{
        SyscallAudit, canonicalize_best_effort, compute_audit_sha256, is_external_write_path_opts,
        normalize_lexical, resolve_against_base,
    };
    use std::collections::{BTreeSet, HashSet};
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    const PTRACE_GET_SYSCALL_INFO: libc::c_uint = 0x420e;
    const PTRACE_SYSCALL_INFO_ENTRY: u8 = 1;
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const AT_FDCWD_I32: i32 = -100;

    // Linux x86_64 syscall numbers
    const SYS_OPEN: u64 = 2;
    const SYS_CONNECT: u64 = 42;
    const SYS_SENDTO: u64 = 44;
    const SYS_SENDMSG: u64 = 46;
    const SYS_BIND: u64 = 49;
    const SYS_LISTEN: u64 = 50;
    const SYS_EXECVE: u64 = 59;
    const SYS_TRUNCATE: u64 = 76;
    const SYS_RENAME: u64 = 82;
    const SYS_MKDIR: u64 = 83;
    const SYS_RMDIR: u64 = 84;
    const SYS_CREAT: u64 = 85;
    const SYS_LINK: u64 = 86;
    const SYS_UNLINK: u64 = 87;
    const SYS_SYMLINK: u64 = 88;
    const SYS_CHMOD: u64 = 90;
    const SYS_CHOWN: u64 = 92;
    const SYS_LCHOWN: u64 = 94;
    const SYS_MKNOD: u64 = 133;
    const SYS_SETXATTR: u64 = 188;
    const SYS_LSETXATTR: u64 = 189;
    const SYS_REMOVEXATTR: u64 = 197;
    const SYS_OPENAT: u64 = 257;
    const SYS_MKDIRAT: u64 = 258;
    const SYS_MKNODAT: u64 = 259;
    const SYS_FCHOWNAT: u64 = 260;
    const SYS_UNLINKAT: u64 = 263;
    const SYS_RENAMEAT: u64 = 264;
    const SYS_LINKAT: u64 = 265;
    const SYS_SYMLINKAT: u64 = 266;
    const SYS_FCHMODAT: u64 = 268;
    const SYS_UTIMENSAT: u64 = 280;
    const SYS_SENDMMSG: u64 = 307;
    const SYS_RENAMEAT2: u64 = 316;
    const SYS_EXECVEAT: u64 = 322;
    const SYS_IO_URING_SETUP: u64 = 425;
    const SYS_IO_URING_ENTER: u64 = 426;
    const SYS_OPENAT2: u64 = 437;
    const SYS_FCHMODAT2: u64 = 452;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PtraceSyscallInfo {
        op: u8,
        reserved: u8,
        flags: u16,
        arch: u32,
        instruction_pointer: u64,
        stack_pointer: u64,
        nr: u64,
        args: [u64; 6],
        pad: u64,
    }

    pub fn run_ptrace_measured(
        argv: &[String],
        logical_argv: &[String],
        cwd: &Path,
        timeout_ms: Option<u64>,
        stream_to_terminal: bool,
        skip_bwrap_bootstrap: bool,
    ) -> Result<(ExecOutcome, SyscallAudit), String> {
        if argv.is_empty() {
            return Err("command argv cannot be empty".to_string());
        }
        let canonical_root = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());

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
                if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let start = Instant::now();
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn '{}': {}", argv[0], e))?;

        let root_pid = child.id() as libc::pid_t;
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

        // Wait for root child's initial post-exec SIGTRAP from PTRACE_TRACEME
        let mut status: libc::c_int = 0;
        let mut init_ru: libc::rusage = unsafe { std::mem::zeroed() };
        loop {
            let r = unsafe { libc::wait4(root_pid, &mut status, 0, &mut init_ru) };
            if r == root_pid {
                break;
            }
            if r < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("initial ptrace wait4 failed: {}", err));
            }
        }

        let mut execs = BTreeSet::new();
        let mut network_connects = BTreeSet::new();
        let mut external_writes = BTreeSet::new();
        let mut total_events = 0usize;

        if !skip_bwrap_bootstrap {
            total_events += 1;
            let root_exe = fs::read_link(format!("/proc/{}/exe", root_pid))
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| argv[0].clone());
            record_exec_with_loader(&root_exe, argv.get(1).map(String::as_str), &mut execs);
        }

        let opts = libc::PTRACE_O_TRACESYSGOOD
            | libc::PTRACE_O_TRACECLONE
            | libc::PTRACE_O_TRACEFORK
            | libc::PTRACE_O_TRACEVFORK
            | libc::PTRACE_O_TRACEEXEC
            | libc::PTRACE_O_EXITKILL;
        let set_res = unsafe { libc::ptrace(libc::PTRACE_SETOPTIONS, root_pid, 0, opts) };
        if set_res != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::kill(-root_pid, libc::SIGKILL);
            }
            return Err(format!("PTRACE_SETOPTIONS failed: {}", err));
        }

        unsafe {
            libc::ptrace(libc::PTRACE_SYSCALL, root_pid, 0, 0);
        }

        let mut known_tids: HashSet<libc::pid_t> = HashSet::new();
        known_tids.insert(root_pid);

        // Under --isolate, bwrap is strictly root_pid (never matched by target basename!).
        // Auditing activates as soon as any descendant tid != root_pid performs execve/execveat.
        let mut active_audit = !skip_bwrap_bootstrap;
        let bwrap_pid: Option<libc::pid_t> = if skip_bwrap_bootstrap {
            Some(root_pid)
        } else {
            None
        };

        let mut root_exit_code: Option<i32> = None;
        let mut root_signal: Option<i32> = None;
        let mut root_rusage: libc::rusage = unsafe { std::mem::zeroed() };
        let mut max_rss_kb: u64 = 0;
        let mut child_user_ms: u64 = 0;
        let mut child_sys_ms: u64 = 0;
        let mut child_minflt: u64 = 0;
        let mut child_majflt: u64 = 0;
        let mut child_nvcsw: u64 = 0;
        let mut child_nivcsw: u64 = 0;
        let mut root_exited = false;
        let mut timed_out = false;
        let mut poll_us: u64 = 100;

        loop {
            if let Some(limit) = timeout_ms
                && !timed_out
                && start.elapsed().as_millis() as u64 >= limit
            {
                timed_out = true;
                unsafe {
                    libc::kill(-root_pid, libc::SIGKILL);
                    libc::kill(root_pid, libc::SIGKILL);
                    for &t in &known_tids {
                        libc::kill(t, libc::SIGKILL);
                    }
                }
            }

            let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
            let flags = libc::__WALL | if timeout_ms.is_some() { libc::WNOHANG } else { 0 };
            let tid = unsafe { libc::wait4(-1, &mut status, flags, &mut ru) };

            if tid == 0 {
                thread::sleep(Duration::from_micros(poll_us));
                poll_us = (poll_us * 2).min(2_000);
                continue;
            }
            if tid < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if err.raw_os_error() == Some(libc::ECHILD) {
                    break;
                }
                return Err(format!("ptrace wait4(-1) failed: {}", err));
            }
            poll_us = 100;

            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                known_tids.remove(&tid);
                max_rss_kb = max_rss_kb.max(ru.ru_maxrss.max(0) as u64);
                if tid == root_pid {
                    let (ec, sig) = decode_wait_status(status);
                    root_exit_code = ec;
                    root_signal = sig;
                    root_rusage = ru;
                    root_exited = true;
                    unsafe {
                        libc::kill(-root_pid, libc::SIGKILL);
                        for &t in &known_tids {
                            libc::kill(t, libc::SIGKILL);
                        }
                    }
                } else {
                    // Capture inner namespace workload CPU/faults even if bwrap doesn't propagate them
                    child_user_ms = child_user_ms.max(timeval_to_ms(ru.ru_utime));
                    child_sys_ms = child_sys_ms.max(timeval_to_ms(ru.ru_stime));
                    child_minflt = child_minflt.max(ru.ru_minflt.max(0) as u64);
                    child_majflt = child_majflt.max(ru.ru_majflt.max(0) as u64);
                    child_nvcsw = child_nvcsw.max(ru.ru_nvcsw.max(0) as u64);
                    child_nivcsw = child_nivcsw.max(ru.ru_nivcsw.max(0) as u64);
                }
                if root_exited && known_tids.is_empty() {
                    break;
                }
                continue;
            }

            if libc::WIFSTOPPED(status) {
                let sig = libc::WSTOPSIG(status);
                let event = (status >> 16) & 0xffff;

                if sig == (libc::SIGTRAP | 0x80) {
                    let mut info: PtraceSyscallInfo = unsafe { std::mem::zeroed() };
                    let sz = std::mem::size_of::<PtraceSyscallInfo>();
                    let r = unsafe {
                        libc::ptrace(
                            PTRACE_GET_SYSCALL_INFO,
                            tid,
                            sz,
                            &mut info as *mut PtraceSyscallInfo,
                        )
                    };
                    if r > 0 && info.op == PTRACE_SYSCALL_INFO_ENTRY {
                        inspect_syscall_entry(
                            tid,
                            &info,
                            &canonical_root,
                            skip_bwrap_bootstrap,
                            &mut active_audit,
                            bwrap_pid,
                            &mut execs,
                            &mut network_connects,
                            &mut external_writes,
                            &mut total_events,
                        );
                    }
                    unsafe {
                        libc::ptrace(libc::PTRACE_SYSCALL, tid, 0, 0);
                    }
                } else if event != 0 {
                    if event == libc::PTRACE_EVENT_FORK
                        || event == libc::PTRACE_EVENT_VFORK
                        || event == libc::PTRACE_EVENT_CLONE
                    {
                        let mut new_tid: libc::c_ulong = 0;
                        let r = unsafe {
                            libc::ptrace(
                                libc::PTRACE_GETEVENTMSG,
                                tid,
                                0,
                                &mut new_tid as *mut libc::c_ulong,
                            )
                        };
                        if r == 0 && new_tid > 0 {
                            known_tids.insert(new_tid as libc::pid_t);
                        }
                    } else if event == libc::PTRACE_EVENT_EXEC {
                        // Authoritative post-exec resolution: catches symlinks, shebangs, and zero ENOENT noise!
                        if skip_bwrap_bootstrap && bwrap_pid != Some(tid) {
                            active_audit = true;
                        }
                        if active_audit && bwrap_pid != Some(tid) {
                            total_events += 1;
                            if let Ok(exe) = fs::read_link(format!("/proc/{}/exe", tid)) {
                                let exe_s = exe.to_string_lossy().into_owned();
                                let arg1 = read_proc_cmdline_arg1(tid);
                                record_exec_with_loader(&exe_s, arg1.as_deref(), &mut execs);
                            }
                        }
                    }
                    unsafe {
                        libc::ptrace(libc::PTRACE_SYSCALL, tid, 0, 0);
                    }
                } else if sig == libc::SIGSTOP {
                    known_tids.insert(tid);
                    unsafe {
                        libc::ptrace(libc::PTRACE_SYSCALL, tid, 0, 0);
                    }
                } else {
                    unsafe {
                        libc::ptrace(libc::PTRACE_SYSCALL, tid, 0, sig);
                    }
                }
            }
        }

        let wall_ms = start.elapsed().as_millis() as u64;
        let stdout = out_rx
            .recv_timeout(Duration::from_millis(250))
            .unwrap_or_else(|_| empty_stream_digest());
        let stderr = err_rx
            .recv_timeout(Duration::from_millis(250))
            .unwrap_or_else(|_| empty_stream_digest());

        let rusage = ResourceUsage {
            wall_ms,
            user_ms: timeval_to_ms(root_rusage.ru_utime).max(child_user_ms),
            sys_ms: timeval_to_ms(root_rusage.ru_stime).max(child_sys_ms),
            peak_rss_kb: max_rss_kb.max(root_rusage.ru_maxrss.max(0) as u64),
            minor_page_faults: (root_rusage.ru_minflt.max(0) as u64).max(child_minflt),
            major_page_faults: (root_rusage.ru_majflt.max(0) as u64).max(child_majflt),
            voluntary_ctx_switches: (root_rusage.ru_nvcsw.max(0) as u64).max(child_nvcsw),
            involuntary_ctx_switches: (root_rusage.ru_nivcsw.max(0) as u64).max(child_nivcsw),
        };

        let outcome = ExecOutcome {
            argv: logical_argv.to_vec(),
            exit_code: root_exit_code,
            signal: root_signal,
            timed_out,
            rusage,
            stdout,
            stderr,
        };

        let execs_vec: Vec<String> = execs.into_iter().collect();
        let net_vec: Vec<String> = network_connects.into_iter().collect();
        let ext_vec: Vec<String> = external_writes.into_iter().collect();
        let audit_sha256 = compute_audit_sha256(&execs_vec, &net_vec, &ext_vec, total_events);

        let audit = SyscallAudit {
            tracer: "linux-ptrace-x86_64".to_string(),
            execs: execs_vec,
            network_connects: net_vec,
            external_writes: ext_vec,
            total_events,
            audit_sha256,
        };

        Ok((outcome, audit))
    }

    fn record_exec_with_loader(exe: &str, arg1: Option<&str>, execs: &mut BTreeSet<String>) {
        execs.insert(exe.to_string());
        let base = Path::new(exe)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(exe);
        // Catch direct dynamic-loader invocation like `/lib64/ld-linux-x86-64.so.2 /usr/bin/curl`
        if (base.starts_with("ld-linux") || base.starts_with("ld-musl"))
            && let Some(target) = arg1
            && !target.starts_with('-')
        {
            execs.insert(canonicalize_best_effort(target));
        }
    }

    fn read_proc_cmdline_arg1(tid: libc::pid_t) -> Option<String> {
        let bytes = fs::read(format!("/proc/{}/cmdline", tid)).ok()?;
        let mut parts = bytes.split(|&b| b == 0);
        let _arg0 = parts.next()?;
        for part in parts {
            if part.is_empty() {
                continue;
            }
            let s = String::from_utf8_lossy(part).into_owned();
            if !s.starts_with('-') {
                return Some(s);
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_syscall_entry(
        tid: libc::pid_t,
        info: &PtraceSyscallInfo,
        canonical_root: &Path,
        skip_bwrap_bootstrap: bool,
        active_audit: &mut bool,
        bwrap_pid: Option<libc::pid_t>,
        execs: &mut BTreeSet<String>,
        network_connects: &mut BTreeSet<String>,
        external_writes: &mut BTreeSet<String>,
        total_events: &mut usize,
    ) {
        if info.arch != AUDIT_ARCH_X86_64 {
            if *active_audit {
                *total_events += 1;
                execs.insert(format!("<non-x86_64-syscall-arch:0x{:x}>", info.arch));
            }
            return;
        }

        // Fixed root_pid gating: never blind auditing if the target binary itself is named "bwrap"!
        if !*active_audit {
            if bwrap_pid != Some(tid) && (info.nr == SYS_EXECVE || info.nr == SYS_EXECVEAT) {
                *active_audit = true;
            } else {
                return;
            }
        }
        if skip_bwrap_bootstrap && bwrap_pid == Some(tid) {
            return;
        }

        let allow_ephemeral_tmp = skip_bwrap_bootstrap;

        match info.nr {
            SYS_EXECVE | SYS_EXECVEAT => {
                // Real canonical binary is recorded on PTRACE_EVENT_EXEC (catches symlinks/shebangs with zero ENOENT noise)
            }
            SYS_IO_URING_SETUP | SYS_IO_URING_ENTER => {
                *total_events += 1;
                network_connects.insert("<io_uring-untraceable-bypass>".to_string());
                external_writes.insert("<io_uring-untraceable-bypass>".to_string());
            }
            SYS_CONNECT | SYS_BIND => {
                *total_events += 1;
                if let Some(ep) = read_remote_sockaddr(tid, info.args[1], info.args[2]) {
                    network_connects.insert(ep);
                }
            }
            SYS_LISTEN => {
                *total_events += 1;
                network_connects.insert("listen(socket)".to_string());
            }
            SYS_SENDTO if info.args[4] != 0 && info.args[5] > 0 => {
                *total_events += 1;
                if let Some(ep) = read_remote_sockaddr(tid, info.args[4], info.args[5]) {
                    network_connects.insert(ep);
                }
            }
            SYS_SENDMSG if info.args[1] != 0 => {
                inspect_msghdr(tid, info.args[1], network_connects, total_events);
            }
            SYS_SENDMMSG if info.args[1] != 0 && info.args[2] > 0 => {
                // struct mmsghdr { struct msghdr msg_hdr (56 bytes); unsigned int msg_len; pad (4); } = 64 bytes on x86_64
                let count = info.args[2].min(64);
                for idx in 0..count {
                    let elem_ptr = info.args[1].wrapping_add(idx * 64);
                    inspect_msghdr(tid, elem_ptr, network_connects, total_events);
                }
            }
            SYS_OPEN => {
                *total_events += 1;
                let flags = info.args[1] as i32;
                if is_open_write_flags(flags)
                    && let Some(p) = read_remote_cstr(tid, info.args[0])
                {
                    check_external_write(
                        tid,
                        AT_FDCWD_I32,
                        &p,
                        canonical_root,
                        allow_ephemeral_tmp,
                        external_writes,
                    );
                }
            }
            SYS_OPENAT => {
                *total_events += 1;
                let flags = info.args[2] as i32;
                if is_open_write_flags(flags)
                    && let Some(p) = read_remote_cstr(tid, info.args[1])
                {
                    check_external_write(
                        tid,
                        info.args[0] as i32,
                        &p,
                        canonical_root,
                        allow_ephemeral_tmp,
                        external_writes,
                    );
                }
            }
            SYS_OPENAT2 => {
                *total_events += 1;
                let mut how_flags_bytes = [0u8; 8];
                let flags = if read_remote_bytes(tid, info.args[2], &mut how_flags_bytes) {
                    u64::from_ne_bytes(how_flags_bytes) as i32
                } else {
                    libc::O_WRONLY
                };
                if is_open_write_flags(flags)
                    && let Some(p) = read_remote_cstr(tid, info.args[1])
                {
                    check_external_write(
                        tid,
                        info.args[0] as i32,
                        &p,
                        canonical_root,
                        allow_ephemeral_tmp,
                        external_writes,
                    );
                }
            }
            SYS_CREAT | SYS_UNLINK | SYS_TRUNCATE | SYS_MKDIR | SYS_RMDIR | SYS_CHMOD
            | SYS_CHOWN | SYS_LCHOWN | SYS_MKNOD | SYS_SETXATTR | SYS_LSETXATTR
            | SYS_REMOVEXATTR => {
                *total_events += 1;
                if let Some(p) = read_remote_cstr(tid, info.args[0]) {
                    check_external_write(
                        tid,
                        AT_FDCWD_I32,
                        &p,
                        canonical_root,
                        allow_ephemeral_tmp,
                        external_writes,
                    );
                }
            }
            SYS_UNLINKAT | SYS_MKDIRAT | SYS_MKNODAT | SYS_FCHOWNAT | SYS_FCHMODAT
            | SYS_FCHMODAT2 => {
                *total_events += 1;
                if let Some(p) = read_remote_cstr(tid, info.args[1]) {
                    check_external_write(
                        tid,
                        info.args[0] as i32,
                        &p,
                        canonical_root,
                        allow_ephemeral_tmp,
                        external_writes,
                    );
                }
            }
            SYS_UTIMENSAT if info.args[1] != 0 => {
                *total_events += 1;
                if let Some(p) = read_remote_cstr(tid, info.args[1]) {
                    check_external_write(
                        tid,
                        info.args[0] as i32,
                        &p,
                        canonical_root,
                        allow_ephemeral_tmp,
                        external_writes,
                    );
                }
            }
            SYS_RENAME | SYS_LINK => {
                *total_events += 1;
                for arg in [info.args[0], info.args[1]] {
                    if let Some(p) = read_remote_cstr(tid, arg) {
                        check_external_write(
                            tid,
                            AT_FDCWD_I32,
                            &p,
                            canonical_root,
                            allow_ephemeral_tmp,
                            external_writes,
                        );
                    }
                }
            }
            SYS_SYMLINK => {
                *total_events += 1;
                if let Some(p) = read_remote_cstr(tid, info.args[1]) {
                    check_external_write(
                        tid,
                        AT_FDCWD_I32,
                        &p,
                        canonical_root,
                        allow_ephemeral_tmp,
                        external_writes,
                    );
                }
            }
            SYS_SYMLINKAT => {
                *total_events += 1;
                if let Some(p) = read_remote_cstr(tid, info.args[2]) {
                    check_external_write(
                        tid,
                        info.args[1] as i32,
                        &p,
                        canonical_root,
                        allow_ephemeral_tmp,
                        external_writes,
                    );
                }
            }
            SYS_RENAMEAT | SYS_RENAMEAT2 | SYS_LINKAT => {
                *total_events += 1;
                if let Some(p1) = read_remote_cstr(tid, info.args[1]) {
                    check_external_write(
                        tid,
                        info.args[0] as i32,
                        &p1,
                        canonical_root,
                        allow_ephemeral_tmp,
                        external_writes,
                    );
                }
                if let Some(p2) = read_remote_cstr(tid, info.args[3]) {
                    check_external_write(
                        tid,
                        info.args[2] as i32,
                        &p2,
                        canonical_root,
                        allow_ephemeral_tmp,
                        external_writes,
                    );
                }
            }
            _ => {}
        }
    }

    fn inspect_msghdr(
        tid: libc::pid_t,
        msg_ptr: u64,
        network_connects: &mut BTreeSet<String>,
        total_events: &mut usize,
    ) {
        let mut hdr = [0u8; 16]; // msg_name (u64) + msg_namelen (u32) + pad
        if read_remote_bytes(tid, msg_ptr, &mut hdr) {
            let name_ptr = u64::from_ne_bytes(hdr[0..8].try_into().unwrap());
            let name_len = u32::from_ne_bytes(hdr[8..12].try_into().unwrap()) as u64;
            if name_ptr != 0 && name_len > 0 {
                *total_events += 1;
                if let Some(ep) = read_remote_sockaddr(tid, name_ptr, name_len) {
                    network_connects.insert(ep);
                }
            }
        }
    }

    fn is_open_write_flags(flags: i32) -> bool {
        let acc = flags & libc::O_ACCMODE;
        acc == libc::O_WRONLY
            || acc == libc::O_RDWR
            || (flags & (libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND)) != 0
    }

    fn check_external_write(
        tid: libc::pid_t,
        dirfd: i32,
        raw_path: &str,
        canonical_root: &Path,
        allow_ephemeral_tmp: bool,
        external_writes: &mut BTreeSet<String>,
    ) {
        let resolved = resolve_for_tid(tid, dirfd, raw_path, canonical_root);
        // Resolve tracee-scoped /proc/self/* (prevents O_PATH + dup2 + /proc/self/fd/0 bypass!)
        let tracee_scoped = rewrite_tracee_proc_path(tid, &resolved);
        let real_path = canonicalize_best_effort(&tracee_scoped);
        if is_external_write_path_opts(&real_path, canonical_root, allow_ephemeral_tmp) {
            external_writes.insert(real_path);
        }
    }

    /// Rewrites `/proc/self/...` and `/proc/thread-self/...` in the TRACEE's context (`/proc/<tid>/...`),
    /// resolving `/proc/<tid>/fd/<n>` via kernel `read_link` and `/proc/<tid>/root/...` to `/...`.
    fn rewrite_tracee_proc_path(tid: libc::pid_t, path: &str) -> String {
        let normalized = if let Some(rest) = path.strip_prefix("/proc/self/") {
            format!("/proc/{}/{}", tid, rest)
        } else if let Some(rest) = path.strip_prefix("/proc/thread-self/") {
            format!("/proc/{}/{}", tid, rest)
        } else {
            path.to_string()
        };

        let proc_root_prefix = format!("/proc/{}/root", tid);
        if let Some(rest) = normalized.strip_prefix(&proc_root_prefix) {
            if rest.is_empty() {
                return "/".to_string();
            }
            if rest.starts_with('/') {
                return normalize_lexical(Path::new(rest));
            }
        }

        let proc_fd_prefix = format!("/proc/{}/fd/", tid);
        if let Some(fd_part) = normalized.strip_prefix(&proc_fd_prefix) {
            let (fd_str, suffix) = match fd_part.find('/') {
                Some(idx) => (&fd_part[..idx], Some(&fd_part[idx + 1..])),
                None => (fd_part, None),
            };
            if let Ok(target) = fs::read_link(format!("/proc/{}/fd/{}", tid, fd_str)) {
                let base = target.to_string_lossy();
                return match suffix {
                    Some(s) => resolve_against_base(s, Path::new(base.as_ref())),
                    None => normalize_lexical(Path::new(base.as_ref())),
                };
            }
        }
        normalized
    }

    fn resolve_for_tid(
        tid: libc::pid_t,
        dirfd: i32,
        raw_path: &str,
        canonical_root: &Path,
    ) -> String {
        if raw_path.starts_with('/') {
            return normalize_lexical(Path::new(raw_path));
        }
        let base: PathBuf = if dirfd == AT_FDCWD_I32 {
            fs::read_link(format!("/proc/{}/cwd", tid))
                .unwrap_or_else(|_| canonical_root.to_path_buf())
        } else {
            fs::read_link(format!("/proc/{}/fd/{}", tid, dirfd))
                .unwrap_or_else(|_| canonical_root.to_path_buf())
        };
        resolve_against_base(raw_path, &base)
    }

    fn read_remote_bytes(tid: libc::pid_t, addr: u64, out: &mut [u8]) -> bool {
        if addr == 0 || out.is_empty() {
            return false;
        }
        let local = libc::iovec {
            iov_base: out.as_mut_ptr() as *mut libc::c_void,
            iov_len: out.len(),
        };
        let remote = libc::iovec {
            iov_base: addr as *mut libc::c_void,
            iov_len: out.len(),
        };
        let n = unsafe { libc::process_vm_readv(tid, &local, 1, &remote, 1, 0) };
        if n == out.len() as isize {
            return true;
        }
        let mut offset = 0usize;
        while offset < out.len() {
            let word_addr = (addr as usize).wrapping_add(offset);
            let word = unsafe {
                *libc::__errno_location() = 0;
                libc::ptrace(libc::PTRACE_PEEKDATA, tid, word_addr, 0)
            };
            let errno = unsafe { *libc::__errno_location() };
            if word == -1 && errno != 0 {
                return false;
            }
            let bytes = word.to_ne_bytes();
            let take = (out.len() - offset).min(bytes.len());
            out[offset..offset + take].copy_from_slice(&bytes[..take]);
            offset += take;
        }
        true
    }

    fn read_remote_cstr(tid: libc::pid_t, addr: u64) -> Option<String> {
        if addr == 0 {
            return None;
        }
        let mut collected = Vec::with_capacity(128);
        let mut offset = 0usize;
        const MAX_PATH: usize = 4096;

        while offset < MAX_PATH {
            let mut chunk = [0u8; 256];
            let local = libc::iovec {
                iov_base: chunk.as_mut_ptr() as *mut libc::c_void,
                iov_len: chunk.len(),
            };
            let remote = libc::iovec {
                iov_base: (addr.wrapping_add(offset as u64)) as *mut libc::c_void,
                iov_len: chunk.len(),
            };
            let n = unsafe { libc::process_vm_readv(tid, &local, 1, &remote, 1, 0) };
            if n > 0 {
                let slice = &chunk[..n as usize];
                if let Some(pos) = slice.iter().position(|&b| b == 0) {
                    collected.extend_from_slice(&slice[..pos]);
                    return Some(String::from_utf8_lossy(&collected).into_owned());
                }
                collected.extend_from_slice(slice);
                offset += n as usize;
            } else {
                let mut word_buf = [0u8; 8];
                if !read_remote_bytes(tid, addr.wrapping_add(offset as u64), &mut word_buf) {
                    break;
                }
                if let Some(pos) = word_buf.iter().position(|&b| b == 0) {
                    collected.extend_from_slice(&word_buf[..pos]);
                    return Some(String::from_utf8_lossy(&collected).into_owned());
                }
                collected.extend_from_slice(&word_buf);
                offset += 8;
            }
        }
        if collected.is_empty() {
            None
        } else {
            Some(String::from_utf8_lossy(&collected).into_owned())
        }
    }

    fn read_remote_sockaddr(tid: libc::pid_t, addr: u64, len: u64) -> Option<String> {
        if addr == 0 || len < 2 {
            return None;
        }
        let read_len = (len as usize).min(28);
        let mut buf = [0u8; 28];
        if !read_remote_bytes(tid, addr, &mut buf[..read_len]) {
            return None;
        }
        let family = u16::from_ne_bytes([buf[0], buf[1]]) as i32;
        if family == libc::AF_INET && read_len >= 8 {
            let port = u16::from_be_bytes([buf[2], buf[3]]);
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            Some(format!("AF_INET:{}:{}", ip, port))
        } else if family == libc::AF_INET6 && read_len >= 24 {
            let port = u16::from_be_bytes([buf[2], buf[3]]);
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[8..24]);
            let ip = Ipv6Addr::from(octets);
            Some(format!("AF_INET6:{}:{}", ip, port))
        } else {
            None
        }
    }
}

pub fn native_ptrace_supported() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn run_ptrace_measured(
    argv: &[String],
    logical_argv: &[String],
    cwd: &std::path::Path,
    timeout_ms: Option<u64>,
    stream_to_terminal: bool,
    skip_bwrap_bootstrap: bool,
) -> Result<(crate::runner::ExecOutcome, crate::trace::SyscallAudit), String> {
    linux_x86_64::run_ptrace_measured(
        argv,
        logical_argv,
        cwd,
        timeout_ms,
        stream_to_terminal,
        skip_bwrap_bootstrap,
    )
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub fn run_ptrace_measured(
    _argv: &[String],
    _logical_argv: &[String],
    _cwd: &std::path::Path,
    _timeout_ms: Option<u64>,
    _stream_to_terminal: bool,
    _skip_bwrap_bootstrap: bool,
) -> Result<(crate::runner::ExecOutcome, crate::trace::SyscallAudit), String> {
    Err("native ptrace tracer is only supported on Linux x86_64; use --tracer strace".to_string())
}
