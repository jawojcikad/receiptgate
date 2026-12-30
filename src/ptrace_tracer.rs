#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_x86_64 {
    use crate::runner::{
        ExecOutcome, LiveStreamState, ResourceUsage, close_inherited_fds_on_exec,
        decode_wait_status, drain_stream_live, timeval_to_ms,
    };
    use crate::trace::{
        SyscallAudit, compute_audit_sha256, extract_loader_target, is_dynamic_loader_name,
        is_external_unix_socket, is_external_write_path_opts, resolve_left_to_right,
    };
    use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
    use std::ffi::OsString;
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::process::CommandExt;
    use std::path::{Component, Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    const PTRACE_GET_SYSCALL_INFO: libc::c_uint = 0x420e;
    const PTRACE_SYSCALL_INFO_ENTRY: u8 = 1;
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const AT_FDCWD_I32: i32 = -100;
    const AF_VSOCK: i32 = 40;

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
    const SYS_FCHMOD: u64 = 91;
    const SYS_CHOWN: u64 = 92;
    const SYS_FCHOWN: u64 = 93;
    const SYS_LCHOWN: u64 = 94;
    const SYS_UTIME: u64 = 132;
    const SYS_MKNOD: u64 = 133;
    const SYS_PRCTL: u64 = 157;
    const PR_SET_DUMPABLE: u64 = 4;
    const SYS_SETXATTR: u64 = 188;
    const SYS_LSETXATTR: u64 = 189;
    const SYS_FSETXATTR: u64 = 190;
    const SYS_REMOVEXATTR: u64 = 197;
    const SYS_LREMOVEXATTR: u64 = 198;
    const SYS_FREMOVEXATTR: u64 = 199;
    const SYS_UTIMES: u64 = 235;
    const SYS_OPENAT: u64 = 257;
    const SYS_MKDIRAT: u64 = 258;
    const SYS_MKNODAT: u64 = 259;
    const SYS_FCHOWNAT: u64 = 260;
    const SYS_FUTIMESAT: u64 = 261;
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
                close_inherited_fds_on_exec();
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
            match fs::read_link(format!("/proc/{}/exe", root_pid)) {
                Ok(p) => {
                    let root_exe = p.to_string_lossy().into_owned();
                    record_exec_with_loader(&root_exe, argv, &canonical_root, &mut execs);
                }
                Err(_) => {
                    execs.insert("<unreadable-proc-exe>".to_string());
                }
            }
            // Also record invoked argv[0] so #! scripts (e.g. ./pip3) match deny_exec by basename!
            if !argv[0].is_empty() {
                let invoked = resolve_left_to_right(&argv[0], &canonical_root, false);
                execs.insert(invoked);
            }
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
        let mut initial_stop_seen: HashSet<libc::pid_t> = HashSet::new();
        let mut parent_of: HashMap<libc::pid_t, libc::pid_t> = HashMap::new();
        let mut exited_tids: HashSet<libc::pid_t> = HashSet::new();
        let mut pending_exec: HashMap<libc::pid_t, Vec<String>> = HashMap::new();
        known_tids.insert(root_pid);
        initial_stop_seen.insert(root_pid);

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
        let mut orphan_user_ms: u64 = 0;
        let mut orphan_sys_ms: u64 = 0;
        let mut orphan_minflt: u64 = 0;
        let mut orphan_majflt: u64 = 0;
        let mut orphan_nvcsw: u64 = 0;
        let mut orphan_nivcsw: u64 = 0;
        let mut child_peak_user_ms: u64 = 0;
        let mut child_peak_sys_ms: u64 = 0;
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
                initial_stop_seen.remove(&tid);
                pending_exec.remove(&tid);
                exited_tids.insert(tid);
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
                    let u = timeval_to_ms(ru.ru_utime);
                    let s = timeval_to_ms(ru.ru_stime);
                    child_peak_user_ms = child_peak_user_ms.max(u);
                    child_peak_sys_ms = child_peak_sys_ms.max(s);
                    // If tid's parent already exited (double-forked/reparented orphan),
                    // its rusage was NEVER folded into parent/root_rusage — sum it without double-counting!
                    let parent_already_dead = parent_of
                        .get(&tid)
                        .map(|p| exited_tids.contains(p))
                        .unwrap_or(false);
                    if parent_already_dead {
                        orphan_user_ms = orphan_user_ms.saturating_add(u);
                        orphan_sys_ms = orphan_sys_ms.saturating_add(s);
                        orphan_minflt = orphan_minflt.saturating_add(ru.ru_minflt.max(0) as u64);
                        orphan_majflt = orphan_majflt.saturating_add(ru.ru_majflt.max(0) as u64);
                        orphan_nvcsw = orphan_nvcsw.saturating_add(ru.ru_nvcsw.max(0) as u64);
                        orphan_nivcsw = orphan_nivcsw.saturating_add(ru.ru_nivcsw.max(0) as u64);
                    }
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
                            &mut pending_exec,
                            &mut execs,
                            &mut network_connects,
                            &mut external_writes,
                            &mut total_events,
                        );
                    } else if r > 0 {
                        // Syscall exit: if execve/execveat failed (PTRACE_EVENT_EXEC did not fire), clear pending
                        pending_exec.remove(&tid);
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
                            let child_tid = new_tid as libc::pid_t;
                            known_tids.insert(child_tid);
                            parent_of.insert(child_tid, tid);
                        }
                    } else if event == libc::PTRACE_EVENT_EXEC {
                        if skip_bwrap_bootstrap && bwrap_pid != Some(tid) {
                            active_audit = true;
                        }
                        let invoked_list = pending_exec.remove(&tid).unwrap_or_default();
                        if active_audit && bwrap_pid != Some(tid) {
                            total_events += 1;
                            for inv in invoked_list {
                                execs.insert(inv);
                            }
                            match fs::read_link(format!("/proc/{}/exe", tid)) {
                                Ok(exe) => {
                                    let exe_s = exe.to_string_lossy().into_owned();
                                    let cmdline = read_proc_cmdline(tid);
                                    match fs::read_link(format!("/proc/{}/cwd", tid)) {
                                        Ok(tid_cwd) => {
                                            record_exec_with_loader(
                                                &exe_s, &cmdline, &tid_cwd, &mut execs,
                                            );
                                        }
                                        Err(_) => {
                                            execs.insert(exe_s.clone());
                                            if is_dynamic_loader_name(&exe_s) {
                                                execs.insert("<unreadable-proc-cwd>".to_string());
                                            }
                                        }
                                    }
                                }
                                Err(_) => {
                                    execs.insert("<unreadable-proc-exe>".to_string());
                                }
                            }
                        }
                    }
                    unsafe {
                        libc::ptrace(libc::PTRACE_SYSCALL, tid, 0, 0);
                    }
                } else if sig == libc::SIGSTOP {
                    known_tids.insert(tid);
                    if initial_stop_seen.insert(tid) {
                        // First SIGSTOP of a newly attached clone/fork tracee: suppress
                        unsafe {
                            libc::ptrace(libc::PTRACE_SYSCALL, tid, 0, 0);
                        }
                    } else {
                        // Application-sent SIGSTOP: forward genuinely
                        unsafe {
                            libc::ptrace(libc::PTRACE_SYSCALL, tid, 0, libc::SIGSTOP);
                        }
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
            .unwrap_or_else(|_| out_state.lock().unwrap().snapshot(true));
        let stderr = err_rx
            .recv_timeout(Duration::from_millis(250))
            .unwrap_or_else(|_| err_state.lock().unwrap().snapshot(true));

        let user_ms = timeval_to_ms(root_rusage.ru_utime)
            .saturating_add(orphan_user_ms)
            .max(child_peak_user_ms);
        let sys_ms = timeval_to_ms(root_rusage.ru_stime)
            .saturating_add(orphan_sys_ms)
            .max(child_peak_sys_ms);

        let rusage = ResourceUsage {
            wall_ms,
            user_ms,
            sys_ms,
            peak_rss_kb: max_rss_kb.max(root_rusage.ru_maxrss.max(0) as u64),
            minor_page_faults: (root_rusage.ru_minflt.max(0) as u64).saturating_add(orphan_minflt),
            major_page_faults: (root_rusage.ru_majflt.max(0) as u64).saturating_add(orphan_majflt),
            voluntary_ctx_switches: (root_rusage.ru_nvcsw.max(0) as u64)
                .saturating_add(orphan_nvcsw),
            involuntary_ctx_switches: (root_rusage.ru_nivcsw.max(0) as u64)
                .saturating_add(orphan_nivcsw),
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

    fn record_exec_with_loader(
        exe: &str,
        argv: &[String],
        cwd: &Path,
        execs: &mut BTreeSet<String>,
    ) {
        execs.insert(exe.to_string());
        if is_dynamic_loader_name(exe)
            && let Some(target) = extract_loader_target(argv)
        {
            let resolved = resolve_left_to_right(&target, cwd, false);
            execs.insert(resolved);
        }
    }

    fn read_proc_cmdline(tid: libc::pid_t) -> Vec<String> {
        let Ok(bytes) = fs::read(format!("/proc/{}/cmdline", tid)) else {
            return Vec::new();
        };
        bytes
            .split(|&b| b == 0)
            .filter(|p| !p.is_empty())
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_syscall_entry(
        tid: libc::pid_t,
        info: &PtraceSyscallInfo,
        canonical_root: &Path,
        skip_bwrap_bootstrap: bool,
        active_audit: &mut bool,
        bwrap_pid: Option<libc::pid_t>,
        pending_exec: &mut HashMap<libc::pid_t, Vec<String>>,
        execs: &mut BTreeSet<String>,
        network_connects: &mut BTreeSet<String>,
        external_writes: &mut BTreeSet<String>,
        total_events: &mut usize,
    ) {
        // Fail closed across ALL syscall gates if a 32-bit/compat syscall ABI (e.g. int $0x80) is invoked!
        if info.arch != AUDIT_ARCH_X86_64 {
            if *active_audit {
                *total_events += 1;
                let tag = format!("<non-x86_64-syscall-arch:0x{:x}>", info.arch);
                execs.insert(tag.clone());
                network_connects.insert(tag.clone());
                external_writes.insert(tag);
            }
            return;
        }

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
            SYS_EXECVE => {
                if let Some(raw) = read_remote_cstr(tid, info.args[0]) {
                    let mut paths = Vec::new();
                    match resolve_for_tid(tid, AT_FDCWD_I32, &raw) {
                        Ok(joined) => {
                            if let Some(s) = joined.to_str() {
                                paths.push(s.to_string());
                            }
                            if let TraceeResolution::Path(real) =
                                resolve_tracee_hop_by_hop(tid, &joined)
                            {
                                paths.push(real);
                            }
                        }
                        Err(tag) => paths.push(tag),
                    }
                    pending_exec.insert(tid, paths);
                }
            }
            SYS_EXECVEAT => {
                let dirfd = info.args[0] as i32;
                let flags = info.args[4] as i32;
                let raw = read_remote_cstr(tid, info.args[1]).unwrap_or_default();
                let mut paths = Vec::new();
                if raw.is_empty() && (flags & libc::AT_EMPTY_PATH) != 0 {
                    match fs::read_link(format!("/proc/{}/fd/{}", tid, dirfd)) {
                        Ok(t) => paths.push(t.to_string_lossy().into_owned()),
                        Err(_) => {
                            paths.push(format!("<unreadable-proc-fd:tid={},fd={}>", tid, dirfd))
                        }
                    }
                } else if !raw.is_empty() {
                    match resolve_for_tid(tid, dirfd, &raw) {
                        Ok(joined) => {
                            if let Some(s) = joined.to_str() {
                                paths.push(s.to_string());
                            }
                            if let TraceeResolution::Path(real) =
                                resolve_tracee_hop_by_hop(tid, &joined)
                            {
                                paths.push(real);
                            }
                        }
                        Err(tag) => paths.push(tag),
                    }
                }
                pending_exec.insert(tid, paths);
            }
            SYS_PRCTL if info.args[0] == PR_SET_DUMPABLE && info.args[1] == 0 => {
                // Fail closed: dropping dumpable hides /proc/<tid>/{exe,cwd,fd} from the tracer!
                *total_events += 1;
                let tag = "<prctl-non-dumpable>".to_string();
                execs.insert(tag.clone());
                network_connects.insert(tag.clone());
                external_writes.insert(tag);
            }
            SYS_IO_URING_SETUP | SYS_IO_URING_ENTER => {
                *total_events += 1;
                network_connects.insert("<io_uring-untraceable-bypass>".to_string());
                external_writes.insert("<io_uring-untraceable-bypass>".to_string());
            }
            SYS_CONNECT | SYS_BIND => {
                *total_events += 1;
                if let Some(ep) =
                    read_remote_sockaddr(tid, info.args[1], info.args[2], canonical_root)
                {
                    network_connects.insert(ep);
                }
            }
            SYS_LISTEN => {
                *total_events += 1;
                network_connects.insert("listen(socket)".to_string());
            }
            SYS_SENDTO if info.args[4] != 0 && info.args[5] > 0 => {
                *total_events += 1;
                if let Some(ep) =
                    read_remote_sockaddr(tid, info.args[4], info.args[5], canonical_root)
                {
                    network_connects.insert(ep);
                }
            }
            SYS_SENDMSG if info.args[1] != 0 => {
                inspect_msghdr(
                    tid,
                    info.args[1],
                    canonical_root,
                    network_connects,
                    total_events,
                );
            }
            SYS_SENDMMSG if info.args[1] != 0 && info.args[2] > 0 => {
                const MAX_SENDMMSG: u64 = 1024; // Linux UIO_MAXIOV
                if info.args[2] > MAX_SENDMMSG {
                    *total_events += 1;
                    network_connects
                        .insert(format!("<sendmmsg-vlen-truncated:{}>", info.args[2]));
                }
                let count = info.args[2].min(MAX_SENDMMSG);
                for idx in 0..count {
                    let elem_ptr = info.args[1].wrapping_add(idx * 64);
                    inspect_msghdr(tid, elem_ptr, canonical_root, network_connects, total_events);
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
            | SYS_REMOVEXATTR | SYS_LREMOVEXATTR | SYS_UTIME | SYS_UTIMES => {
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
            SYS_FCHMOD | SYS_FCHOWN | SYS_FSETXATTR | SYS_FREMOVEXATTR => {
                *total_events += 1;
                check_external_fd_write(
                    tid,
                    info.args[0] as i32,
                    canonical_root,
                    allow_ephemeral_tmp,
                    external_writes,
                );
            }
            SYS_UNLINKAT | SYS_MKDIRAT | SYS_MKNODAT | SYS_FCHOWNAT | SYS_FCHMODAT
            | SYS_FCHMODAT2 | SYS_FUTIMESAT => {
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
            SYS_UTIMENSAT => {
                *total_events += 1;
                if info.args[1] != 0 {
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
                } else {
                    // futimens(fd, times) passes pathname = NULL
                    check_external_fd_write(
                        tid,
                        info.args[0] as i32,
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
        canonical_root: &Path,
        network_connects: &mut BTreeSet<String>,
        total_events: &mut usize,
    ) {
        let mut hdr = [0u8; 16];
        if read_remote_bytes(tid, msg_ptr, &mut hdr) {
            let name_ptr = u64::from_ne_bytes(hdr[0..8].try_into().unwrap());
            let name_len = u32::from_ne_bytes(hdr[8..12].try_into().unwrap()) as u64;
            if name_ptr != 0 && name_len > 0 {
                *total_events += 1;
                if let Some(ep) = read_remote_sockaddr(tid, name_ptr, name_len, canonical_root) {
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

    fn check_external_fd_write(
        tid: libc::pid_t,
        fd: i32,
        canonical_root: &Path,
        allow_ephemeral_tmp: bool,
        external_writes: &mut BTreeSet<String>,
    ) {
        match fs::read_link(format!("/proc/{}/fd/{}", tid, fd)) {
            Ok(target) => {
                let t_str = target.to_string_lossy();
                if t_str.starts_with("pipe:[") || t_str.starts_with("socket:[") {
                    return;
                }
                if is_external_write_path_opts(&t_str, canonical_root, allow_ephemeral_tmp) {
                    external_writes.insert(t_str.into_owned());
                }
            }
            Err(_) => {
                // Fail closed if tracee made /proc/<tid>/fd unreadable (e.g. non-dumpable)
                external_writes.insert(format!("<unreadable-proc-fd:tid={},fd={}>", tid, fd));
            }
        }
    }

    enum TraceeResolution {
        SafeStdioPipe,
        Path(String),
    }

    fn check_external_write(
        tid: libc::pid_t,
        dirfd: i32,
        raw_path: &str,
        canonical_root: &Path,
        allow_ephemeral_tmp: bool,
        external_writes: &mut BTreeSet<String>,
    ) {
        let joined = match resolve_for_tid(tid, dirfd, raw_path) {
            Ok(p) => p,
            Err(tag) => {
                external_writes.insert(tag);
                return;
            }
        };
        match resolve_tracee_hop_by_hop(tid, &joined) {
            TraceeResolution::SafeStdioPipe => {}
            TraceeResolution::Path(real_path) => {
                if is_external_write_path_opts(&real_path, canonical_root, allow_ephemeral_tmp) {
                    external_writes.insert(real_path);
                }
            }
        }
    }

    /// Strict left-to-right `path_resolution(7)` walker in the TRACEE's `/proc/<tid>` context.
    /// Never collapses `..` lexically before expanding preceding symlinks, and fails closed
    /// on unreadable `/proc/<tid>/fd/*` entries.
    fn resolve_tracee_hop_by_hop(tid: libc::pid_t, start_path: &Path) -> TraceeResolution {
        let mut pending: VecDeque<OsString> = VecDeque::new();
        for comp in start_path.components() {
            match comp {
                Component::Normal(seg) => pending.push_back(seg.to_os_string()),
                Component::ParentDir => pending.push_back(OsString::from("..")),
                Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            }
        }

        let mut resolved: Vec<OsString> = Vec::new();
        let mut hops: usize = 0;

        let build_path = |parts: &[OsString]| -> PathBuf {
            let mut pb = PathBuf::from("/");
            for p in parts {
                pb.push(p);
            }
            pb
        };

        while let Some(comp) = pending.pop_front() {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                resolved.pop();
                continue;
            }

            resolved.push(comp);

            // Rewrite magic /dev/std*, /dev/fd, /proc/self, /proc/thread-self into /proc/<tid>/*
            if resolved.len() == 2 && resolved[0] == "dev" {
                let fd_opt = match resolved[1].to_str() {
                    Some("stdin") => Some("0"),
                    Some("stdout") => Some("1"),
                    Some("stderr") => Some("2"),
                    _ => None,
                };
                if let Some(fd_num) = fd_opt {
                    resolved.clear();
                    resolved.push(OsString::from("proc"));
                    resolved.push(OsString::from(tid.to_string()));
                    resolved.push(OsString::from("fd"));
                    resolved.push(OsString::from(fd_num));
                } else if resolved[1] == "fd" {
                    resolved.clear();
                    resolved.push(OsString::from("proc"));
                    resolved.push(OsString::from(tid.to_string()));
                    resolved.push(OsString::from("fd"));
                    continue;
                }
            } else if resolved.len() == 2
                && resolved[0] == "proc"
                && (resolved[1] == "self" || resolved[1] == "thread-self")
            {
                resolved[1] = OsString::from(tid.to_string());
                continue;
            }

            // Strip /proc/<pid>/root
            if resolved.len() == 3
                && resolved[0] == "proc"
                && resolved[2] == "root"
                && resolved[1]
                    .to_str()
                    .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
            {
                resolved.clear();
                continue;
            }

            // Resolve /proc/<pid>/fd/<n> directly in kernel context
            if resolved.len() == 4
                && resolved[0] == "proc"
                && resolved[2] == "fd"
                && resolved[1]
                    .to_str()
                    .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
            {
                let target_pid = resolved[1].to_string_lossy().into_owned();
                let fd_str = resolved[3].to_string_lossy().into_owned();
                match fs::read_link(format!("/proc/{}/fd/{}", target_pid, fd_str)) {
                    Ok(link_target) => {
                        let lt = link_target.to_string_lossy();
                        if pending.is_empty()
                            && matches!(fd_str.as_str(), "0" | "1" | "2")
                            && (lt.starts_with("pipe:[") || lt.starts_with("socket:["))
                        {
                            return TraceeResolution::SafeStdioPipe;
                        }
                        if !link_target.is_absolute() {
                            return TraceeResolution::Path(lt.into_owned());
                        }
                        hops += 1;
                        if hops > 40 {
                            return TraceeResolution::Path("<symlink-loop>".to_string());
                        }
                        resolved.clear();
                        let mut target_comps: Vec<OsString> = Vec::new();
                        for tc in link_target.components() {
                            match tc {
                                Component::Normal(s) => target_comps.push(s.to_os_string()),
                                Component::ParentDir => target_comps.push(OsString::from("..")),
                                _ => {}
                            }
                        }
                        for tc in target_comps.into_iter().rev() {
                            pending.push_front(tc);
                        }
                        continue;
                    }
                    Err(_) => {
                        return TraceeResolution::Path(format!(
                            "<unreadable-proc-fd:/proc/{}/fd/{}>",
                            target_pid, fd_str
                        ));
                    }
                }
            }

            // Skip symlink checks on /proc itself or /proc/<pid> pseudo-dirs
            if resolved[0] == "proc" && resolved.len() <= 3 {
                continue;
            }

            let cur_path = build_path(&resolved);
            if let Ok(meta) = fs::symlink_metadata(&cur_path)
                && meta.file_type().is_symlink()
            {
                hops += 1;
                if hops > 40 {
                    return TraceeResolution::Path("<symlink-loop>".to_string());
                }
                match fs::read_link(&cur_path) {
                    Ok(target) => {
                        resolved.pop();
                        if target.is_absolute() {
                            resolved.clear();
                        }
                        let mut target_comps: Vec<OsString> = Vec::new();
                        for tc in target.components() {
                            match tc {
                                Component::Normal(s) => target_comps.push(s.to_os_string()),
                                Component::ParentDir => target_comps.push(OsString::from("..")),
                                _ => {}
                            }
                        }
                        for tc in target_comps.into_iter().rev() {
                            pending.push_front(tc);
                        }
                    }
                    Err(_) => {
                        return TraceeResolution::Path(format!(
                            "<unreadable-symlink:{}>",
                            cur_path.display()
                        ));
                    }
                }
            }
        }

        TraceeResolution::Path(build_path(&resolved).to_string_lossy().into_owned())
    }

    /// Joins `raw_path` with tracee's cwd or dirfd WITHOUT premature `normalize_lexical`,
    /// failing closed if `/proc/<tid>/{cwd,fd}` is unreadable (e.g. non-dumpable tracee).
    fn resolve_for_tid(tid: libc::pid_t, dirfd: i32, raw_path: &str) -> Result<PathBuf, String> {
        if raw_path.starts_with('/') {
            return Ok(PathBuf::from(raw_path));
        }
        let base: PathBuf = if dirfd == AT_FDCWD_I32 {
            fs::read_link(format!("/proc/{}/cwd", tid))
                .map_err(|_| format!("<unreadable-proc-cwd:tid={}>", tid))?
        } else {
            fs::read_link(format!("/proc/{}/fd/{}", tid, dirfd))
                .map_err(|_| format!("<unreadable-proc-fd:tid={},fd={}>", tid, dirfd))?
        };
        Ok(base.join(raw_path))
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

    fn read_remote_sockaddr(
        tid: libc::pid_t,
        addr: u64,
        len: u64,
        canonical_root: &Path,
    ) -> Option<String> {
        if addr == 0 || len < 2 {
            return None;
        }
        let read_len = (len as usize).min(110); // covers full sockaddr_un (2 + 108 bytes)
        let mut buf = [0u8; 110];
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
        } else if family == libc::AF_UNIX && read_len > 2 {
            let path_bytes = &buf[2..read_len];
            let sun = if path_bytes[0] == 0 {
                // Abstract Unix socket
                let end = path_bytes[1..]
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(path_bytes.len() - 1);
                format!("@{}", String::from_utf8_lossy(&path_bytes[1..1 + end]))
            } else {
                let end = path_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(path_bytes.len());
                String::from_utf8_lossy(&path_bytes[..end]).into_owned()
            };
            if sun.is_empty() || sun == "/var/run/nscd/socket" {
                None
            } else if sun.starts_with('@') || sun.starts_with('\0') {
                Some(format!("AF_UNIX:{}", sun))
            } else {
                match resolve_for_tid(tid, AT_FDCWD_I32, &sun) {
                    Ok(joined) => match resolve_tracee_hop_by_hop(tid, &joined) {
                        TraceeResolution::SafeStdioPipe => None,
                        TraceeResolution::Path(real) => {
                            if is_external_unix_socket(&real, canonical_root) {
                                Some(format!("AF_UNIX:{}", real))
                            } else {
                                None
                            }
                        }
                    },
                    Err(tag) => Some(format!("AF_UNIX:{}", tag)),
                }
            }
        } else if family == libc::AF_PACKET {
            Some("AF_PACKET".to_string())
        } else if family == AF_VSOCK {
            Some("AF_VSOCK".to_string())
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
