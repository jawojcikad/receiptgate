#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_x86_64 {
    use crate::runner::{
        ExecOutcome, LiveStreamState, ResourceUsage, close_inherited_fds_on_exec,
        decode_wait_status, drain_stream_live, timeval_to_ms,
    };
    use crate::trace::{
        SyscallAudit, compute_audit_sha256, extract_loader_target_os, is_dynamic_loader_name,
        is_external_unix_socket_os, is_external_write_path_os, is_proc_or_dev_fd_path,
        resolve_left_to_right_os,
    };
    use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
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
    const SYS_CLONE: u64 = 56;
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
    const SYS_PIVOT_ROOT: u64 = 155;
    const SYS_PRCTL: u64 = 157;
    const PR_SET_DUMPABLE: u64 = 4;
    const SYS_CHROOT: u64 = 161;
    const SYS_MOUNT: u64 = 165;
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
    const SYS_UNSHARE: u64 = 272;
    const SYS_UTIMENSAT: u64 = 280;
    const SYS_SENDMMSG: u64 = 307;
    const SYS_SETNS: u64 = 308;
    const SYS_RENAMEAT2: u64 = 316;
    const SYS_EXECVEAT: u64 = 322;
    const SYS_IO_URING_SETUP: u64 = 425;
    const SYS_IO_URING_ENTER: u64 = 426;
    const SYS_MOVE_MOUNT: u64 = 429;
    const SYS_CLONE3: u64 = 435;
    const SYS_OPENAT2: u64 = 437;
    const SYS_FCHMODAT2: u64 = 452;

    const CLONE_NS_MASK: u64 =
        (libc::CLONE_NEWNS as u64) | (libc::CLONE_NEWUSER as u64) | (libc::CLONE_NEWNET as u64);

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
            let argv_os: Vec<OsString> = argv.iter().map(OsString::from).collect();
            let init_tids: HashSet<libc::pid_t> = [root_pid].into_iter().collect();
            match fs::read_link(format!("/proc/{}/exe", root_pid)) {
                Ok(p) => {
                    let root_exe = p.to_string_lossy().into_owned();
                    record_exec_with_loader(
                        root_pid,
                        &root_exe,
                        &argv_os,
                        false,
                        &init_tids,
                        &mut execs,
                    );
                }
                Err(_) => {
                    execs.insert("<unreadable-proc-exe>".to_string());
                }
            }
            // Also record invoked argv[0] so #! scripts (e.g. ./pip3) match deny_exec by basename!
            if !argv[0].is_empty() {
                let invoked =
                    resolve_left_to_right_os(Path::new(&argv[0]), &canonical_root, false, true);
                let inv_s = invoked.to_string_lossy().into_owned();
                if is_proc_or_dev_fd_path(&inv_s) {
                    execs.insert(format!("<unresolvable-fd-exec:{}>", inv_s));
                } else {
                    execs.insert(inv_s);
                }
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
                            &known_tids,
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
                        // On multithreaded execve(), Linux changes TID -> TGID and supplies the
                        // former thread's TID via PTRACE_GETEVENTMSG — merge both pending entries!
                        let mut former_tid_raw: libc::c_ulong = 0;
                        let former_tid = if unsafe {
                            libc::ptrace(
                                libc::PTRACE_GETEVENTMSG,
                                tid,
                                0,
                                &mut former_tid_raw as *mut libc::c_ulong,
                            )
                        } == 0
                            && former_tid_raw > 0
                        {
                            Some(former_tid_raw as libc::pid_t)
                        } else {
                            None
                        };
                        let mut invoked_list = pending_exec.remove(&tid).unwrap_or_default();
                        if let Some(ft) = former_tid
                            && ft != tid
                        {
                            if let Some(mut extra) = pending_exec.remove(&ft) {
                                invoked_list.append(&mut extra);
                            }
                            known_tids.remove(&ft);
                            initial_stop_seen.remove(&ft);
                        }
                        if active_audit && bwrap_pid != Some(tid) {
                            total_events += 1;
                            for inv in invoked_list {
                                execs.insert(inv);
                            }
                            match fs::read_link(format!("/proc/{}/exe", tid)) {
                                Ok(exe) => {
                                    let exe_s = exe.to_string_lossy().into_owned();
                                    let cmdline = read_proc_cmdline(tid);
                                    record_exec_with_loader(
                                        tid,
                                        &exe_s,
                                        &cmdline,
                                        skip_bwrap_bootstrap,
                                        &known_tids,
                                        &mut execs,
                                    );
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
        tid: libc::pid_t,
        exe: &str,
        argv: &[OsString],
        use_proc_root: bool,
        known_tids: &HashSet<libc::pid_t>,
        execs: &mut BTreeSet<String>,
    ) {
        execs.insert(exe.to_string());
        if is_dynamic_loader_name(exe) {
            if let Some(target) = extract_loader_target_os(argv) {
                match resolve_for_tid(tid, AT_FDCWD_I32, &target) {
                    Ok(joined) => {
                        match resolve_tracee_hop_by_hop(
                            tid,
                            &joined,
                            true,
                            use_proc_root,
                            known_tids,
                        ) {
                            TraceeResolution::SafeStdioPipe => {
                                execs.insert("<unresolvable-fd-exec:stdio>".to_string());
                            }
                            TraceeResolution::FailClosed(tag) => {
                                execs.insert(tag);
                            }
                            TraceeResolution::Path(real) => {
                                let real_s = real.to_string_lossy().into_owned();
                                if is_proc_or_dev_fd_path(&real_s) {
                                    execs.insert(format!("<unresolvable-fd-exec:{}>", real_s));
                                } else {
                                    execs.insert(real_s);
                                }
                            }
                        }
                    }
                    Err(tag) => {
                        execs.insert(tag);
                    }
                }
            } else if argv.is_empty() {
                execs.insert("<unreadable-proc-cmdline>".to_string());
            }
        }
    }

    /// Reads `/proc/<tid>/cmdline` preserving BOTH raw non-UTF-8 bytes AND empty arguments (`""`)
    /// so `--library-path "" /usr/bin/curl` never shifts arguments!
    fn read_proc_cmdline(tid: libc::pid_t) -> Vec<OsString> {
        let Ok(bytes) = fs::read(format!("/proc/{}/cmdline", tid)) else {
            return Vec::new();
        };
        if bytes.is_empty() {
            return Vec::new();
        }
        let trimmed = bytes.strip_suffix(&[0]).unwrap_or(&bytes);
        trimmed
            .split(|&b| b == 0)
            .map(|p| OsString::from_vec(p.to_vec()))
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
        known_tids: &HashSet<libc::pid_t>,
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
        let use_proc_root = skip_bwrap_bootstrap;

        match info.nr {
            SYS_EXECVE => {
                if let Some(raw) = read_remote_cstr(tid, info.args[0]) {
                    let mut paths = Vec::new();
                    match resolve_for_tid(tid, AT_FDCWD_I32, &raw) {
                        Ok(joined) => {
                            paths.push(joined.to_string_lossy().into_owned());
                            match resolve_tracee_hop_by_hop(
                                tid,
                                &joined,
                                true,
                                use_proc_root,
                                known_tids,
                            ) {
                                TraceeResolution::SafeStdioPipe => {
                                    paths.push("<unresolvable-fd-exec:stdio>".to_string());
                                }
                                TraceeResolution::FailClosed(tag) => paths.push(tag),
                                TraceeResolution::Path(real) => {
                                    let rs = real.to_string_lossy().into_owned();
                                    if is_proc_or_dev_fd_path(&rs) {
                                        paths.push(format!("<unresolvable-fd-exec:{}>", rs));
                                    } else {
                                        paths.push(rs);
                                    }
                                }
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
                            paths.push(joined.to_string_lossy().into_owned());
                            let follow = (flags & libc::AT_SYMLINK_NOFOLLOW) == 0;
                            match resolve_tracee_hop_by_hop(
                                tid,
                                &joined,
                                follow,
                                use_proc_root,
                                known_tids,
                            ) {
                                TraceeResolution::SafeStdioPipe => {
                                    paths.push("<unresolvable-fd-exec:stdio>".to_string());
                                }
                                TraceeResolution::FailClosed(tag) => paths.push(tag),
                                TraceeResolution::Path(real) => {
                                    let rs = real.to_string_lossy().into_owned();
                                    if is_proc_or_dev_fd_path(&rs) {
                                        paths.push(format!("<unresolvable-fd-exec:{}>", rs));
                                    } else {
                                        paths.push(rs);
                                    }
                                }
                            }
                        }
                        Err(tag) => paths.push(tag),
                    }
                }
                pending_exec.insert(tid, paths);
            }
            SYS_MOUNT | SYS_MOVE_MOUNT | SYS_PIVOT_ROOT | SYS_CHROOT | SYS_UNSHARE | SYS_SETNS => {
                // Fail closed: private mount/user/net namespaces or chroot desync tracer path views!
                *total_events += 1;
                let tag = "<namespace-or-mount-bypass>".to_string();
                execs.insert(tag.clone());
                network_connects.insert(tag.clone());
                external_writes.insert(tag);
            }
            SYS_CLONE if (info.args[0] & CLONE_NS_MASK) != 0 => {
                *total_events += 1;
                let tag = "<namespace-or-mount-bypass>".to_string();
                execs.insert(tag.clone());
                network_connects.insert(tag.clone());
                external_writes.insert(tag);
            }
            SYS_CLONE3 => {
                let mut flags_buf = [0u8; 8];
                let flags = if read_remote_bytes(tid, info.args[0], &mut flags_buf) {
                    u64::from_ne_bytes(flags_buf)
                } else {
                    CLONE_NS_MASK // fail closed if clone_args unreadable
                };
                if (flags & CLONE_NS_MASK) != 0 {
                    *total_events += 1;
                    let tag = "<namespace-or-mount-bypass>".to_string();
                    execs.insert(tag.clone());
                    network_connects.insert(tag.clone());
                    external_writes.insert(tag);
                }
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
                if let Some(ep) = read_remote_sockaddr(
                    tid,
                    info.args[1],
                    info.args[2],
                    canonical_root,
                    use_proc_root,
                    known_tids,
                ) {
                    network_connects.insert(ep);
                }
            }
            SYS_LISTEN => {
                *total_events += 1;
                network_connects.insert("listen(socket)".to_string());
            }
            SYS_SENDTO if info.args[4] != 0 && info.args[5] > 0 => {
                *total_events += 1;
                if let Some(ep) = read_remote_sockaddr(
                    tid,
                    info.args[4],
                    info.args[5],
                    canonical_root,
                    use_proc_root,
                    known_tids,
                ) {
                    network_connects.insert(ep);
                }
            }
            SYS_SENDMSG if info.args[1] != 0 => {
                inspect_msghdr(
                    tid,
                    info.args[1],
                    canonical_root,
                    use_proc_root,
                    known_tids,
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
                    inspect_msghdr(
                        tid,
                        elem_ptr,
                        canonical_root,
                        use_proc_root,
                        known_tids,
                        network_connects,
                        total_events,
                    );
                }
            }
            SYS_OPEN => {
                *total_events += 1;
                let flags = info.args[1] as i32;
                if is_open_write_flags(flags)
                    && let Some(p) = read_remote_cstr(tid, info.args[0])
                {
                    let follow = (flags & libc::O_NOFOLLOW) == 0;
                    check_external_write(
                        tid,
                        AT_FDCWD_I32,
                        &p,
                        follow,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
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
                    let follow = (flags & libc::O_NOFOLLOW) == 0;
                    check_external_write(
                        tid,
                        info.args[0] as i32,
                        &p,
                        follow,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
                        external_writes,
                    );
                }
            }
            SYS_OPENAT2 => {
                *total_events += 1;
                const RESOLVE_IN_ROOT: u64 = 0x10;
                let mut how_buf = [0u8; 24];
                if !read_remote_bytes(tid, info.args[2], &mut how_buf) {
                    external_writes.insert("<unreadable-openat2-how>".to_string());
                    return;
                }
                let flags = u64::from_ne_bytes(how_buf[0..8].try_into().unwrap()) as i32;
                let resolve = u64::from_ne_bytes(how_buf[16..24].try_into().unwrap());
                if is_open_write_flags(flags)
                    && let Some(p) = read_remote_cstr(tid, info.args[1])
                {
                    let dirfd = info.args[0] as i32;
                    let follow = (flags & libc::O_NOFOLLOW) == 0;
                    if (resolve & RESOLVE_IN_ROOT) != 0 && dirfd != AT_FDCWD_I32 {
                        // Under RESOLVE_IN_ROOT, leading `/` and `..` are rooted at dirfd!
                        match fs::read_link(format!("/proc/{}/fd/{}", tid, dirfd)) {
                            Ok(base) => {
                                let raw_b = p.as_bytes();
                                let trimmed = raw_b
                                    .iter()
                                    .position(|&b| b != b'/')
                                    .map(|idx| OsString::from_vec(raw_b[idx..].to_vec()))
                                    .unwrap_or_default();
                                if is_external_write_path_os(
                                    &base,
                                    canonical_root,
                                    allow_ephemeral_tmp,
                                ) {
                                    external_writes
                                        .insert(base.join(&trimmed).to_string_lossy().into_owned());
                                }
                            }
                            Err(_) => {
                                external_writes
                                    .insert(format!("<unreadable-proc-fd:tid={},fd={}>", tid, dirfd));
                            }
                        }
                    } else {
                        check_external_write(
                            tid,
                            dirfd,
                            &p,
                            follow,
                            canonical_root,
                            allow_ephemeral_tmp,
                            use_proc_root,
                            known_tids,
                            external_writes,
                        );
                    }
                }
            }
            SYS_CREAT | SYS_TRUNCATE | SYS_MKDIR | SYS_RMDIR | SYS_CHMOD | SYS_CHOWN
            | SYS_MKNOD | SYS_SETXATTR | SYS_REMOVEXATTR | SYS_UTIME | SYS_UTIMES => {
                *total_events += 1;
                if let Some(p) = read_remote_cstr(tid, info.args[0]) {
                    check_external_write(
                        tid,
                        AT_FDCWD_I32,
                        &p,
                        true,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
                        external_writes,
                    );
                }
            }
            SYS_UNLINK | SYS_LCHOWN | SYS_LSETXATTR | SYS_LREMOVEXATTR => {
                *total_events += 1;
                if let Some(p) = read_remote_cstr(tid, info.args[0]) {
                    check_external_write(
                        tid,
                        AT_FDCWD_I32,
                        &p,
                        false,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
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
            SYS_UNLINKAT => {
                *total_events += 1;
                if let Some(p) = read_remote_cstr(tid, info.args[1]) {
                    check_external_write(
                        tid,
                        info.args[0] as i32,
                        &p,
                        false,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
                        external_writes,
                    );
                }
            }
            SYS_MKDIRAT | SYS_MKNODAT | SYS_FUTIMESAT => {
                *total_events += 1;
                if let Some(p) = read_remote_cstr(tid, info.args[1]) {
                    check_external_write(
                        tid,
                        info.args[0] as i32,
                        &p,
                        true,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
                        external_writes,
                    );
                }
            }
            SYS_FCHOWNAT => {
                *total_events += 1;
                let follow = (info.args[4] as i32 & libc::AT_SYMLINK_NOFOLLOW) == 0;
                if let Some(p) = read_remote_cstr(tid, info.args[1]) {
                    check_external_write(
                        tid,
                        info.args[0] as i32,
                        &p,
                        follow,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
                        external_writes,
                    );
                }
            }
            SYS_FCHMODAT | SYS_FCHMODAT2 => {
                *total_events += 1;
                let follow = (info.args[3] as i32 & libc::AT_SYMLINK_NOFOLLOW) == 0;
                if let Some(p) = read_remote_cstr(tid, info.args[1]) {
                    check_external_write(
                        tid,
                        info.args[0] as i32,
                        &p,
                        follow,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
                        external_writes,
                    );
                }
            }
            SYS_UTIMENSAT => {
                *total_events += 1;
                if info.args[1] != 0 {
                    let follow = (info.args[3] as i32 & libc::AT_SYMLINK_NOFOLLOW) == 0;
                    if let Some(p) = read_remote_cstr(tid, info.args[1]) {
                        check_external_write(
                            tid,
                            info.args[0] as i32,
                            &p,
                            follow,
                            canonical_root,
                            allow_ephemeral_tmp,
                            use_proc_root,
                            known_tids,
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
                            false,
                            canonical_root,
                            allow_ephemeral_tmp,
                            use_proc_root,
                            known_tids,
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
                        false,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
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
                        false,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
                        external_writes,
                    );
                }
            }
            SYS_RENAMEAT | SYS_RENAMEAT2 => {
                *total_events += 1;
                if let Some(p1) = read_remote_cstr(tid, info.args[1]) {
                    check_external_write(
                        tid,
                        info.args[0] as i32,
                        &p1,
                        false,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
                        external_writes,
                    );
                }
                if let Some(p2) = read_remote_cstr(tid, info.args[3]) {
                    check_external_write(
                        tid,
                        info.args[2] as i32,
                        &p2,
                        false,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
                        external_writes,
                    );
                }
            }
            SYS_LINKAT => {
                *total_events += 1;
                let follow_src = (info.args[4] as i32 & libc::AT_SYMLINK_FOLLOW) != 0;
                if let Some(p1) = read_remote_cstr(tid, info.args[1]) {
                    check_external_write(
                        tid,
                        info.args[0] as i32,
                        &p1,
                        follow_src,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
                        external_writes,
                    );
                }
                if let Some(p2) = read_remote_cstr(tid, info.args[3]) {
                    check_external_write(
                        tid,
                        info.args[2] as i32,
                        &p2,
                        false,
                        canonical_root,
                        allow_ephemeral_tmp,
                        use_proc_root,
                        known_tids,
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
        use_proc_root: bool,
        known_tids: &HashSet<libc::pid_t>,
        network_connects: &mut BTreeSet<String>,
        total_events: &mut usize,
    ) {
        let mut hdr = [0u8; 16];
        if read_remote_bytes(tid, msg_ptr, &mut hdr) {
            let name_ptr = u64::from_ne_bytes(hdr[0..8].try_into().unwrap());
            let name_len = u32::from_ne_bytes(hdr[8..12].try_into().unwrap()) as u64;
            if name_ptr != 0 && name_len > 0 {
                *total_events += 1;
                if let Some(ep) = read_remote_sockaddr(
                    tid,
                    name_ptr,
                    name_len,
                    canonical_root,
                    use_proc_root,
                    known_tids,
                ) {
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
                let t_bytes = target.as_os_str().as_bytes();
                if t_bytes.starts_with(b"pipe:[") || t_bytes.starts_with(b"socket:[") {
                    return;
                }
                if is_external_write_path_os(&target, canonical_root, allow_ephemeral_tmp) {
                    external_writes.insert(target.to_string_lossy().into_owned());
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
        FailClosed(String),
        Path(PathBuf),
    }

    #[allow(clippy::too_many_arguments)]
    fn check_external_write(
        tid: libc::pid_t,
        dirfd: i32,
        raw_path: &OsStr,
        follow_final: bool,
        canonical_root: &Path,
        allow_ephemeral_tmp: bool,
        use_proc_root: bool,
        known_tids: &HashSet<libc::pid_t>,
        external_writes: &mut BTreeSet<String>,
    ) {
        let joined = match resolve_for_tid(tid, dirfd, raw_path) {
            Ok(p) => p,
            Err(tag) => {
                external_writes.insert(tag);
                return;
            }
        };
        match resolve_tracee_hop_by_hop(tid, &joined, follow_final, use_proc_root, known_tids) {
            TraceeResolution::SafeStdioPipe => {}
            TraceeResolution::FailClosed(tag) => {
                external_writes.insert(tag);
            }
            TraceeResolution::Path(real_path) => {
                if is_external_write_path_os(&real_path, canonical_root, allow_ephemeral_tmp) {
                    external_writes.insert(real_path.to_string_lossy().into_owned());
                }
            }
        }
    }

    /// Maps an inner-namespace PID (e.g. `1` inside `bwrap --unshare-pid --as-pid-1`) to its
    /// host TID via `/proc/<host_tid>/status` (`NSpid:`) so sandboxed `/proc/$$/fd/1` never
    /// probes host PID 1.
    fn resolve_ns_pid_to_host(
        ns_pid_str: &str,
        self_tid: libc::pid_t,
        known_tids: &HashSet<libc::pid_t>,
    ) -> Option<libc::pid_t> {
        let check_tid = |host_tid: libc::pid_t| -> bool {
            let Ok(status) = fs::read_to_string(format!("/proc/{}/status", host_tid)) else {
                return false;
            };
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("NSpid:") {
                    if let Some(inner_pid) = rest.split_whitespace().last() {
                        return inner_pid == ns_pid_str;
                    }
                    return false;
                }
            }
            false
        };
        if check_tid(self_tid) {
            return Some(self_tid);
        }
        known_tids
            .iter()
            .find(|&&t| t != self_tid && check_tid(t))
            .copied()
    }

    /// Strict left-to-right `path_resolution(7)` walker on raw `OsStr` bytes in the TRACEE's
    /// `/proc/<tid>` context (including `/proc/<tid>/root` when sandboxed, `/proc/<tid>/cwd`,
    /// `/proc/<tid>/exe`, `/proc/<tid>/fd/<n>`, trailing-slash deref, and `follow_final` semantics).
    fn resolve_tracee_hop_by_hop(
        tid: libc::pid_t,
        start_path: &Path,
        follow_final: bool,
        use_proc_root: bool,
        known_tids: &HashSet<libc::pid_t>,
    ) -> TraceeResolution {
        // Under POSIX/Linux path_resolution(7), a trailing `/` forces dereferencing the final symlink!
        let follow_final = follow_final || start_path.as_os_str().as_bytes().ends_with(b"/");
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
        let mut proc_pid_is_host = false;

        let build_path = |parts: &[OsString]| -> PathBuf {
            let mut pb = PathBuf::from("/");
            for p in parts {
                pb.push(p);
            }
            pb
        };

        let prepend_path = |pending: &mut VecDeque<OsString>, target: &Path| {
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
        };

        while let Some(comp) = pending.pop_front() {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                resolved.pop();
                if resolved.len() < 2 {
                    proc_pid_is_host = false;
                }
                continue;
            }

            resolved.push(comp);

            // Rewrite magic /dev/std*, /dev/fd, /proc/self, /proc/thread-self into host /proc/<tid>/*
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
                    proc_pid_is_host = true;
                } else if resolved[1] == "fd" {
                    resolved.clear();
                    resolved.push(OsString::from("proc"));
                    resolved.push(OsString::from(tid.to_string()));
                    resolved.push(OsString::from("fd"));
                    proc_pid_is_host = true;
                    continue;
                }
            } else if resolved.len() == 2
                && resolved[0] == "proc"
                && (resolved[1] == "self" || resolved[1] == "thread-self")
            {
                resolved[1] = OsString::from(tid.to_string());
                proc_pid_is_host = true;
                continue;
            }

            // Expand /proc/<pid>/{root,cwd,exe} in kernel context (mapping NS PIDs under --isolate!)
            if resolved.len() == 3
                && resolved[0] == "proc"
                && resolved[1]
                    .to_str()
                    .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
            {
                let raw_pid = resolved[1].to_string_lossy().into_owned();
                if resolved[2] == "root" {
                    resolved.clear();
                    proc_pid_is_host = false;
                    continue;
                }
                if resolved[2] == "cwd" || resolved[2] == "exe" {
                    let host_pid = if use_proc_root && !proc_pid_is_host {
                        match resolve_ns_pid_to_host(&raw_pid, tid, known_tids) {
                            Some(ht) => ht.to_string(),
                            None => {
                                return TraceeResolution::FailClosed(format!(
                                    "<unmapped-ns-pid:/proc/{}/{}>",
                                    raw_pid,
                                    resolved[2].to_string_lossy()
                                ));
                            }
                        }
                    } else {
                        raw_pid.clone()
                    };
                    let kind = resolved[2].to_string_lossy().into_owned();
                    match fs::read_link(format!("/proc/{}/{}", host_pid, kind)) {
                        Ok(link_target) => {
                            hops += 1;
                            if hops > 40 {
                                return TraceeResolution::FailClosed("<symlink-loop>".to_string());
                            }
                            resolved.clear();
                            proc_pid_is_host = false;
                            prepend_path(&mut pending, &link_target);
                            continue;
                        }
                        Err(_) => {
                            return TraceeResolution::FailClosed(format!(
                                "<unreadable-proc-{}:/proc/{}/{}>",
                                kind, raw_pid, kind
                            ));
                        }
                    }
                }
            }

            // Resolve /proc/<pid>/fd/<n> directly in kernel context (mapping NS PIDs under --isolate!)
            if resolved.len() == 4
                && resolved[0] == "proc"
                && resolved[2] == "fd"
                && resolved[1]
                    .to_str()
                    .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
            {
                let raw_pid = resolved[1].to_string_lossy().into_owned();
                let fd_str = resolved[3].to_string_lossy().into_owned();
                let host_pid = if use_proc_root && !proc_pid_is_host {
                    match resolve_ns_pid_to_host(&raw_pid, tid, known_tids) {
                        Some(ht) => ht.to_string(),
                        None => {
                            return TraceeResolution::FailClosed(format!(
                                "<unmapped-ns-pid:/proc/{}/fd/{}>",
                                raw_pid, fd_str
                            ));
                        }
                    }
                } else {
                    raw_pid.clone()
                };
                match fs::read_link(format!("/proc/{}/fd/{}", host_pid, fd_str)) {
                    Ok(link_target) => {
                        let lt_bytes = link_target.as_os_str().as_bytes();
                        if pending.is_empty()
                            && matches!(fd_str.as_str(), "0" | "1" | "2")
                            && (lt_bytes.starts_with(b"pipe:[")
                                || lt_bytes.starts_with(b"socket:["))
                        {
                            return TraceeResolution::SafeStdioPipe;
                        }
                        if !link_target.is_absolute() {
                            return TraceeResolution::Path(link_target);
                        }
                        hops += 1;
                        if hops > 40 {
                            return TraceeResolution::FailClosed("<symlink-loop>".to_string());
                        }
                        resolved.clear();
                        proc_pid_is_host = false;
                        prepend_path(&mut pending, &link_target);
                        continue;
                    }
                    Err(_) => {
                        return TraceeResolution::FailClosed(format!(
                            "<unreadable-proc-fd:/proc/{}/fd/{}>",
                            raw_pid, fd_str
                        ));
                    }
                }
            }

            // Skip symlink checks on /proc itself or /proc/<pid> pseudo-dirs
            if resolved[0] == "proc" && resolved.len() <= 3 {
                continue;
            }

            if follow_final || !pending.is_empty() {
                let cur_path = build_path(&resolved);
                let probe_path = if use_proc_root {
                    let mut p = PathBuf::from(format!("/proc/{}/root", tid));
                    for part in &resolved {
                        p.push(part);
                    }
                    p
                } else {
                    cur_path.clone()
                };
                if let Ok(meta) = fs::symlink_metadata(&probe_path)
                    && meta.file_type().is_symlink()
                {
                    hops += 1;
                    if hops > 40 {
                        return TraceeResolution::FailClosed("<symlink-loop>".to_string());
                    }
                    match fs::read_link(&probe_path) {
                        Ok(target) => {
                            resolved.pop();
                            if target.is_absolute() {
                                resolved.clear();
                            }
                            prepend_path(&mut pending, &target);
                        }
                        Err(_) => {
                            return TraceeResolution::FailClosed(format!(
                                "<unreadable-symlink:{}>",
                                cur_path.display()
                            ));
                        }
                    }
                }
            }
        }

        TraceeResolution::Path(build_path(&resolved))
    }

    /// Joins `raw_path` with tracee's cwd or dirfd on raw `OsStr` bytes WITHOUT premature
    /// `normalize_lexical`, failing closed if `/proc/<tid>/{cwd,fd}` is unreadable.
    fn resolve_for_tid(tid: libc::pid_t, dirfd: i32, raw_path: &OsStr) -> Result<PathBuf, String> {
        if raw_path.as_bytes().first() == Some(&b'/') {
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

    fn read_remote_cstr(tid: libc::pid_t, addr: u64) -> Option<OsString> {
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
                    return Some(OsString::from_vec(collected));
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
                    return Some(OsString::from_vec(collected));
                }
                collected.extend_from_slice(&word_buf);
                offset += 8;
            }
        }
        if collected.is_empty() {
            None
        } else {
            Some(OsString::from_vec(collected))
        }
    }

    fn read_remote_sockaddr(
        tid: libc::pid_t,
        addr: u64,
        len: u64,
        canonical_root: &Path,
        use_proc_root: bool,
        known_tids: &HashSet<libc::pid_t>,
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
            if path_bytes[0] == 0 {
                // Linux abstract Unix sockets are length-delimited (NOT NUL-terminated!):
                // leading/embedded NUL bytes like `\0\0name` are valid abstract names!
                if path_bytes.len() <= 1 {
                    return None; // autobind
                }
                let mut formatted = String::with_capacity(path_bytes.len());
                for &b in &path_bytes[1..] {
                    if b == 0 {
                        formatted.push_str("\\0");
                    } else if b.is_ascii_graphic() || b == b' ' {
                        formatted.push(b as char);
                    } else {
                        formatted.push_str(&format!("\\x{:02x}", b));
                    }
                }
                return Some(format!("AF_UNIX:@{}", formatted));
            }
            let end = path_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(path_bytes.len());
            let raw_bytes = &path_bytes[..end];
            if raw_bytes.is_empty() || raw_bytes == b"/var/run/nscd/socket" {
                return None;
            }
            let sun_os = OsString::from_vec(raw_bytes.to_vec());
            match resolve_for_tid(tid, AT_FDCWD_I32, &sun_os) {
                Ok(joined) => match resolve_tracee_hop_by_hop(
                    tid,
                    &joined,
                    true,
                    use_proc_root,
                    known_tids,
                ) {
                    TraceeResolution::SafeStdioPipe => None,
                    TraceeResolution::FailClosed(tag) => Some(format!("AF_UNIX:{}", tag)),
                    TraceeResolution::Path(real) => {
                        if is_external_unix_socket_os(&real, canonical_root) {
                            Some(format!("AF_UNIX:{}", real.to_string_lossy()))
                        } else {
                            None
                        }
                    }
                },
                Err(tag) => Some(format!("AF_UNIX:{}", tag)),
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
