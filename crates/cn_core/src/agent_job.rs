//! Everything the AGENT starts dies with the app — even when the app crashes.
//!
//!
//! Windows: every process the agent starts (ShellExec, RunTests, the CodeMap scan,
//! MCP connectors) is
//! assigned to one Job Object created with `KILL_ON_JOB_CLOSE`. The app holds the
//! only handle to it (not inheritable), so when the app process ends — exit, crash
//! or kill — the OS closes that handle and terminates every process in the job,
//! including grandchildren the shells spawned (they inherit the job).
//!
//! Deliberately NOT the whole app: anything the app itself launches for the user
//! — a browser opened for a link or sign-in, the updater — must outlive it.
//!
//! Linux / macOS (opt-in: [`enable_process_groups`], called by the desktop host,
//! so the CLI that shares this crate keeps normal Ctrl-C delivery to its
//! children): [`prepare`] puts each agent command in its OWN process group, and on
//! Linux sets `PR_SET_PDEATHSIG` so the group leader dies with the app even on a
//! hard crash. [`adopt`] records the group; [`kill_all`] (the host calls it when the
//! app exits) kills every recorded group, grandchildren included. Unix has no
//! kill-on-close job, so a hard crash leaves a leader's grandchildren running;
//! everything short of that is covered. Verified on Linux (WSL Ubuntu).

/// Put an agent-started child process (and its future descendants) under the
/// app-lifetime job. Best-effort: logs once if the job can't be created.
pub fn adopt(child: &tokio::process::Child) {
    #[cfg(windows)]
    if let Some(h) = child.raw_handle() {
        imp::adopt(windows::Win32::Foundation::HANDLE(h));
    }
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        unix::record(pid);
    }
}

/// [`adopt`] for a `std::process` child (the blocking workspace-map scan).
pub fn adopt_std(child: &std::process::Child) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        imp::adopt(windows::Win32::Foundation::HANDLE(child.as_raw_handle()));
    }
    #[cfg(unix)]
    unix::record(child.id());
}

/// Unix: opt in to process groups (see the module docs). The desktop host calls
/// this once at startup; without it [`prepare`] and [`kill_all`] do nothing.
pub fn enable_process_groups() {
    #[cfg(unix)]
    unix::ENABLED.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Before spawning an agent command: its own process group, and on Linux "die
/// when the app dies". No-op on Windows (the job covers it) and unless enabled.
pub fn prepare(cmd: &mut tokio::process::Command) {
    #[cfg(unix)]
    if unix::enabled() {
        cmd.process_group(0);
        // SAFETY: the closure runs in the forked child before exec and only makes
        // an async-signal-safe syscall.
        #[cfg(target_os = "linux")]
        unsafe {
            cmd.pre_exec(unix::die_with_parent);
        }
    }
    #[cfg(not(unix))]
    let _ = cmd;
}

/// [`prepare`] for a `std::process` command (the workspace-map scan).
pub fn prepare_std(cmd: &mut std::process::Command) {
    #[cfg(unix)]
    if unix::enabled() {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
        // SAFETY: as in `prepare`.
        #[cfg(target_os = "linux")]
        unsafe {
            cmd.pre_exec(unix::die_with_parent);
        }
    }
    #[cfg(not(unix))]
    let _ = cmd;
}

/// Kill an agent command AND what it started (a timeout, a user Stop). On Unix,
/// with process groups on, that is the child's whole group; `start_kill` alone
/// killed only the shell and left its `python …` running.
pub fn kill_tree(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        unix::kill_group_of(pid);
    }
    #[cfg(windows)]
    if let Some(pid) = child.id() {
        kill_windows_tree(pid);
    }
    let _ = child.start_kill();
}

/// `taskkill /F /T` on `pid`: the process and everything it started.
#[cfg(windows)]
fn kill_windows_tree(pid: u32) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

/// Kill every agent process group still alive (Unix; the host calls it as the
/// app exits). Windows needs nothing: closing the job kills its processes.
pub fn kill_all() {
    #[cfg(unix)]
    unix::kill_all();
}

#[cfg(unix)]
mod unix {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    pub(super) static ENABLED: AtomicBool = AtomicBool::new(false);
    /// Process-group ids of agent commands (each was its group's leader).
    static GROUPS: Mutex<Vec<i32>> = Mutex::new(Vec::new());

    pub(super) fn enabled() -> bool {
        ENABLED.load(Ordering::SeqCst)
    }

    /// Does process group `pgid` still have members?
    fn alive(pgid: i32) -> bool {
        // SAFETY: signal 0 only checks existence/permission.
        unsafe { libc::kill(-pgid, 0) == 0 }
    }

    pub(super) fn record(pid: u32) {
        if !enabled() {
            return;
        }
        let pgid = pid as i32;
        // Only a child that really leads its own group (prepared before spawn).
        // SAFETY: getpgid has no memory effects.
        if unsafe { libc::getpgid(pgid) } != pgid {
            return;
        }
        let mut g = GROUPS.lock().unwrap_or_else(|p| p.into_inner());
        // Drop groups that are gone, so a pgid number can't be killed after the
        // kernel hands it to an unrelated process group much later.
        g.retain(|&p| alive(p));
        g.push(pgid);
    }

    pub(super) fn kill_group_of(pid: u32) {
        let pgid = pid as i32;
        // SAFETY: plain syscalls; only a group this child leads.
        if enabled() && unsafe { libc::getpgid(pgid) } == pgid {
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
        }
    }

    pub(super) fn kill_all() {
        kill_matching(|_| true);
    }

    /// Kill (and forget) the recorded groups `pick` chooses.
    fn kill_matching(pick: impl Fn(i32) -> bool) {
        let chosen: Vec<i32> = {
            let mut g = GROUPS.lock().unwrap_or_else(|p| p.into_inner());
            let (chosen, kept): (Vec<i32>, Vec<i32>) = g.drain(..).partition(|p| pick(*p));
            *g = kept;
            chosen
        };
        for pgid in chosen {
            if alive(pgid) {
                // SAFETY: plain syscall; ESRCH (already gone) is fine.
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
            }
        }
    }

    /// In the forked child: SIGKILL me when the thread that spawned me dies (the
    /// app's runtime threads live as long as the app).
    #[cfg(target_os = "linux")]
    pub(super) fn die_with_parent() -> std::io::Result<()> {
        // SAFETY: prctl is async-signal-safe.
        unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
        Ok(())
    }

    /// `kill_all`'s path for one recorded group only. A test must not kill
    /// every group: other tests run their commands in the same process.
    #[cfg(test)]
    pub(super) fn kill_only(pgid: i32) {
        kill_matching(|p| p == pgid);
    }

    #[cfg(test)]
    pub(super) fn recorded() -> Vec<i32> {
        GROUPS.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

/// [`adopt`] by process id, for a child owned by a library that hands out only its
/// pid (an MCP connector's `TokioChildProcess`).
pub fn adopt_pid(pid: u32) {
    #[cfg(windows)]
    imp::adopt_pid(pid);
    #[cfg(not(windows))]
    let _ = pid;
}

#[cfg(windows)]
mod imp {
    use std::sync::OnceLock;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    struct Job(HANDLE);
    // SAFETY: a job HANDLE is a process-wide kernel handle; the Win32 job APIs
    // are thread-safe, and we never close it (the OS does, at process exit).
    unsafe impl Send for Job {}
    unsafe impl Sync for Job {}

    static JOB: OnceLock<Option<Job>> = OnceLock::new();

    /// A fresh `KILL_ON_JOB_CLOSE` job (not inheritable — `None` security
    /// attributes — so no child can keep it alive after the app is gone).
    pub(super) fn new_kill_on_close_job() -> Option<HANDLE> {
        // SAFETY: plain Win32 calls; `info` outlives the synchronous call.
        unsafe {
            let h = CreateJobObjectW(None, PCWSTR::null()).ok()?;
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .ok()?;
            Some(h)
        }
    }

    /// Cap the job's total committed memory at `memory_guard::JOB_SHARE` of
    /// physical memory: agent commands together can't take the whole machine (an
    /// allocation past it fails inside the command instead of freezing the
    /// computer). Best-effort: without it the watchdog still covers.
    fn cap_memory(h: HANDLE) {
        let mut sys = sysinfo::System::new();
        sys.refresh_memory();
        let total = sys.total_memory();
        if total == 0 {
            return;
        }
        let cap = (total as f64 * crate::memory_guard::JOB_SHARE) as usize;
        if set_memory_cap(h, cap) {
            log::info!("[agent_job] agent commands capped at {} MB of memory together", cap / (1024 * 1024));
        } else {
            log::warn!("[agent_job] couldn't cap agent commands' memory; the watchdog still covers");
        }
    }

    /// Limit the job's total committed memory to `cap` bytes.
    pub(super) fn set_memory_cap(h: HANDLE, cap: usize) -> bool {
        // SAFETY: plain Win32 call; `info` outlives the synchronous call.
        unsafe {
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.JobMemoryLimit = cap;
            SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .is_ok()
        }
    }

    fn job() -> Option<HANDLE> {
        JOB.get_or_init(|| {
            let j = new_kill_on_close_job();
            if j.is_none() {
                log::warn!("[agent_job] couldn't create the app-lifetime job; agent processes won't be cleaned up on a crash");
            }
            if let Some(h) = j {
                cap_memory(h);
            }
            j.map(Job)
        })
        .as_ref()
        .map(|j| j.0)
    }

    pub(super) fn adopt(process: HANDLE) {
        let Some(job) = job() else { return };
        // SAFETY: `process` is a live handle owned by the tokio Child we were given.
        if let Err(e) = unsafe { AssignProcessToJobObject(job, process) } {
            log::warn!("[agent_job] couldn't adopt an agent process: {e}");
        }
    }

    pub(super) fn adopt_pid(pid: u32) {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};
        // SAFETY: plain Win32 calls; the handle is closed before returning.
        unsafe {
            match OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid) {
                Ok(h) => {
                    adopt(h);
                    let _ = CloseHandle(h);
                }
                Err(e) => log::warn!("[agent_job] couldn't open process {pid} to adopt it: {e}"),
            }
        }
    }

    #[cfg(test)]
    pub(super) fn in_app_job(process: HANDLE) -> bool {
        use windows::core::BOOL;
        use windows::Win32::System::JobObjects::IsProcessInJob;
        let Some(job) = job() else { return false };
        let mut r = BOOL(0);
        // SAFETY: test-only; both handles are live, `r` outlives the call.
        unsafe { IsProcessInJob(process, Some(job), &mut r).is_ok() && r.as_bool() }
    }

    #[cfg(test)]
    pub(super) fn assign(job: HANDLE, process: HANDLE) -> bool {
        // SAFETY: test-only; both handles are live.
        unsafe { AssignProcessToJobObject(job, process).is_ok() }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};

    #[tokio::test]
    async fn kill_tree_takes_the_commands_children_with_it() {
        let marker = format!("cn_kill_tree_{}", std::process::id());
        let mut child = tokio::process::Command::new("cmd")
            .args(["/c", &format!("ping -n 60 127.0.0.1 > nul & rem {marker}")])
            .spawn()
            .expect("spawn");
        let shell = child.id().expect("pid");
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        let pings = || -> Vec<u32> {
            let out = std::process::Command::new("powershell")
                .args(["-NoProfile", "-Command", &format!("(Get-CimInstance Win32_Process -Filter \"ParentProcessId={shell}\").ProcessId")])
                .output()
                .expect("powershell");
            String::from_utf8_lossy(&out.stdout).split_whitespace().filter_map(|s| s.parse().ok()).collect()
        };
        let kids = pings();
        assert!(!kids.is_empty(), "the shell started no child");
        super::kill_tree(&mut child);
        let _ = child.wait().await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        for pid in kids {
            let out = std::process::Command::new("tasklist").args(["/FI", &format!("PID eq {pid}"), "/NH"]).output().unwrap();
            assert!(!String::from_utf8_lossy(&out.stdout).contains(&pid.to_string()), "child {pid} outlived kill_tree");
        }
    }

    /// `adopt` — what ShellExec / RunTests call on every spawn — really puts the
    /// child under the app-lifetime job.
    #[tokio::test]
    async fn adopt_puts_an_agent_process_in_the_app_job() {
        let mut child = tokio::process::Command::new("cmd").args(["/c", "ping -n 5 127.0.0.1 > nul"]).spawn().expect("spawn");
        let h = HANDLE(child.raw_handle().expect("handle"));
        assert!(!super::imp::in_app_job(h), "not in the job before adopt");
        super::adopt(&child);
        assert!(super::imp::in_app_job(h), "adopt must place it in the app job");
        let _ = child.kill().await;
    }

    /// The pid form (MCP connectors) and the std form (the CodeMap scan) land in
    /// the same job.
    #[tokio::test]
    async fn adopt_by_pid_and_std_child_use_the_app_job() {
        let mut by_pid = tokio::process::Command::new("cmd").args(["/c", "ping -n 5 127.0.0.1 > nul"]).spawn().expect("spawn");
        let h = HANDLE(by_pid.raw_handle().expect("handle"));
        super::adopt_pid(by_pid.id().expect("pid"));
        assert!(super::imp::in_app_job(h), "adopt_pid must place it in the app job");
        let _ = by_pid.kill().await;

        let mut std_child = std::process::Command::new("cmd").args(["/c", "ping -n 5 127.0.0.1 > nul"]).spawn().expect("spawn");
        super::adopt_std(&std_child);
        use std::os::windows::io::AsRawHandle;
        assert!(super::imp::in_app_job(HANDLE(std_child.as_raw_handle())), "adopt_std must place it in the app job");
        let _ = std_child.kill();
        let _ = std_child.wait();
    }

    /// The memory ceiling holds: a process in a job capped at 200 MB can't take
    /// 500 MB (the allocation fails inside it; the machine is untouched).
    #[tokio::test]
    async fn a_capped_job_refuses_a_big_allocation() {
        let job = super::imp::new_kill_on_close_job().expect("job");
        assert!(super::imp::set_memory_cap(job, 200 * 1024 * 1024), "cap set");
        let Ok(child) = tokio::process::Command::new("python")
            .args(["-c", "import time; time.sleep(1.5); x = bytearray(500 * 1024 * 1024); print('allocated')"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        else {
            eprintln!("SKIP: no python on PATH");
            return;
        };
        assert!(super::imp::assign(job, HANDLE(child.raw_handle().expect("handle"))), "assign to job");
        let out = child.wait_with_output().await.expect("wait");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && !stdout.contains("allocated"), "the allocation went through: {stdout} {stderr}");
        assert!(stderr.contains("MemoryError"), "{stderr}");
        // SAFETY: closing the test's own job handle.
        unsafe {
            let _ = CloseHandle(job);
        }
    }

    /// The guarantee this module exists for: when the job's handle closes (what
    /// the OS does when the app dies), a process in it — AND the grandchild it
    /// started — are terminated.
    #[tokio::test]
    async fn closing_the_job_kills_the_child_and_its_grandchild() {
        let job = super::imp::new_kill_on_close_job().expect("job");
        // A shell that starts a long-lived grandchild, like `powershell -c python …`.
        let mut child = tokio::process::Command::new("cmd")
            .args(["/c", "ping -n 60 127.0.0.1 > nul"])
            .spawn()
            .expect("spawn");
        let h = HANDLE(child.raw_handle().expect("handle"));
        assert!(super::imp::assign(job, h), "assign to job");
        let pid = child.id().expect("pid");
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let grandchild_alive = || {
            let out = std::process::Command::new("powershell")
                .args(["-NoProfile", "-Command", &format!("(Get-CimInstance Win32_Process -Filter \"ParentProcessId={pid}\" | Measure-Object).Count")])
                .output()
                .expect("query");
            String::from_utf8_lossy(&out.stdout).trim().parse::<u32>().unwrap_or(0)
        };
        // On a loaded machine (the release gate builds beside it) cmd can take well
        // over 400 ms to start ping; wait for it rather than fail on the timing.
        let up_by = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while grandchild_alive() == 0 && std::time::Instant::now() < up_by {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        assert!(grandchild_alive() >= 1, "the shell's child (ping) should be running");
        // SAFETY: closing the test's own job handle — what process exit does.
        unsafe {
            let _ = CloseHandle(job);
        }
        // `ping -n 60` runs ~59s on its own; ending within 5s of the close means it
        // was killed. (Windows ends kill-on-close processes with exit code 0, so the
        // exit status can't tell "killed" from "finished" — the timing does.)
        tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
            .await
            .expect("the child must be killed when the job closes")
            .expect("wait");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(grandchild_alive(), 0, "the grandchild must die with the job too");
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use std::time::Duration;

    #[cfg(target_os = "linux")]
    fn alive(pid: i32) -> bool {
        // A zombie still "exists" for kill(0): check /proc state instead.
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(s) => !s.split_whitespace().nth(2).is_some_and(|st| st == "Z"),
            Err(_) => false,
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn alive(pid: i32) -> bool {
        // macOS has no /proc (and `ps` is not always permitted). Signal 0 is
        // the existence probe; a reaped process answers ESRCH.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    /// A shell that starts a background grandchild, prints the grandchild's pid,
    /// then waits: the shape of an agent's `python app.py &`.
    async fn spawn_shell_with_grandchild() -> (tokio::process::Child, i32, i32) {
        super::enable_process_groups();
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "sleep 60 & echo $!; wait"]).stdout(std::process::Stdio::piped());
        super::prepare(&mut cmd);
        let mut child = cmd.spawn().expect("spawn");
        super::adopt(&child);
        let pid = child.id().unwrap() as i32;
        use tokio::io::AsyncBufReadExt;
        let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
        let grandchild: i32 = lines.next_line().await.unwrap().unwrap().trim().parse().unwrap();
        (child, pid, grandchild)
    }

    #[tokio::test]
    async fn kill_all_takes_the_shell_and_its_grandchild() {
        let (mut child, pid, grandchild) = spawn_shell_with_grandchild().await;
        assert!(super::unix::recorded().contains(&pid), "the group was recorded");
        assert!(alive(grandchild));
        super::unix::kill_only(pid);
        assert!(!super::unix::recorded().contains(&pid), "the group was forgotten");
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!alive(grandchild), "the grandchild survived kill_all");
    }

    #[tokio::test]
    async fn kill_tree_on_stop_takes_the_grandchild_too() {
        let (mut child, _pid, grandchild) = spawn_shell_with_grandchild().await;
        super::kill_tree(&mut child);
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!alive(grandchild), "start_kill alone used to leave this running");
    }

    /// Linux: the child dies when the thread that spawned it dies (the app's
    /// threads live as long as the app, so in practice: when the app dies).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_child_dies_with_its_parent() {
        super::enable_process_groups();
        let pid = std::thread::spawn(|| {
            let mut cmd = std::process::Command::new("sleep");
            cmd.arg("60");
            super::prepare_std(&mut cmd);
            let child = cmd.spawn().expect("spawn");
            let pid = child.id() as i32;
            std::mem::forget(child); // no wait, no kill: only the death signal
            pid
        })
        .join()
        .unwrap();
        for _ in 0..50 {
            if !alive(pid) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the child outlived the thread that spawned it");
    }
}
