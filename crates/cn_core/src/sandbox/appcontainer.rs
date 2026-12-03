//! Tier 0 backend — run a command inside a Windows AppContainer + Job Object.
//!
//! Mechanism:
//! 1. Ensure a stable AppContainer profile exists; derive its SID.
//! 2. Grant that SID read/write on the per-task `workspace` (the only writable
//!    mount) via `icacls` — everything else stays default-deny.
//! 3. Spawn the program with a `SECURITY_CAPABILITIES` (0 capabilities ⇒ no
//!    network) proc-thread attribute, stdout/stderr redirected to pipes.
//! 4. Assign to a Job Object (`KILL_ON_JOB_CLOSE`) so the whole tree dies on
//!    teardown / timeout.
//!
//! The returned SID from `CreateAppContainerProfile`/`Derive…` is freed before
//! return. The profile itself is intentionally persistent (a stable identity,
//! cheaper than re-creating per run); only the *process* and the workspace
//! grant are per-task.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::null_mut;
use std::time::Duration;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, HLOCAL,
    WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows::Win32::Security::{
    FreeSid, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
};
use windows::Win32::Storage::FileSystem::ReadFile;
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, SetInformationJobObject, TerminateJobObject,
    JobObjectExtendedLimitInformation, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, UpdateProcThreadAttribute, WaitForSingleObject,
    CREATE_NO_WINDOW, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
};

use super::{SandboxCommand, SandboxError, SandboxOutput, SandboxTier};

/// `ProcThreadAttributeValue(ProcThreadAttributeSecurityCapabilities=9) | INPUT`.
const ATTR_SECURITY_CAPABILITIES: usize = 0x0002_0009;

/// Stable AppContainer profile — a persistent low-priv identity reused across
/// runs (the per-task isolation comes from the workspace grant + Job teardown,
/// not from a fresh profile each time).
const PROFILE_NAME: &str = "cyberneurova.sandbox.tier0";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A raw handle we promise to use only on the thread we hand it to.
struct SendHandle(HANDLE);
unsafe impl Send for SendHandle {}

pub(super) fn run(cmd: &SandboxCommand) -> Result<SandboxOutput, SandboxError> {
    unsafe { run_inner(cmd) }
}

unsafe fn run_inner(cmd: &SandboxCommand) -> Result<SandboxOutput, SandboxError> {
    // --- 1. Ensure profile + derive SID ---------------------------------
    let wname = wide(PROFILE_NAME);
    let wdisplay = wide("CyberNeurova Sandbox");
    let wdesc = wide("Isolated agent command execution (Tier 0)");
    let sid: PSID = match CreateAppContainerProfile(
        PCWSTR(wname.as_ptr()),
        PCWSTR(wdisplay.as_ptr()),
        PCWSTR(wdesc.as_ptr()),
        None,
    ) {
        Ok(s) => s,
        Err(_) => DeriveAppContainerSidFromAppContainerName(PCWSTR(wname.as_ptr()))
            .map_err(|e| SandboxError::Setup(format!("derive AppContainer SID: {e}")))?,
    };

    // Everything from here frees `sid` on the way out.
    let result = run_with_sid(cmd, sid);
    let _ = FreeSid(sid);
    result
}

unsafe fn run_with_sid(cmd: &SandboxCommand, sid: PSID) -> Result<SandboxOutput, SandboxError> {
    // --- 2. Grant the SID R/W on the workspace (the only writable mount) -
    std::fs::create_dir_all(&cmd.workspace)
        .map_err(|e| SandboxError::Setup(format!("create workspace: {e}")))?;
    let sid_str = {
        let mut pw = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut pw)
            .map_err(|e| SandboxError::Setup(format!("sid->string: {e}")))?;
        let s = pwstr_to_string(pw);
        let _ = LocalFree(Some(HLOCAL(pw.0 as *mut c_void)));
        s
    };
    grant_workspace(&sid_str, &cmd.workspace)?;

    // --- 3. stdout + stderr pipes (separate, inheritable write ends) -----
    let (read_out, write_out) = make_pipe()?;
    let (read_err, write_err) = make_pipe()?;

    // --- 4. SECURITY_CAPABILITIES --------------------------------------
    // 0 caps ⇒ no network. When `allow_network`, add the internetClient
    // capability (S-1-15-3-1) so outbound connections work while the
    // filesystem stays scoped. `caps` + `cap_sid` must outlive CreateProcessW.
    let cap_wsid = wide("S-1-15-3-1");
    let mut cap_sid = PSID::default();
    let mut caps = [SID_AND_ATTRIBUTES {
        Sid: PSID::default(),
        Attributes: 0,
    }];
    let mut sec_caps = SECURITY_CAPABILITIES::default();
    sec_caps.AppContainerSid = sid;
    if cmd.allow_network {
        ConvertStringSidToSidW(PCWSTR(cap_wsid.as_ptr()), &mut cap_sid)
            .map_err(|e| SandboxError::Setup(format!("internetClient sid: {e}")))?;
        caps[0] = SID_AND_ATTRIBUTES {
            Sid: cap_sid,
            Attributes: 0x0000_0004, // SE_GROUP_ENABLED
        };
        sec_caps.Capabilities = caps.as_mut_ptr();
        sec_caps.CapabilityCount = 1;
    }

    // --- 5. Proc-thread attribute list carrying the capabilities --------
    let mut attr_size: usize = 0;
    let _ = InitializeProcThreadAttributeList(None, 1, None, &mut attr_size);
    let mut attr_buf = vec![0u8; attr_size];
    let attr_list = LPPROC_THREAD_ATTRIBUTE_LIST(attr_buf.as_mut_ptr() as *mut c_void);
    InitializeProcThreadAttributeList(Some(attr_list), 1, None, &mut attr_size)
        .map_err(|e| SandboxError::Setup(format!("init attr list: {e}")))?;
    UpdateProcThreadAttribute(
        attr_list,
        0,
        ATTR_SECURITY_CAPABILITIES,
        Some(&sec_caps as *const _ as *const c_void),
        size_of::<SECURITY_CAPABILITIES>(),
        None,
        None,
    )
    .map_err(|e| SandboxError::Setup(format!("update attr: {e}")))?;

    // --- 6. STARTUPINFOEX with redirected handles -----------------------
    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdOutput = write_out;
    si.StartupInfo.hStdError = write_err;
    si.lpAttributeList = attr_list;

    // --- 7. Spawn -------------------------------------------------------
    let app = wide(&cmd.program.to_string_lossy());
    let mut cmdline = wide(&build_command_line(cmd));
    let workdir = wide(&cmd.workspace.to_string_lossy());

    let mut pi = PROCESS_INFORMATION::default();
    let spawn_res = CreateProcessW(
        PCWSTR(app.as_ptr()),
        Some(PWSTR(cmdline.as_mut_ptr())),
        None,
        None,
        true, // inherit handles (the pipe write ends)
        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
        None,
        PCWSTR(workdir.as_ptr()),
        &si.StartupInfo as *const STARTUPINFOW,
        &mut pi,
    );
    DeleteProcThreadAttributeList(attr_list);
    // Parent's copies of the write ends are no longer needed; the child has
    // inherited its own. Closing them lets ReadFile see EOF at child exit.
    let _ = CloseHandle(write_out);
    let _ = CloseHandle(write_err);

    if let Err(e) = spawn_res {
        let _ = CloseHandle(read_out);
        let _ = CloseHandle(read_err);
        return Err(SandboxError::Spawn(format!("CreateProcessW: {e}")));
    }

    // --- 8. Job Object: kill the tree on teardown/timeout ---------------
    let job = CreateJobObjectW(None, PCWSTR::null())
        .map_err(|e| SandboxError::Setup(format!("create job: {e}")))?;
    let mut jinfo = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    jinfo.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let _ = SetInformationJobObject(
        job,
        JobObjectExtendedLimitInformation,
        &jinfo as *const _ as *const c_void,
        size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
    );
    let _ = AssignProcessToJobObject(job, pi.hProcess);

    // --- 9. Drain both pipes concurrently (deadlock-safe) ---------------
    let so = SendHandle(read_out);
    let se = SendHandle(read_err);
    let out_thread = std::thread::spawn(move || drain(so));
    let err_thread = std::thread::spawn(move || drain(se));

    // --- 10. Wait with timeout; kill the job on expiry ------------------
    let timeout_ms = clamp_timeout_ms(cmd.timeout);
    let wait = WaitForSingleObject(pi.hProcess, timeout_ms);
    let timed_out = wait != WAIT_OBJECT_0;
    if timed_out {
        let _ = TerminateJobObject(job, 1); // kills the whole tree
    }

    let mut code: u32 = 0;
    let _ = GetExitCodeProcess(pi.hProcess, &mut code);

    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();

    // --- 11. Teardown ---------------------------------------------------
    let _ = CloseHandle(pi.hThread);
    let _ = CloseHandle(pi.hProcess);
    let _ = CloseHandle(read_out);
    let _ = CloseHandle(read_err);
    let _ = CloseHandle(job);
    if cmd.allow_network {
        let _ = LocalFree(Some(HLOCAL(cap_sid.0 as *mut c_void)));
    }

    let (stdout, stdout_truncated) = crate::tools::shell_exec::decode_bytes_capped(stdout);
    let (stderr, stderr_truncated) = crate::tools::shell_exec::decode_bytes_capped(stderr);
    Ok(SandboxOutput {
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        exit_code: if timed_out { None } else { Some(code as i32) },
        timed_out,
        tier_used: SandboxTier::AppContainer,
    })
}

/// Create an anonymous pipe whose write end is inheritable and whose read end
/// is NOT. Returns `(read, write)`.
unsafe fn make_pipe() -> Result<(HANDLE, HANDLE), SandboxError> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: windows::core::BOOL(1),
    };
    let mut read = HANDLE::default();
    let mut write = HANDLE::default();
    CreatePipe(&mut read, &mut write, Some(&sa), 0)
        .map_err(|e| SandboxError::Setup(format!("CreatePipe: {e}")))?;
    SetHandleInformation(read, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0))
        .map_err(|e| SandboxError::Setup(format!("SetHandleInformation: {e}")))?;
    Ok((read, write))
}

/// Read a pipe to EOF. Takes the `Send` wrapper so the whole value is captured
/// across the thread boundary (edition-2021 disjoint capture would otherwise
/// grab the inner non-`Send` `HANDLE`).
fn drain(h: SendHandle) -> Vec<u8> {
    let h = h.0;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let mut read: u32 = 0;
        let ok = unsafe { ReadFile(h, Some(&mut buf), Some(&mut read), None) };
        if ok.is_err() || read == 0 {
            break;
        }
        out.extend_from_slice(&buf[..read as usize]);
    }
    out
}

/// Grant the AppContainer SID inheritable full access on `dir`, via `icacls`
/// (battle-tested ACL-merge; the SID + path are ours, not agent-controlled).
fn grant_workspace(sid_str: &str, dir: &std::path::Path) -> Result<(), SandboxError> {
    use std::os::windows::process::CommandExt;
    let status = std::process::Command::new("icacls")
        .arg(dir)
        .arg("/grant")
        .arg(format!("*{sid_str}:(OI)(CI)F"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .status()
        .map_err(|e| SandboxError::Setup(format!("icacls spawn: {e}")))?;
    if !status.success() {
        return Err(SandboxError::Setup(format!(
            "icacls grant failed (exit {:?}) on {}",
            status.code(),
            dir.display()
        )));
    }
    Ok(())
}

/// Build the `lpCommandLine` for `CreateProcessW`: argv[0] is the program, then
/// the args, each quoted if it contains whitespace or quotes.
fn build_command_line(cmd: &SandboxCommand) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(cmd.args.len() + 1);
    parts.push(quote_arg(&cmd.program.to_string_lossy()));
    for a in &cmd.args {
        parts.push(quote_arg(a));
    }
    parts.join(" ")
}

fn quote_arg(a: &str) -> String {
    if a.is_empty() {
        return "\"\"".to_string();
    }
    if a.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        let escaped = a.replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        a.to_string()
    }
}

fn clamp_timeout_ms(d: Duration) -> u32 {
    let ms = d.as_millis();
    if ms == 0 {
        1
    } else if ms > u32::MAX as u128 {
        u32::MAX
    } else {
        ms as u32
    }
}

unsafe fn pwstr_to_string(p: PWSTR) -> String {
    if p.0.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.0.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p.0, len))
}
