//! Two layers:
//! - **A ceiling** (Windows): the app-lifetime job that holds every agent process
//!   (see `agent_job`) is capped at [`JOB_SHARE`] of physical memory, so agent
//!   commands together can never commit the whole machine.
//! - **A watchdog** (every platform, desktop only — [`start`]): every
//!   [`CHECK_EVERY`] it looks at free memory. When the computer is nearly out
//!   ([`is_critical`]), it stops the agent command tree using the most memory, if
//!   that tree is a real share of it ([`worth_stopping`]). Only commands the agent
//!   started ([`track`]) are candidates: never the app, never the user's programs.
//!
//! A stopped command's result says why ([`Killed::note`]), and a background job
//! stopped this way is not restarted. While memory is critical, new background
//! jobs don't start ([`pressure`]).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

/// Agent commands together may use at most this share of physical memory
/// (Windows job limit).
pub const JOB_SHARE: f64 = 0.75;
const CHECK_EVERY: Duration = Duration::from_secs(3);

/// A command tree the watchdog stopped, and why.
#[derive(Debug, Clone, PartialEq)]
pub struct Killed {
    /// The tree's memory when it was stopped.
    pub used_bytes: u64,
    /// Free memory left on the computer at that moment.
    pub free_bytes: u64,
    pub total_bytes: u64,
}

impl Killed {
    /// What the model (and through it the user) is told.
    pub fn note(&self) -> String {
        format!(
            "The app stopped this command: it was using {} while the computer had only {} of {} memory left, \
             which risked freezing the computer or crashing the app. Don't run it the same way again: use less \
             memory (a smaller input, fewer parallel workers, streaming instead of loading everything), or tell \
             the user it needs more memory than is free.",
            gib(self.used_bytes),
            gib(self.free_bytes),
            gib(self.total_bytes)
        )
    }

    /// What someone away from this computer is told. `command` is what was stopped.
    pub fn away_note(&self, command: &str) -> String {
        format!(
            "This desktop stopped a command because the computer was nearly out of memory: it was using {} with {} of {} left. Command: {command}",
            gib(self.used_bytes),
            gib(self.free_bytes),
            gib(self.total_bytes)
        )
    }
}

/// Told about each command the watchdog stops, for the host to pass on.
type KillListener = Box<dyn Fn(&Killed, &str) + Send + Sync>;
static ON_KILL: std::sync::OnceLock<KillListener> = std::sync::OnceLock::new();

/// Hear about each command the watchdog stops (once, from the host).
pub fn on_kill(listener: impl Fn(&Killed, &str) + Send + Sync + 'static) {
    let _ = ON_KILL.set(Box::new(listener));
}

fn gib(b: u64) -> String {
    format!("{:.1} GB", b as f64 / 1_073_741_824.0)
}

struct State {
    /// Root pid of each agent command → a short label for the log.
    roots: HashMap<u32, String>,
    /// Roots the watchdog stopped, until their command reads it.
    killed: HashMap<u32, Killed>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut State) -> T) -> T {
    let mut g = STATE.lock().unwrap_or_else(|p| p.into_inner());
    f(g.get_or_insert_with(|| State { roots: HashMap::new(), killed: HashMap::new() }))
}

/// An agent command started: its process tree may be stopped under memory pressure.
pub fn track(pid: u32, label: &str) {
    let label: String = label.chars().take(80).collect();
    with(|s| {
        s.roots.insert(pid, label);
    });
}

/// The command ended. Returns why the watchdog stopped it, if it did.
pub fn finished(pid: u32) -> Option<Killed> {
    with(|s| {
        s.roots.remove(&pid);
        s.killed.remove(&pid)
    })
}

/// Free memory is critically low: under 8% of the total, or under 768 MB.
pub fn is_critical(free: u64, total: u64) -> bool {
    total > 0 && (free < 768 * 1024 * 1024 || (free as f64) < total as f64 * 0.08)
}

/// A tree big enough that stopping it actually helps: at least 10% of memory,
/// and at least 1 GB.
pub fn worth_stopping(used: u64, total: u64) -> bool {
    used >= 1024 * 1024 * 1024 && (used as f64) >= total as f64 * 0.10
}

/// A memory reading as (free, total), or `None` when it can't be right. macOS
/// readings have come back as "0.0 GB free of 8.0 GB" with a third of memory
/// free: zero free memory isn't a state a running computer reports, so it's
/// unknown, not critical. `free_memory` covers an `available` of zero.
fn reading(available: u64, free: u64, total: u64) -> Option<(u64, u64)> {
    let free = available.max(free);
    (total > 0 && free > 0).then_some((free, total))
}

fn read_now(sys: &mut sysinfo::System) -> Option<(u64, u64)> {
    sys.refresh_memory();
    reading(sys.available_memory(), sys.free_memory(), sys.total_memory())
}

/// macOS's own pressure level: 1 normal, 2 warning, 4 critical.
#[cfg(target_os = "macos")]
fn os_pressure_level() -> Option<u32> {
    let name = b"kern.memorystatus_vm_pressure_level\0";
    let mut value: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    // SAFETY: `name` is NUL-terminated, and `value`/`size` are valid for a
    // `c_int` read. A failure returns `None` and falls back to the numbers.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr() as *const libc::c_char,
            &mut value as *mut _ as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0).then_some(value as u32)
}

#[cfg(not(target_os = "macos"))]
fn os_pressure_level() -> Option<u32> {
    None
}

/// Is memory critically low, using the OS level when it has one?
fn critical(free: u64, total: u64, level: Option<u32>) -> bool {
    match level {
        Some(level) => level >= 2,
        None => is_critical(free, total),
    }
}

/// Critically low on three readings a moment apart: one low sample isn't enough
/// to refuse a job or stop a command. The last reading, when it is.
fn confirmed_critical(sys: &mut sysinfo::System) -> Option<(u64, u64)> {
    let mut last = None;
    for i in 0..3 {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(400));
        }
        let (free, total) = read_now(sys)?;
        if !critical(free, total, os_pressure_level()) {
            return None;
        }
        last = Some((free, total));
    }
    last
}

/// Memory is critically low right now: the reason to show, else `None`. Checked
/// before starting another background job.
pub fn pressure() -> Option<String> {
    // Unit tests must not depend on how busy the machine running them is:
    // right after a build macOS sits at "warning", and every test that starts
    // a background job was refused (pitfall: nine shell_exec tests failed on
    // the first run after a rebuild). The decision itself is tested through
    // `critical`, `is_critical` and `reading` below.
    if cfg!(test) {
        return None;
    }
    let mut sys = sysinfo::System::new();
    let (free, total) = confirmed_critical(&mut sys)?;
    Some(format!(
        "Not started: the computer is almost out of memory ({} free of {}). Starting another long-running          command now could freeze it. Stop a running job, or wait a minute and try again.",
        gib(free),
        gib(total)
    ))
}

/// Start the watchdog once (the desktop host calls this; the CLI doesn't).
pub fn start() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let _ = std::thread::Builder::new().name("memory-guard".into()).spawn(run);
    });
}

fn run() {
    use sysinfo::{ProcessesToUpdate, System};
    let mut sys = System::new();
    loop {
        std::thread::sleep(CHECK_EVERY);
        match read_now(&mut sys) {
            Some((free, total)) if critical(free, total, os_pressure_level()) => {}
            _ => continue,
        }
        let roots: Vec<(u32, String)> = with(|s| s.roots.iter().map(|(p, l)| (*p, l.clone())).collect());
        if roots.is_empty() {
            continue;
        }
        sys.refresh_processes(ProcessesToUpdate::All, true);
        let parents: Vec<(u32, Option<u32>, u64)> = sys
            .processes()
            .iter()
            .map(|(pid, p)| (pid.as_u32(), p.parent().map(|q| q.as_u32()), p.memory()))
            .collect();
        let Some((root, label, tree, used)) = roots
            .iter()
            .map(|(r, l)| {
                let t = tree_of(*r, &parents);
                let used = t.iter().map(|(_, m)| m).sum::<u64>();
                (*r, l.clone(), t, used)
            })
            .max_by_key(|x| x.3)
        else {
            continue;
        };
        // Stop nothing on one reading: it has to stay low.
        let Some((free, total)) = confirmed_critical(&mut sys) else { continue };
        if !worth_stopping(used, total) {
            continue;
        }
        log::warn!(
            "[memory_guard] {} free of {}: stopping the agent command using {} ({label})",
            gib(free),
            gib(total),
            gib(used)
        );
        let killed = Killed { used_bytes: used, free_bytes: free, total_bytes: total };
        with(|s| {
            s.killed.insert(root, killed.clone());
        });
        // Children first, so nothing re-parents and survives.
        for (pid, _) in tree.iter().rev() {
            if let Some(p) = sys.process(sysinfo::Pid::from_u32(*pid)) {
                p.kill();
            }
        }
        if let Some(listener) = ON_KILL.get() {
            listener(&killed, &label);
        }
        // Let the memory come back before judging again.
        std::thread::sleep(CHECK_EVERY * 2);
    }
}

/// `root` and every process under it, root first, with each one's memory.
fn tree_of(root: u32, procs: &[(u32, Option<u32>, u64)]) -> Vec<(u32, u64)> {
    let mut out: Vec<(u32, u64)> = Vec::new();
    let Some(&(_, _, m)) = procs.iter().find(|(p, _, _)| *p == root) else { return out };
    out.push((root, m));
    let mut i = 0;
    while i < out.len() {
        let parent = out[i].0;
        for &(p, pp, m) in procs {
            if pp == Some(parent) && !out.iter().any(|(q, _)| *q == p) {
                out.push((p, m));
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const GB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn critical_means_nearly_out() {
        assert!(is_critical(GB / 2, 16 * GB), "under 768 MB");
        assert!(is_critical(GB, 16 * GB), "under 8% of 16 GB");
        assert!(!is_critical(4 * GB, 16 * GB));
        assert!(!is_critical(0, 0), "unknown total");
    }

    /// "0.0 GB free of 8.0 GB" with a third free was a bad reading, not a full
    /// computer: it refused jobs three times in a row.
    #[test]
    fn the_os_pressure_level_overrides_the_number() {
        assert!(!critical(GB / 2, 16 * GB, Some(1)), "macOS normal pressure");
        assert!(critical(GB / 2, 16 * GB, Some(2)), "macOS warning");
        assert!(critical(GB / 2, 16 * GB, Some(4)), "macOS critical");
        assert!(critical(GB / 2, 16 * GB, None), "no level: numeric fallback");
        assert!(!critical(4 * GB, 16 * GB, None));
    }

    #[test]
    fn a_zero_reading_is_unknown_not_critical() {
        assert_eq!(reading(0, 0, 8 * GB), None);
        assert_eq!(reading(0, 3 * GB, 8 * GB), Some((3 * GB, 8 * GB)), "free covers a zero available");
        assert_eq!(reading(2 * GB, GB, 8 * GB), Some((2 * GB, 8 * GB)));
        assert_eq!(reading(GB, GB, 0), None, "unknown total");
    }

    #[test]
    fn only_a_big_tree_is_worth_stopping() {
        assert!(worth_stopping(3 * GB, 16 * GB));
        assert!(!worth_stopping(GB, 16 * GB), "a small share doesn't help");
        assert!(!worth_stopping(GB / 2, 2 * GB), "under 1 GB never");
    }

    /// The whole tree is counted (a shell, the python it ran, that python's
    /// workers), and nothing outside it.
    #[test]
    fn a_tree_is_the_root_and_everything_under_it() {
        let procs = vec![(10, None, 5), (11, Some(10), 100), (12, Some(11), 200), (13, Some(11), 300), (20, None, 999), (21, Some(20), 999)];
        let t = tree_of(10, &procs);
        assert_eq!(t.iter().map(|(p, _)| *p).collect::<Vec<_>>(), vec![10, 11, 12, 13]);
        assert_eq!(t.iter().map(|(_, m)| m).sum::<u64>(), 605);
        assert!(tree_of(99, &procs).is_empty());
    }

    #[test]
    fn a_stopped_command_reads_why_once() {
        track(4242, "python big.py");
        with(|s| {
            s.killed.insert(4242, Killed { used_bytes: 9 * GB, free_bytes: GB / 2, total_bytes: 16 * GB });
        });
        let k = finished(4242).expect("it was stopped");
        assert!(k.note().contains("using 9.0 GB"));
        let away = k.away_note("python big.py");
        assert!(away.contains("using 9.0 GB") && away.contains("0.5 GB of 16.0 GB") && away.ends_with("python big.py"));
        assert!(finished(4242).is_none(), "read once");
        track(4243, "ls");
        assert!(finished(4243).is_none(), "a normal exit");
    }
}
