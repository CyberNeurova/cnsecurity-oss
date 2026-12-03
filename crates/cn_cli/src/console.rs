//! The terminal's input mode, saved and put back: termios on Unix, the
//! console mode on Windows. The line editor changes it while it reads; the
//! CLI can exit in the middle of a read, and a hidden prompt turns echo off.

/// The mode as it was.
#[derive(Clone, Copy)]
pub struct Saved(#[cfg(unix)] libc::termios, #[cfg(windows)] u32);

#[cfg(unix)]
pub fn save() -> Option<Saved> {
    // SAFETY: a zeroed termios, filled in by tcgetattr on fd 0.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    (unsafe { libc::tcgetattr(0, &mut t) } == 0).then_some(Saved(t))
}

#[cfg(unix)]
pub fn restore(s: &Saved) {
    // SAFETY: a termios that tcgetattr filled in from fd 0.
    unsafe { libc::tcsetattr(0, libc::TCSANOW, &s.0) };
}

/// Echo off (for a secret); the mode before, to restore.
#[cfg(unix)]
pub fn echo_off() -> Option<Saved> {
    let before = save()?;
    let mut quiet = before.0;
    quiet.c_lflag &= !libc::ECHO;
    // SAFETY: a copy of the termios read above, with echo off.
    unsafe { libc::tcsetattr(0, libc::TCSANOW, &quiet) };
    Some(before)
}

#[cfg(windows)]
mod win {
    pub use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE};
}

#[cfg(windows)]
pub fn save() -> Option<Saved> {
    let mut mode = 0u32;
    // SAFETY: the process's own standard input handle, and a u32 to fill in.
    let ok = unsafe { win::GetConsoleMode(win::GetStdHandle(win::STD_INPUT_HANDLE), &mut mode) };
    (ok != 0).then_some(Saved(mode))
}

#[cfg(windows)]
pub fn restore(s: &Saved) {
    // SAFETY: the process's own standard input handle and a mode it had.
    unsafe { win::SetConsoleMode(win::GetStdHandle(win::STD_INPUT_HANDLE), s.0) };
}

#[cfg(windows)]
pub fn echo_off() -> Option<Saved> {
    let before = save()?;
    // SAFETY: as in `restore`, with echo cleared from the mode read above.
    unsafe { win::SetConsoleMode(win::GetStdHandle(win::STD_INPUT_HANDLE), before.0 & !win::ENABLE_ECHO_INPUT) };
    Some(before)
}

#[cfg(not(any(unix, windows)))]
pub fn save() -> Option<Saved> {
    None
}
#[cfg(not(any(unix, windows)))]
pub fn restore(_: &Saved) {}
#[cfg(not(any(unix, windows)))]
pub fn echo_off() -> Option<Saved> {
    None
}
