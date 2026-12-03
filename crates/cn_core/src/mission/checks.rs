//! Objective mission checks: file state and (opt-in) commands.
//!
//! A check is the part of verification a model cannot argue with. Command
//! checks execute arbitrary code, so they are disabled unless the host turns
//! `MissionLimits::allow_command_checks` on for that mission.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{Check, MissionLimits};

const OUTPUT_CHARS: usize = 4_000;
const FILE_BYTES: usize = 4 * 1024 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) struct Outcome {
    pub ok: bool,
    pub detail: String,
}

fn resolve(workdir: &Path, raw: &str) -> PathBuf {
    let path = Path::new(raw);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        workdir.join(path)
    }
}

/// The check, looking in the output folder when its file isn't where the plan
/// says. A plan often names `app.py` though the agent may only write
/// `agent-output/app.py`: that check could never pass, so sound work was redone.
pub(super) fn placed(check: &Check, workdir: &Path, output: Option<&str>) -> Check {
    let mut check = check.clone();
    if let (Some(dir), Check::FileExists { path } | Check::FileContains { path, .. }) = (output, &mut check) {
        let given = Path::new(path.trim());
        let inside = given.is_relative() && !given.components().any(|c| c == std::path::Component::ParentDir);
        if inside && !workdir.join(given).exists() {
            let moved = Path::new(dir).join(given);
            if workdir.join(&moved).is_file() {
                *path = moved.to_string_lossy().into_owned();
            }
        }
    }
    check
}

fn cap(text: &str) -> String {
    let mut out: String = text.chars().take(OUTPUT_CHARS).collect();
    if text.chars().count() > OUTPUT_CHARS {
        out.push('…');
    }
    out
}

pub(super) async fn run(check: &Check, workdir: &Path, limits: &MissionLimits) -> Outcome {
    match check {
        Check::FileExists { path } => {
            let full = resolve(workdir, path);
            let ok = full.is_file();
            Outcome {
                ok,
                detail: if ok {
                    format!("{} exists", full.display())
                } else {
                    format!("{} is not a file", full.display())
                },
            }
        }
        Check::FileContains { path, needle } => {
            let full = resolve(workdir, path);
            let bytes = match std::fs::read(&full) {
                Ok(b) if b.len() <= FILE_BYTES => b,
                Ok(_) => {
                    return Outcome {
                        ok: false,
                        detail: format!("{} is larger than {FILE_BYTES} bytes", full.display()),
                    }
                }
                Err(e) => {
                    return Outcome {
                        ok: false,
                        detail: format!("read {}: {e}", full.display()),
                    }
                }
            };
            let text = String::from_utf8_lossy(&bytes);
            // The planner writes needles from memory ("tech profile") while the
            // executor writes headings ("Tech Profile"); case alone is no failure.
            let exact = text.contains(needle.as_str());
            let ok = exact || text.to_lowercase().contains(&needle.to_lowercase());
            Outcome {
                ok,
                detail: if exact {
                    format!("{} contains {:?}", full.display(), needle)
                } else if ok {
                    format!("{} contains {:?} (ignoring case)", full.display(), needle)
                } else {
                    format!("{} does not contain {:?}", full.display(), needle)
                },
            }
        }
        Check::Command {
            program,
            args,
            expect_exit,
            expect_stdout,
        } => {
            if !limits.allow_command_checks {
                return Outcome {
                    ok: false,
                    detail: "command checks are disabled for this mission \
                             (MissionLimits::allow_command_checks)"
                        .into(),
                };
            }
            let expected = expect_exit.unwrap_or(0);
            let mut command = tokio::process::Command::new(program);
            command
                .args(args)
                .current_dir(workdir)
                .kill_on_drop(true)
                .stdin(std::process::Stdio::null());
            let output = match tokio::time::timeout(COMMAND_TIMEOUT, command.output()).await {
                Ok(Ok(out)) => out,
                Ok(Err(e)) => {
                    return Outcome {
                        ok: false,
                        detail: format!("run {program:?}: {e}"),
                    }
                }
                Err(_) => {
                    return Outcome {
                        ok: false,
                        detail: format!("{program:?} timed out after {COMMAND_TIMEOUT:?}"),
                    }
                }
            };
            let code = output.status.code();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let mut ok = code == Some(expected);
            if let Some(want) = expect_stdout {
                ok = ok && stdout.contains(want);
            }
            Outcome {
                ok,
                detail: format!(
                    "{program} {} exited {:?} (expected {expected}); stdout: {}; stderr: {}",
                    args.join(" "),
                    code,
                    cap(stdout.trim()),
                    cap(stderr.trim())
                ),
            }
        }
    }
}
