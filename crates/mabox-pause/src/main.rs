//! Minimal static PID 1 pause & zombie-reaper helper for `scratch`/`distroless`/
//! `alpine` OCI containers (`CrunRuntime` & `GVisorRuntime`, ADR-016).
//!
//! Bind-mounted read-only at `/.mabox/pause` inside CI/Sandbox containers so
//! images without `/bin/sh`, `sleep`, or `glibc` still have a clean,
//! signal-responsive PID 1 that reaps orphaned child processes (`SIGCHLD`) and
//! exits cleanly with status `0` on `SIGTERM` / `SIGINT` / `SIGQUIT`.
//!
//! Build as a 100% statically linked Linux musl binary so it executes inside
//! arbitrary `scratch`, `distroless`, `alpine` (musl), and Debian/Ubuntu
//! containers without host dynamic linker dependencies:
//!
//! ```text
//! cargo build --release --locked --target x86_64-unknown-linux-musl -p mabox-pause
//! ```

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[cfg(unix)]
fn reap_zombies() {
    use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
    use nix::unistd::Pid;

    loop {
        match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

#[cfg(unix)]
fn run_unix_pause() -> ExitCode {
    use nix::sys::signal::{SigSet, Signal};

    let mut mask = SigSet::empty();
    mask.add(Signal::SIGTERM);
    mask.add(Signal::SIGINT);
    mask.add(Signal::SIGQUIT);
    mask.add(Signal::SIGCHLD);
    if mask.thread_block().is_err() {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }

    loop {
        match mask.wait() {
            Ok(Signal::SIGTERM | Signal::SIGINT | Signal::SIGQUIT) => {
                reap_zombies();
                return ExitCode::SUCCESS;
            }
            Ok(Signal::SIGCHLD) => reap_zombies(),
            Ok(_) => {}
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
}

fn main() -> ExitCode {
    #[cfg(unix)]
    {
        run_unix_pause()
    }

    #[cfg(not(unix))]
    {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
}
