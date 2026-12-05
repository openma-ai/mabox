//! Minimal PID 1 pause & zombie-reaper helper for `scratch`/`distroless` OCI
//! containers (`CrunRuntime` & `GVisorRuntime`, ADR-016).
//!
//! Bind-mounted read-only at `/.mabox/pause` inside CI/Sandbox containers so
//! images without `/bin/sh` or `sleep` still have a clean, signal-responsive
//! PID 1 that reaps orphaned child processes (`SIGCHLD`) and exits cleanly with
//! status `0` on `SIGTERM` / `SIGINT` / `SIGQUIT`.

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
async fn run_unix_pause() -> ExitCode {
    use tokio::signal::unix::{SignalKind, signal};

    let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
        return ExitCode::FAILURE;
    };
    let Ok(mut sigint) = signal(SignalKind::interrupt()) else {
        return ExitCode::FAILURE;
    };
    let Ok(mut sigquit) = signal(SignalKind::quit()) else {
        return ExitCode::FAILURE;
    };
    let Ok(mut sigchld) = signal(SignalKind::child()) else {
        return ExitCode::FAILURE;
    };

    loop {
        tokio::select! {
            _ = sigterm.recv() => {
                reap_zombies();
                return ExitCode::SUCCESS;
            }
            _ = sigint.recv() => {
                reap_zombies();
                return ExitCode::SUCCESS;
            }
            _ = sigquit.recv() => {
                reap_zombies();
                return ExitCode::SUCCESS;
            }
            _ = sigchld.recv() => {
                reap_zombies();
            }
        }
    }
}

fn main() -> ExitCode {
    #[cfg(unix)]
    {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return ExitCode::FAILURE;
        };
        rt.block_on(run_unix_pause())
    }

    #[cfg(not(unix))]
    {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
}
