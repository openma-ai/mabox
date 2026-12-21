//! Linux cgroup v2 hierarchy mount, PID-1 init-cgroup migration, and subtree
//! controller delegation helpers for the guest agent.

use std::path::Path;

/// Canonical mount point for the unified Linux cgroup v2 hierarchy.
pub const CGROUP2_MOUNT_POINT: &str = "/sys/fs/cgroup";

/// Mount option candidates tried in descending preference order so older
/// guest kernels cleanly degrade when newer delegation flags return `EINVAL`.
pub const CGROUP2_MOUNT_OPTION_CANDIDATES: &[Option<&str>] = &[
    Some("nsdelegate,memory_recursiveprot"),
    Some("nsdelegate"),
    None,
];

/// Outcome of a single `cgroup2` mount attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CgroupMountOutcome {
    /// Hierarchy mounted cleanly with the supplied options.
    Mounted,
    /// Hierarchy was already mounted (`EBUSY`); treated as idempotent success.
    AlreadyMounted,
    /// Kernel rejected the mount options (`EINVAL`); retry with simpler flags.
    RetryWithSimplerOptions(String),
    /// Unrecoverable mount failure.
    Fatal(String),
}

/// Parses `/sys/fs/cgroup/cgroup.controllers` into an ordered, deduplicated list
/// of valid Linux cgroup v2 controller names (`[a-z0-9_]+`).
#[must_use]
pub fn parse_cgroup_v2_controllers(raw: &str) -> Vec<String> {
    let mut controllers = Vec::new();
    for token in raw.split_whitespace() {
        let valid = token
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if valid && !controllers.iter().any(|seen| seen == token) {
            controllers.push(token.to_owned());
        }
    }
    controllers
}

/// Formats controller names for writing to `cgroup.subtree_control`
/// (e.g. `"+cpu +io +memory +pids"`).
#[must_use]
pub fn format_cgroup_v2_subtree_control(controllers: &[String]) -> String {
    controllers
        .iter()
        .map(|ctrl| format!("+{ctrl}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Enables `controllers` on `cgroup.subtree_control` using a single batch write
/// fast path, falling back to per-controller `+{ctrl}` writes if any individual
/// controller is rejected by the kernel so supported controllers (`cpu`, `memory`,
/// `pids`, `io`, `cpuset`) are still delegated to nested container runtimes.
pub fn enable_cgroup_v2_subtree_controllers_with<F, E>(
    controllers: &[String],
    mut write_subtree: F,
) -> Vec<String>
where
    F: FnMut(&str) -> Result<(), E>,
{
    if controllers.is_empty() {
        return Vec::new();
    }
    let batch = format_cgroup_v2_subtree_control(controllers);
    if write_subtree(&batch).is_ok() {
        return controllers.to_vec();
    }
    let mut enabled = Vec::with_capacity(controllers.len());
    for ctrl in controllers {
        let directive = format!("+{ctrl}");
        if write_subtree(&directive).is_ok() {
            enabled.push(ctrl.clone());
        }
    }
    enabled
}

/// Reads `<cgroup_root>/cgroup.controllers` and delegates all supported
/// controllers into `<cgroup_root>/cgroup.subtree_control`.
#[must_use]
pub fn enable_cgroup_v2_subtree_controllers(cgroup_root: &Path) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(cgroup_root.join("cgroup.controllers")) else {
        return Vec::new();
    };
    let controllers = parse_cgroup_v2_controllers(&raw);
    let subtree_path = cgroup_root.join("cgroup.subtree_control");
    enable_cgroup_v2_subtree_controllers_with(&controllers, |payload| {
        std::fs::write(&subtree_path, payload.as_bytes())
    })
}

/// Moves `pid` out of the root cgroup into `<cgroup_root>/init/cgroup.procs`
/// so Linux cgroup v2's no-internal-processes rule never blocks controller
/// delegation or nested container cgroup creation.
#[must_use]
pub fn migrate_pid_to_init_cgroup(cgroup_root: &Path, pid: u32) -> bool {
    let init_dir = cgroup_root.join("init");
    if std::fs::create_dir_all(&init_dir).is_err() {
        return false;
    }
    let procs_path = init_dir.join("cgroup.procs");
    std::fs::write(procs_path, format!("{pid}\n").as_bytes()).is_ok()
}

/// Mounts the unified Linux `cgroup2` hierarchy at `cgroup_root` with delegation
/// options (gracefully degrading mount options for older kernels and treating
/// `EBUSY` as idempotent success), migrates the current PID into
/// `<cgroup_root>/init` (satisfying cgroup v2's no-internal-processes rule),
/// and enables available subtree controllers for nested container runtimes
/// (`dockerd` / `containerd` / `runc`).
///
/// # Errors
///
/// Returns an error description if `mount_fn` reports a fatal error or exhausts
/// all candidate mount option combinations without succeeding.
pub fn mount_cgroup_v2_hierarchy_with<F>(
    cgroup_root: &Path,
    mut mount_fn: F,
) -> Result<Vec<String>, String>
where
    F: FnMut(&Path, Option<&str>) -> CgroupMountOutcome,
{
    let _ = std::fs::create_dir_all(cgroup_root);
    let mut last_err = None;
    let mut mounted = false;
    for &opts in CGROUP2_MOUNT_OPTION_CANDIDATES {
        match mount_fn(cgroup_root, opts) {
            CgroupMountOutcome::Mounted | CgroupMountOutcome::AlreadyMounted => {
                mounted = true;
                break;
            }
            CgroupMountOutcome::RetryWithSimplerOptions(err) => {
                last_err = Some(err);
            }
            CgroupMountOutcome::Fatal(err) => {
                return Err(err);
            }
        }
    }
    if !mounted {
        return Err(last_err.unwrap_or_else(|| "cgroup2 mount options exhausted".to_owned()));
    }
    let _ = migrate_pid_to_init_cgroup(cgroup_root, std::process::id());
    Ok(enable_cgroup_v2_subtree_controllers(cgroup_root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_v2_controller_parsing_deduplicates_and_formats_subtree_directives() {
        let parsed = parse_cgroup_v2_controllers(
            "  cpuset cpu io memory hugetlb pids cpu rdma blk_io2 ../escape BAD-NAME misc \n",
        );
        assert_eq!(
            parsed,
            vec![
                "cpuset", "cpu", "io", "memory", "hugetlb", "pids", "rdma", "blk_io2", "misc"
            ]
        );
        assert_eq!(
            format_cgroup_v2_subtree_control(&parsed),
            "+cpuset +cpu +io +memory +hugetlb +pids +rdma +blk_io2 +misc"
        );
        assert_eq!(
            parse_cgroup_v2_controllers("   \n\t "),
            Vec::<String>::new()
        );
    }

    #[test]
    fn cgroup_v2_subtree_delegation_handles_empty_batch_fast_path_and_partial_fallback() {
        let mut called = false;
        let empty_enabled = enable_cgroup_v2_subtree_controllers_with(&[], |_payload| {
            called = true;
            Ok::<(), &'static str>(())
        });
        assert_eq!(empty_enabled, Vec::<String>::new());
        assert!(!called);

        let controllers = parse_cgroup_v2_controllers("cpuset cpu io memory hugetlb pids");

        // Fast path: single batch write enables all controllers in one syscall.
        let mut writes = Vec::new();
        let enabled = enable_cgroup_v2_subtree_controllers_with(&controllers, |payload| {
            writes.push(payload.to_owned());
            Ok::<(), &'static str>(())
        });
        assert_eq!(enabled, controllers);
        assert_eq!(writes, vec!["+cpuset +cpu +io +memory +hugetlb +pids"]);

        // Partial fallback: if batch fails (e.g. hugetlb unsupported), each supported
        // controller is still delegated individually so dockerd/runc nesting works.
        let mut fallback_writes = Vec::new();
        let enabled_partial = enable_cgroup_v2_subtree_controllers_with(&controllers, |payload| {
            fallback_writes.push(payload.to_owned());
            if payload.contains("hugetlb") {
                Err("EINVAL")
            } else {
                Ok(())
            }
        });
        assert_eq!(
            enabled_partial,
            vec!["cpuset", "cpu", "io", "memory", "pids"]
        );
        assert_eq!(fallback_writes.len(), 1 + controllers.len());
    }

    #[test]
    fn cgroup_v2_mount_helper_degrades_options_handles_ebusy_and_delegates_controllers() {
        let base = std::env::temp_dir().join(format!(
            "mabox-cgroup2-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("mkdir mock cgroup root");
        std::fs::write(
            base.join("cgroup.controllers"),
            b"cpuset cpu io memory pids\n",
        )
        .expect("write mock cgroup.controllers");

        // 1. Degrades from nsdelegate,memory_recursiveprot (EINVAL) to nsdelegate (Mounted),
        //    migrates the current PID into init/cgroup.procs, and writes subtree_control.
        let mut tried_opts = Vec::new();
        let enabled = mount_cgroup_v2_hierarchy_with(&base, |_target, opts| {
            tried_opts.push(opts.map(str::to_owned));
            if opts == Some("nsdelegate,memory_recursiveprot") {
                CgroupMountOutcome::RetryWithSimplerOptions("EINVAL".to_owned())
            } else {
                CgroupMountOutcome::Mounted
            }
        })
        .expect("mount with option fallback must succeed");
        assert_eq!(
            tried_opts,
            vec![
                CGROUP2_MOUNT_OPTION_CANDIDATES[0].map(str::to_owned),
                CGROUP2_MOUNT_OPTION_CANDIDATES[1].map(str::to_owned),
            ]
        );
        assert_eq!(enabled, vec!["cpuset", "cpu", "io", "memory", "pids"]);
        assert_eq!(
            std::fs::read_to_string(base.join("init/cgroup.procs")).expect("read init procs"),
            format!("{}\n", std::process::id())
        );
        assert_eq!(
            std::fs::read_to_string(base.join("cgroup.subtree_control")).expect("read subtree"),
            "+cpuset +cpu +io +memory +pids"
        );

        // 2. Idempotent EBUSY (already mounted) still delegates subtree controllers cleanly.
        let _ = std::fs::remove_file(base.join("cgroup.subtree_control"));
        let enabled_ebusy = mount_cgroup_v2_hierarchy_with(&base, |_target, _opts| {
            CgroupMountOutcome::AlreadyMounted
        })
        .expect("EBUSY must be treated as idempotent success");
        assert_eq!(enabled_ebusy, vec!["cpuset", "cpu", "io", "memory", "pids"]);
        assert_eq!(
            enable_cgroup_v2_subtree_controllers(&base),
            vec!["cpuset", "cpu", "io", "memory", "pids"]
        );
        assert_eq!(
            enable_cgroup_v2_subtree_controllers(&base.join("missing")),
            Vec::<String>::new()
        );

        // 3. Fatal mount error and exhausted retries both return Err without hanging.
        let fatal = mount_cgroup_v2_hierarchy_with(&base, |_target, _opts| {
            CgroupMountOutcome::Fatal("EPERM".to_owned())
        });
        assert_eq!(fatal.unwrap_err(), "EPERM");

        let exhausted = mount_cgroup_v2_hierarchy_with(&base, |_target, _opts| {
            CgroupMountOutcome::RetryWithSimplerOptions("EINVAL".to_owned())
        });
        assert_eq!(exhausted.unwrap_err(), "EINVAL");

        // 4. Direct PID migration test: succeeds on a directory and returns false
        //    when the cgroup root is a regular file (create_dir_all fails).
        assert!(migrate_pid_to_init_cgroup(&base, 42));
        assert_eq!(
            std::fs::read_to_string(base.join("init/cgroup.procs")).expect("read pid 42"),
            "42\n"
        );
        let blocking_file = base.join("not-a-dir");
        std::fs::write(&blocking_file, b"file").expect("write blocking file");
        assert!(!migrate_pid_to_init_cgroup(&blocking_file, 42));

        let _ = std::fs::remove_dir_all(&base);
    }
}
