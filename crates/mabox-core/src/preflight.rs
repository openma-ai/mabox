//! Pure Sans-I/O startup configuration and Linux host-tuning preflight checks
//! shared across Mabox daemons (`mabox-control-server`, `mabox-edge-proxy`).
//!
//! Design goals:
//! - Fail closed on known misspelled/unconsumed `MABOX_*` environment variables
//!   that would otherwise be silently ignored at startup (for example setting
//!   `MABOX_PROFILES_FILE` when `mabox-control-server` reads `MABOX_PROFILES_JSON`).
//! - Emit actionable startup warnings on Linux hosts whose default kernel TCP
//!   settings (e.g. `cubic` + asymmetric `4 MiB` `tcp_wmem`) throttle cross-region
//!   WAN downloads.
//! - Allow operators to explicitly bypass non-security startup preflight errors
//!   via `--force`, downgrading them to loud `[FORCED OVERRIDE]` warnings.

use std::fmt::Write as _;
use std::path::Path;

/// Standard Linux procfs directory exposing IPv4 TCP sysctls.
pub const LINUX_PROC_IPV4_DIR: &str = "/proc/sys/net/ipv4";

/// Minimum recommended Linux `net.ipv4.tcp_wmem` maximum send-buffer size
/// (`16 MiB`) to prevent single-stream cross-region WAN BDP starvation.
pub const MIN_RECOMMENDED_TCP_WMEM_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Severity of one startup preflight finding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreflightSeverity {
    /// Hard fail-closed startup error (overridable only via `--force`).
    Error,
    /// Non-blocking operational warning logged at startup.
    Warning,
}

/// One structured startup preflight diagnostic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreflightFinding {
    pub code: &'static str,
    pub severity: PreflightSeverity,
    pub message: String,
    pub hint: Option<&'static str>,
}

/// Maps a commonly misspelled or unconsumed `MABOX_*` environment variable to
/// the canonical variable actually read by a daemon.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnvGuardRule {
    pub invalid_var: &'static str,
    pub canonical_var: &'static str,
    pub hint: &'static str,
}

/// Misconfigured environment variable guards for `mabox-control-server`.
pub const CONTROL_SERVER_ENV_GUARDS: &[EnvGuardRule] = &[
    EnvGuardRule {
        invalid_var: "MABOX_PROFILES_FILE",
        canonical_var: "MABOX_PROFILES_JSON",
        hint: "set MABOX_PROFILES_JSON with the profile catalog JSON content (not a file path)",
    },
    EnvGuardRule {
        invalid_var: "MABOX_PROFILE_FILE",
        canonical_var: "MABOX_PROFILES_JSON",
        hint: "set MABOX_PROFILES_JSON with the profile catalog JSON content",
    },
    EnvGuardRule {
        invalid_var: "MABOX_PROFILE_JSON",
        canonical_var: "MABOX_PROFILES_JSON",
        hint: "use plural MABOX_PROFILES_JSON",
    },
    EnvGuardRule {
        invalid_var: "MABOX_EDGE_TOKEN",
        canonical_var: "MABOX_CONTROL_API_TOKEN",
        hint: "set MABOX_CONTROL_API_TOKEN instead",
    },
];

/// Misconfigured environment variable guards for `mabox-edge-proxy`.
pub const EDGE_PROXY_ENV_GUARDS: &[EnvGuardRule] = &[
    EnvGuardRule {
        invalid_var: "MABOX_EDGE_ADDR",
        canonical_var: "MABOX_EDGE_PUBLIC_ADDR",
        hint: "set MABOX_EDGE_PUBLIC_ADDR instead",
    },
    EnvGuardRule {
        invalid_var: "MABOX_CONTROL_URL",
        canonical_var: "MABOX_CONTROL_ENDPOINT",
        hint: "set MABOX_CONTROL_ENDPOINT instead",
    },
    EnvGuardRule {
        invalid_var: "MABOX_API_TOKEN",
        canonical_var: "MABOX_CONTROL_API_TOKEN",
        hint: "set MABOX_CONTROL_API_TOKEN instead",
    },
];

/// Returns `true` when CLI arguments include `--force`.
#[must_use]
pub fn parse_force_flag(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--force")
}

/// Evaluates `rules` against process environment key/value pairs, returning an
/// error finding whenever an unconsumed `invalid_var` is non-empty and its
/// `canonical_var` is absent or blank.
#[must_use]
pub fn evaluate_env_guards(
    env_pairs: &[(String, String)],
    service: &str,
    rules: &[EnvGuardRule],
) -> Vec<PreflightFinding> {
    let has_non_empty = |name: &str| {
        env_pairs
            .iter()
            .any(|(k, v)| k == name && !v.trim().is_empty())
    };
    let mut findings = Vec::new();
    for rule in rules {
        if has_non_empty(rule.invalid_var) && !has_non_empty(rule.canonical_var) {
            findings.push(PreflightFinding {
                code: "unsupported_env_var",
                severity: PreflightSeverity::Error,
                message: format!(
                    "{} is not read by {service}; expected {}",
                    rule.invalid_var, rule.canonical_var
                ),
                hint: Some(rule.hint),
            });
        }
    }
    findings
}

/// Parses Linux `/proc/sys/net/ipv4/tcp_wmem` (`"<min> <default> <max>"`) and
/// returns the maximum send-buffer size in bytes.
#[must_use]
pub fn parse_linux_tcp_wmem_max_bytes(raw: &str) -> Option<u64> {
    raw.split_whitespace().nth(2)?.parse::<u64>().ok()
}

/// Evaluates Linux host TCP congestion-control and send-buffer sysctls for
/// cross-region WAN streaming bottlenecks.
#[must_use]
pub fn evaluate_linux_host_network_preflight(
    tcp_congestion_control: Option<&str>,
    tcp_wmem: Option<&str>,
) -> Vec<PreflightFinding> {
    let mut findings = Vec::new();
    if let Some(raw_cc) = tcp_congestion_control {
        let cc = raw_cc.trim();
        if !cc.is_empty() && !cc.eq_ignore_ascii_case("bbr") {
            findings.push(PreflightFinding {
                code: "host_tcp_congestion_not_bbr",
                severity: PreflightSeverity::Warning,
                message: format!(
                    "Linux TCP congestion control is '{cc}' (not 'bbr'); cross-region WAN single-stream downloads may lose up to 2x throughput"
                ),
                hint: Some(
                    "apply deploy/production/90-mabox-net.conf or run: sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr",
                ),
            });
        }
    }
    if let Some(max_bytes) = tcp_wmem.and_then(parse_linux_tcp_wmem_max_bytes)
        && max_bytes < MIN_RECOMMENDED_TCP_WMEM_MAX_BYTES
    {
        findings.push(PreflightFinding {
            code: "host_tcp_wmem_too_small",
            severity: PreflightSeverity::Warning,
            message: format!(
                "Linux net.ipv4.tcp_wmem max is {max_bytes} bytes (< {MIN_RECOMMENDED_TCP_WMEM_MAX_BYTES} bytes); WAN downloads may be BDP-throttled"
            ),
            hint: Some(
                "apply deploy/production/90-mabox-net.conf or run: sysctl -w net.ipv4.tcp_wmem='4096 65536 33554432'",
            ),
        });
    }
    findings
}

/// Probes `<ipv4_proc_dir>/{tcp_congestion_control,tcp_wmem}` for Linux host
/// TCP tuning warnings. On non-Linux hosts (or when procfs is absent), missing
/// files silently yield an empty finding list.
#[must_use]
pub fn probe_linux_host_network_preflight_in(ipv4_proc_dir: &Path) -> Vec<PreflightFinding> {
    let cc = std::fs::read_to_string(ipv4_proc_dir.join("tcp_congestion_control")).ok();
    let wmem = std::fs::read_to_string(ipv4_proc_dir.join("tcp_wmem")).ok();
    evaluate_linux_host_network_preflight(cc.as_deref(), wmem.as_deref())
}

/// Enforces startup preflight findings.
///
/// - When `force == false` and any [`PreflightSeverity::Error`] finding exists,
///   returns `Err` with actionable remediation hints.
/// - When `force == true`, downgrades error findings to loud
///   `[FORCED OVERRIDE]` warnings and returns `Ok(warnings)`.
///
/// # Errors
///
/// Returns an error string summarizing all blocking preflight findings when
/// `force` is `false`.
pub fn enforce_preflight(
    findings: Vec<PreflightFinding>,
    force: bool,
) -> Result<Vec<PreflightFinding>, String> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    for finding in findings {
        match finding.severity {
            PreflightSeverity::Error => errors.push(finding),
            PreflightSeverity::Warning => warnings.push(finding),
        }
    }
    if errors.is_empty() {
        return Ok(warnings);
    }
    if force {
        for mut err in errors {
            err.severity = PreflightSeverity::Warning;
            err.message = format!("[FORCED OVERRIDE] {}", err.message);
            warnings.push(err);
        }
        return Ok(warnings);
    }
    let mut msg = String::from("startup preflight failed:");
    for err in errors {
        let _ = write!(msg, "\n  - [{}] {}", err.code, err.message);
        if let Some(hint) = err.hint {
            let _ = write!(msg, " (hint: {hint})");
        }
    }
    msg.push_str("\nPass --force to override startup preflight errors.");
    Err(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_guards_fail_closed_and_respect_canonical_or_whitespace() {
        let env = vec![
            (
                "MABOX_PROFILES_FILE".to_owned(),
                "/etc/mabox/profiles.json".to_owned(),
            ),
            ("MABOX_EDGE_TOKEN".to_owned(), "   ".to_owned()),
        ];
        let findings = evaluate_env_guards(&env, "mabox-control-server", CONTROL_SERVER_ENV_GUARDS);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, PreflightSeverity::Error);
        assert_eq!(findings[0].code, "unsupported_env_var");
        assert!(findings[0].message.contains("MABOX_PROFILES_FILE"));
        assert!(findings[0].message.contains("mabox-control-server"));
        assert!(findings[0].message.contains("MABOX_PROFILES_JSON"));

        // When canonical var is also set and non-empty, no error is raised.
        let with_canonical = vec![
            (
                "MABOX_PROFILES_FILE".to_owned(),
                "/etc/mabox/profiles.json".to_owned(),
            ),
            ("MABOX_PROFILES_JSON".to_owned(), "[]".to_owned()),
        ];
        assert_eq!(
            evaluate_env_guards(
                &with_canonical,
                "mabox-control-server",
                CONTROL_SERVER_ENV_GUARDS
            ),
            Vec::<PreflightFinding>::new()
        );

        // Whitespace-only canonical var does NOT suppress the misconfiguration error.
        let with_blank_canonical = vec![
            (
                "MABOX_PROFILES_FILE".to_owned(),
                "/etc/mabox/profiles.json".to_owned(),
            ),
            ("MABOX_PROFILES_JSON".to_owned(), "   ".to_owned()),
        ];
        assert_eq!(
            evaluate_env_guards(
                &with_blank_canonical,
                "mabox-control-server",
                CONTROL_SERVER_ENV_GUARDS
            )
            .len(),
            1
        );

        // Edge proxy guards catch MABOX_CONTROL_URL / MABOX_API_TOKEN / MABOX_EDGE_ADDR.
        let edge_env = vec![
            (
                "MABOX_CONTROL_URL".to_owned(),
                "https://127.0.0.1:8443".to_owned(),
            ),
            ("MABOX_API_TOKEN".to_owned(), "tok".to_owned()),
            ("MABOX_EDGE_ADDR".to_owned(), "0.0.0.0:8080".to_owned()),
        ];
        let edge_findings =
            evaluate_env_guards(&edge_env, "mabox-edge-proxy", EDGE_PROXY_ENV_GUARDS);
        assert_eq!(edge_findings.len(), 3);
    }

    #[test]
    fn linux_host_network_preflight_boundaries() {
        assert_eq!(
            parse_linux_tcp_wmem_max_bytes("4096 16384 4194304"),
            Some(4_194_304)
        );
        assert_eq!(
            parse_linux_tcp_wmem_max_bytes("4096\t65536\t33554432\n"),
            Some(33_554_432)
        );
        assert_eq!(parse_linux_tcp_wmem_max_bytes("4096 16384"), None);
        assert_eq!(
            parse_linux_tcp_wmem_max_bytes("4096 16384 notanumber"),
            None
        );

        // Optimal host: BBR + exact 16 MiB boundary produces zero warnings.
        assert_eq!(
            evaluate_linux_host_network_preflight(Some("BBR\n"), Some("4096 65536 16777216")),
            Vec::<PreflightFinding>::new()
        );
        // Blank / None values produce zero warnings.
        assert_eq!(
            evaluate_linux_host_network_preflight(Some("   "), None),
            Vec::<PreflightFinding>::new()
        );
        assert_eq!(
            evaluate_linux_host_network_preflight(None, None),
            Vec::<PreflightFinding>::new()
        );

        // Sub-optimal AWS default: cubic + (16 MiB - 1) produces both warnings.
        let warns =
            evaluate_linux_host_network_preflight(Some("cubic\n"), Some("4096 16384 16777215"));
        assert_eq!(warns.len(), 2);
        assert_eq!(warns[0].severity, PreflightSeverity::Warning);
        assert_eq!(warns[0].code, "host_tcp_congestion_not_bbr");
        assert_eq!(warns[1].severity, PreflightSeverity::Warning);
        assert_eq!(warns[1].code, "host_tcp_wmem_too_small");
    }

    #[cfg(not(miri))]
    #[test]
    fn probe_linux_host_network_preflight_reads_procfs_dir() {
        // Directory probe reads both sysctl files and handles missing directories cleanly.
        let unique = format!(
            "mabox-preflight-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).expect("create temp proc dir");
        std::fs::write(dir.join("tcp_congestion_control"), "cubic\n").expect("write cc");
        std::fs::write(dir.join("tcp_wmem"), "4096 16384 4194304\n").expect("write wmem");
        let probed = probe_linux_host_network_preflight_in(&dir);
        assert_eq!(probed.len(), 2);
        assert_eq!(probed[0].code, "host_tcp_congestion_not_bbr");
        assert_eq!(probed[1].code, "host_tcp_wmem_too_small");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            probe_linux_host_network_preflight_in(&dir),
            Vec::<PreflightFinding>::new()
        );
    }

    #[test]
    fn enforce_preflight_blocks_errors_unless_force_is_set() {
        assert!(!parse_force_flag(&[
            "migrate".to_owned(),
            "--check".to_owned()
        ]));
        assert!(parse_force_flag(&["--force".to_owned()]));

        let warn_only = vec![PreflightFinding {
            code: "w",
            severity: PreflightSeverity::Warning,
            message: "warn msg".to_owned(),
            hint: None,
        }];
        let passed = enforce_preflight(warn_only, false).expect("warnings alone do not fail");
        assert_eq!(passed.len(), 1);
        assert_eq!(passed[0].message, "warn msg");

        let mixed = vec![
            PreflightFinding {
                code: "e1",
                severity: PreflightSeverity::Error,
                message: "bad env".to_owned(),
                hint: Some("fix it"),
            },
            PreflightFinding {
                code: "w1",
                severity: PreflightSeverity::Warning,
                message: "cubic".to_owned(),
                hint: None,
            },
        ];
        let err = enforce_preflight(mixed.clone(), false).expect_err("must fail without --force");
        assert!(err.contains("[e1] bad env"));
        assert!(err.contains("(hint: fix it)"));
        assert!(err.contains("--force"));

        let err_no_hint = enforce_preflight(
            vec![PreflightFinding {
                code: "e2",
                severity: PreflightSeverity::Error,
                message: "plain error".to_owned(),
                hint: None,
            }],
            false,
        )
        .expect_err("error without hint still fails");
        assert!(err_no_hint.contains("[e2] plain error"));
        assert!(!err_no_hint.contains("(hint:"));

        let forced = enforce_preflight(mixed, true).expect("--force downgrades errors to warnings");
        assert_eq!(forced.len(), 2);
        assert!(
            forced
                .iter()
                .all(|f| f.severity == PreflightSeverity::Warning)
        );
        assert!(
            forced
                .iter()
                .any(|f| f.message == "[FORCED OVERRIDE] bad env")
        );
        assert!(forced.iter().any(|f| f.message == "cubic"));
    }
}
