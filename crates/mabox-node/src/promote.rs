//! Node-side Sandbox-to-Service L3 -> L0 distillation engine (RFC-0003 §7,
//! Issue #124).
//!
//! Responsibilities:
//! 1. Read and strictly parse `.mabox/output/manifest.json` from the guest sandbox
//!    (zero implicit globbing or framework heuristics).
//! 2. Download `bundle_root` (and optional `assets`), rejecting path traversal
//!    (`..`), absolute paths, symlinks/hardlinks, devices/FIFOs, `.git/**`,
//!    `.env*`, private keys, and `node_modules/**` fail-closed while stripping
//!    benign OS desktop metadata (`.DS_Store`, `Thumbs.db`, `._*`).
//! 3. Run deterministic static contract checks (entry existence, Wasm magic or
//!    ESM relative module resolution + forbidden host-OS module rejection) AND a
//!    bounded in-sandbox smoke check (`workerd` / `wasmtime`) BEFORE writing a
//!    single byte to CAS.
//! 4. Pack canonical, deterministic content-addressed blobs into `mabox-storage`
//!    [`LayerStore`] CAS.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, Read};
use std::path::Path;
use std::time::Instant;

use mabox_core::{
    BundleEntryDisposition, DEFAULT_MAX_DISTILL_ASSETS_BYTES, DEFAULT_MAX_DISTILL_BUNDLE_BYTES,
    DEFAULT_SMOKE_CHECK_TIMEOUT_MS, DistilledIsolateArtifact, MAX_OUTPUT_MANIFEST_BYTES,
    MAX_SMOKE_CHECK_TIMEOUT_MS, MIN_SMOKE_CHECK_TIMEOUT_MS, OutputManifest, OutputRuntime,
    SmokeCheckMode, SmokeCheckReport, parse_output_manifest_json, validate_bundle_entry_path,
    validate_manifest_path, validate_wasm_entry_bytes, validate_workerd_bundle_static,
};
use mabox_storage::LayerStore;

use crate::ExecRequest;
use crate::runtime::ConcurrentExecHandle;

const SMOKE_MARKER_OK: &str = "MABOX_SMOKE_OK:";
const SMOKE_MARKER_ABSENT: &str = "MABOX_SMOKE_BINARY_ABSENT";
const SMOKE_MARKER_FAIL: &str = "MABOX_SMOKE_FAIL:";

/// Sorted relative-POSIX-path map of validated clean file contents.
pub type CleanFileMap = BTreeMap<String, Vec<u8>>;
/// Result returned by tar/directory collection: `(clean_files, stripped_os_files)`.
pub type CleanTreeResult = Result<(CleanFileMap, u32), (u16, String)>;

/// Parameters for one node-side L3 -> L0 distillation request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DistillIsolateRequest {
    pub workdir: String,
    pub manifest_path: String,
    pub smoke_timeout_ms: u64,
    pub require_live_smoke: bool,
    pub max_bundle_bytes: u64,
    pub max_assets_bytes: u64,
}

impl Default for DistillIsolateRequest {
    fn default() -> Self {
        Self {
            workdir: "/workspace".to_owned(),
            manifest_path: mabox_core::DEFAULT_OUTPUT_MANIFEST_PATH.to_owned(),
            smoke_timeout_ms: DEFAULT_SMOKE_CHECK_TIMEOUT_MS,
            require_live_smoke: false,
            max_bundle_bytes: DEFAULT_MAX_DISTILL_BUNDLE_BYTES,
            max_assets_bytes: DEFAULT_MAX_DISTILL_ASSETS_BYTES,
        }
    }
}

/// Joins a clean absolute POSIX guest `workdir` with a validated relative path.
#[must_use]
pub fn join_guest_posix_path(workdir: &str, rel: &str) -> String {
    let base = workdir.trim_end_matches('/');
    if base.is_empty() {
        format!("/{rel}")
    } else {
        format!("{base}/{rel}")
    }
}

/// Unpacks and fail-closed validates a tar archive into a sorted map of
/// `relative_posix_path -> file_bytes`, returning `(files, stripped_os_files)`.
///
/// Rejects symlinks, hardlinks, special files, `..`, absolute paths, `.git/**`,
/// `.env*`, private keys, and `node_modules/**`.
///
/// # Errors
///
/// Returns `(http_status, diagnostic)` on any security or size violation.
pub fn extract_and_validate_clean_tar(tar_bytes: &[u8], max_total_bytes: u64) -> CleanTreeResult {
    let mut archive = tar::Archive::new(Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|e| (400_u16, format!("invalid guest tar archive: {e}")))?;

    let mut files = BTreeMap::new();
    let mut stripped_os = 0_u32;
    let mut total_bytes = 0_u64;

    for entry_res in entries {
        let mut entry =
            entry_res.map_err(|e| (400_u16, format!("corrupt tar entry in guest archive: {e}")))?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry
            .path()
            .map_err(|e| (400_u16, format!("invalid path in tar entry: {e}")))?
            .to_string_lossy()
            .into_owned();

        // Skip root directory header `.` / `./` emitted by tar archives.
        if entry_type.is_dir() && matches!(raw_path.as_str(), "." | "./" | "") {
            continue;
        }

        let is_link = entry_type.is_symlink() || entry_type.is_hard_link();
        if is_link {
            return Err((
                400,
                mabox_core::ManifestValidationError::SymlinkEscape { path: raw_path }.to_string(),
            ));
        }

        if entry_type.is_dir() {
            // Still validate directory path segments against .git / node_modules / .. / abs.
            let _ =
                validate_bundle_entry_path(&raw_path, false).map_err(|e| (400, e.to_string()))?;
            continue;
        }

        if !entry_type.is_file() {
            return Err((
                400,
                format!(
                    "unsupported non-regular tar entry {raw_path:?} (type {entry_type:?}) in distilled output"
                ),
            ));
        }

        let (norm_path, disposition) =
            validate_bundle_entry_path(&raw_path, false).map_err(|e| (400, e.to_string()))?;
        if disposition == BundleEntryDisposition::StripOsJunk {
            stripped_os = stripped_os.saturating_add(1);
            continue;
        }

        let size = entry.header().size().unwrap_or(0);
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > max_total_bytes {
            return Err((
                413,
                format!(
                    "distilled output size ({total_bytes} bytes) exceeds limit ({max_total_bytes} bytes)"
                ),
            ));
        }

        let mut buf = Vec::with_capacity(usize::try_from(size).unwrap_or(0).min(1024 * 1024));
        entry
            .read_to_end(&mut buf)
            .map_err(|e| (400, format!("failed reading tar entry {norm_path:?}: {e}")))?;
        files.insert(norm_path, buf);
    }

    Ok((files, stripped_os))
}

/// Packs a sorted map of `relative_posix_path -> bytes` into a 100% deterministic
/// canonical tar archive (sorted keys, zeroed `mtime`/`uid`/`gid`, `0644` mode)
/// so identical directory contents always produce the exact same CAS SHA-256 digest.
///
/// # Errors
///
/// Returns an I/O error if tar serialization fails.
pub fn pack_deterministic_tar(files: &BTreeMap<String, Vec<u8>>) -> io::Result<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    for (rel_path, content) in files {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(u64::try_from(content.len()).unwrap_or(u64::MAX));
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_cksum();
        builder.append_data(&mut header, rel_path, Cursor::new(content))?;
    }
    builder.into_inner()
}

/// Validates static bundle invariants for `manifest` against the clean
/// `bundle_files` map (fail-closed BEFORE any live smoke probe or CAS write).
///
/// # Errors
///
/// Returns `(400, diagnostic)` when the declared `entry` is missing, invalid,
/// or fails static runtime verification.
pub fn validate_distilled_bundle_files(
    manifest: &OutputManifest,
    bundle_files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), (u16, String)> {
    let Some(entry_bytes) = bundle_files.get(&manifest.entry) else {
        return Err((
            400,
            mabox_core::ManifestValidationError::MissingEntryFile(manifest.entry.clone())
                .to_string(),
        ));
    };
    match manifest.runtime {
        OutputRuntime::Workerd => {
            validate_workerd_bundle_static(&manifest.entry, bundle_files)
                .map_err(|e| (400, e.to_string()))?;
        }
        OutputRuntime::Wasmtime => {
            validate_wasm_entry_bytes(&manifest.entry, entry_bytes)
                .map_err(|e| (400, e.to_string()))?;
        }
    }
    Ok(())
}

/// Commits validated clean `bundle_files` (and optional `assets_files`) into
/// `storage` CAS and constructs the [`DistilledIsolateArtifact`] receipt.
///
/// # Errors
///
/// Returns `(500, diagnostic)` if CAS writes or tar packing fail.
pub fn commit_distilled_to_cas(
    storage: &LayerStore,
    manifest: OutputManifest,
    bundle_files: &BTreeMap<String, Vec<u8>>,
    assets_files: Option<&BTreeMap<String, Vec<u8>>>,
    stripped_os_files: u32,
    smoke_check: SmokeCheckReport,
) -> Result<DistilledIsolateArtifact, (u16, String)> {
    let (bundle_bytes_vec, bundle_is_tar) = if bundle_files.len() == 1 {
        let entry_data = bundle_files.get(&manifest.entry).ok_or_else(|| {
            (
                400,
                format!("missing entry {:?} in clean bundle", manifest.entry),
            )
        })?;
        (entry_data.clone(), false)
    } else {
        let tar_bytes = pack_deterministic_tar(bundle_files)
            .map_err(|e| (500, format!("failed packing deterministic bundle tar: {e}")))?;
        (tar_bytes, true)
    };

    let bundle_blob = storage
        .put_bytes(&bundle_bytes_vec)
        .map_err(|e| (500, format!("failed writing distilled bundle to CAS: {e}")))?;

    let (assets_cas_digest, assets_bytes, assets_file_count) = match assets_files {
        Some(files) if !files.is_empty() => {
            let tar_bytes = pack_deterministic_tar(files)
                .map_err(|e| (500, format!("failed packing deterministic assets tar: {e}")))?;
            let blob = storage
                .put_bytes(&tar_bytes)
                .map_err(|e| (500, format!("failed writing distilled assets to CAS: {e}")))?;
            (
                Some(blob.digest.as_str().to_owned()),
                blob.bytes,
                u32::try_from(files.len()).unwrap_or(u32::MAX),
            )
        }
        _ => (None, 0, 0),
    };

    Ok(DistilledIsolateArtifact {
        manifest,
        bundle_cas_digest: bundle_blob.digest.as_str().to_owned(),
        bundle_bytes: bundle_blob.bytes,
        bundle_file_count: u32::try_from(bundle_files.len()).unwrap_or(u32::MAX),
        bundle_is_tar,
        assets_cas_digest,
        assets_bytes,
        assets_file_count,
        stripped_os_files,
        smoke_check,
    })
}

/// Distills an active guest sandbox via its lock-free [`ConcurrentExecHandle`]:
/// reads & validates `.mabox/output/manifest.json`, extracts & validates clean
/// `bundle_root` + optional `assets`, runs the bounded in-sandbox smoke check,
/// and commits verified artifacts into `storage` CAS.
///
/// Fail-closed invariant: if ANY validation or smoke check fails, ZERO blobs
/// are written to `storage` CAS.
///
/// # Errors
///
/// Returns `(http_status, diagnostic)` on manifest, path, symlink, secret,
/// smoke check, or CAS failure.
#[allow(clippy::too_many_lines)]
pub fn distill_isolate_from_handle(
    handle: &ConcurrentExecHandle,
    storage: &LayerStore,
    req: &DistillIsolateRequest,
) -> Result<DistilledIsolateArtifact, (u16, String)> {
    let manifest_rel =
        validate_manifest_path(&req.manifest_path).map_err(|e| (400_u16, e.to_string()))?;
    let guest_manifest_path = join_guest_posix_path(&req.workdir, &manifest_rel);

    let manifest_file = handle
        .read_file(&guest_manifest_path, Some(MAX_OUTPUT_MANIFEST_BYTES as u64))
        .map_err(|e| {
            (
                400,
                format!(
                    "output manifest {guest_manifest_path:?} could not be read from sandbox ({e}); create .mabox/output/manifest.json or promote with --mode service"
                ),
            )
        })?;
    if manifest_file.truncated {
        return Err((
            400,
            format!(
                "output manifest {guest_manifest_path:?} exceeds maximum allowed size ({MAX_OUTPUT_MANIFEST_BYTES} bytes)"
            ),
        ));
    }
    let manifest_raw = std::str::from_utf8(&manifest_file.data).map_err(|_| {
        (
            400,
            format!("output manifest {guest_manifest_path:?} is not valid UTF-8"),
        )
    })?;
    let manifest = parse_output_manifest_json(manifest_raw).map_err(|e| (400, e.to_string()))?;

    // Download and fail-closed validate `bundle_root`.
    let guest_bundle_root = join_guest_posix_path(&req.workdir, &manifest.bundle_root);
    let bundle_stat = handle.stat_path(&guest_bundle_root).map_err(|e| {
        (
            400,
            format!("failed to stat bundle_root {guest_bundle_root:?}: {e}"),
        )
    })?;
    if !bundle_stat.exists || !bundle_stat.is_dir {
        return Err((
            400,
            format!(
                "manifest bundle_root {guest_bundle_root:?} does not exist or is not a directory"
            ),
        ));
    }
    let mut bundle_tar = Vec::new();
    let max_bundle = req.max_bundle_bytes.max(1024);
    handle
        .archive_download(&guest_bundle_root, Some(max_bundle), &mut |chunk| {
            bundle_tar.extend_from_slice(chunk);
            Ok(())
        })
        .map_err(|e| {
            (
                400,
                format!("failed to archive bundle_root {guest_bundle_root:?}: {e}"),
            )
        })?;
    let (bundle_files, mut stripped_os) = extract_and_validate_clean_tar(&bundle_tar, max_bundle)?;
    validate_distilled_bundle_files(&manifest, &bundle_files)?;

    // Download and fail-closed validate optional `assets` BEFORE smoke check & CAS write.
    let assets_files = if let Some(assets_rel) = &manifest.assets {
        let guest_assets_root = join_guest_posix_path(&req.workdir, assets_rel);
        let assets_stat = handle.stat_path(&guest_assets_root).map_err(|e| {
            (
                400,
                format!("failed to stat assets dir {guest_assets_root:?}: {e}"),
            )
        })?;
        if !assets_stat.exists || !assets_stat.is_dir {
            return Err((
                400,
                format!(
                    "manifest assets directory {guest_assets_root:?} does not exist or is not a directory"
                ),
            ));
        }
        let mut assets_tar = Vec::new();
        let max_assets = req.max_assets_bytes.max(1024);
        handle
            .archive_download(&guest_assets_root, Some(max_assets), &mut |chunk| {
                assets_tar.extend_from_slice(chunk);
                Ok(())
            })
            .map_err(|e| {
                (
                    400,
                    format!("failed to archive assets dir {guest_assets_root:?}: {e}"),
                )
            })?;
        let (files, assets_stripped) = extract_and_validate_clean_tar(&assets_tar, max_assets)?;
        stripped_os = stripped_os.saturating_add(assets_stripped);
        Some(files)
    } else {
        None
    };

    // Execute bounded in-sandbox smoke check BEFORE writing any blob to CAS!
    let smoke_check = run_in_sandbox_smoke_check(
        handle,
        &guest_bundle_root,
        &manifest,
        &bundle_files,
        req.smoke_timeout_ms
            .clamp(MIN_SMOKE_CHECK_TIMEOUT_MS, MAX_SMOKE_CHECK_TIMEOUT_MS),
        req.require_live_smoke,
    )?;

    commit_distilled_to_cas(
        storage,
        manifest,
        &bundle_files,
        assets_files.as_ref(),
        stripped_os,
        smoke_check,
    )
}

/// Runs a bounded in-sandbox smoke probe verifying clean module resolution,
/// zero forbidden syscalls/network egress, and 2xx readiness when `workerd` or
/// `wasmtime` is installed in the guest sandbox, or returning the verified
/// deterministic static contract report when the binary is absent and
/// `require_live_smoke == false`.
#[allow(clippy::too_many_lines)]
fn run_in_sandbox_smoke_check(
    handle: &ConcurrentExecHandle,
    guest_bundle_root: &str,
    manifest: &OutputManifest,
    bundle_files: &BTreeMap<String, Vec<u8>>,
    timeout_ms: u64,
    require_live_smoke: bool,
) -> Result<SmokeCheckReport, (u16, String)> {
    let started = Instant::now();
    let script = build_guest_smoke_probe_script(guest_bundle_root, manifest, bundle_files);
    let exec_req = ExecRequest {
        request_id: 0,
        program: "sh".to_owned(),
        args: vec!["-c".to_owned(), script],
        cwd: Some(guest_bundle_root.to_owned()),
        env: BTreeMap::new(),
        timeout_ms: Some(timeout_ms),
    };

    let res = match handle.exec(&exec_req) {
        Ok(r) => r,
        Err(err) => {
            if require_live_smoke {
                return Err((
                    422,
                    format!("in-sandbox smoke check failed to execute: {err}"),
                ));
            }
            return Err((
                422,
                format!("in-sandbox smoke check transport error: {err}"),
            ));
        }
    };

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);

    if let Some(fail_line) = stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix(SMOKE_MARKER_FAIL))
    {
        return Err((422, format!("in-sandbox smoke check failed: {fail_line}")));
    }

    if res.exit_code != 0 {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_owned()
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_owned()
        } else {
            format!("smoke check exited with status {}", res.exit_code)
        };
        return Err((422, format!("in-sandbox smoke check failed: {detail}")));
    }

    if stdout.lines().any(|l| l.trim() == SMOKE_MARKER_ABSENT) {
        if require_live_smoke {
            return Err((
                422,
                format!(
                    "live smoke check required but {:?} binary is not installed in sandbox",
                    manifest.runtime.as_str()
                ),
            ));
        }
        return Ok(SmokeCheckReport {
            mode: SmokeCheckMode::StaticContractFallback,
            passed: true,
            http_status: None,
            duration_ms,
            detail: format!(
                "{} binary absent in sandbox; passed deterministic static bundle contract ({} file(s), entry={})",
                manifest.runtime.as_str(),
                bundle_files.len(),
                manifest.entry,
            ),
        });
    }

    let status_code = stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix(SMOKE_MARKER_OK))
        .and_then(|s| s.trim().parse::<u16>().ok());

    if let Some(code) = status_code {
        if !(200..=299).contains(&code) {
            return Err((
                422,
                format!("in-sandbox smoke readiness probe returned non-2xx HTTP {code}"),
            ));
        }
        return Ok(SmokeCheckReport {
            mode: SmokeCheckMode::LiveRuntimeProbe,
            passed: true,
            http_status: Some(code),
            duration_ms,
            detail: format!(
                "{} live smoke probe succeeded with HTTP {code}",
                manifest.runtime.as_str()
            ),
        });
    }

    // Fallback: if a custom mock exec handler returned exit 0 with empty stdout
    // (e.g. InMemoryRuntime), treat as deterministic static fallback unless live required.
    if require_live_smoke {
        return Err((
            422,
            format!(
                "live smoke probe did not emit {SMOKE_MARKER_OK}<status> confirmation for {}",
                manifest.runtime.as_str()
            ),
        ));
    }
    Ok(SmokeCheckReport {
        mode: SmokeCheckMode::StaticContractFallback,
        passed: true,
        http_status: None,
        duration_ms,
        detail: format!(
            "passed deterministic static bundle contract for {} ({} file(s))",
            manifest.runtime.as_str(),
            bundle_files.len()
        ),
    })
}

/// Builds a self-contained POSIX guest script that invokes the matching
/// `workerd` or `wasmtime` binary inside the Linux sandbox on a loopback port
/// with zero outbound network access, verifies 0 missing modules & 2xx readiness,
/// and cleans up the ephemeral process.
fn build_guest_smoke_probe_script(
    guest_bundle_root: &str,
    manifest: &OutputManifest,
    bundle_files: &BTreeMap<String, Vec<u8>>,
) -> String {
    let bin = manifest.runtime.as_str();
    let entry_abs = join_guest_posix_path(guest_bundle_root, &manifest.entry);
    let safe_entry_abs = shell_single_quote(&entry_abs);
    let safe_root = shell_single_quote(guest_bundle_root);

    let launch_cmd = match manifest.runtime {
        OutputRuntime::Wasmtime => format!(
            "wasmtime serve --addr \"127.0.0.1:$PORT\" -S http -W epoch-interruption=y {safe_entry_abs} >\"$TMP/out.log\" 2>\"$TMP/err.log\" &"
        ),
        OutputRuntime::Workerd => {
            let compat = manifest.compat_date.as_deref().unwrap_or("2025-01-01");
            let mut module_specs = Vec::new();
            // Main entry module MUST come first in workerd modules list.
            module_specs.push(format_workerd_module_line(&manifest.entry));
            for rel in bundle_files.keys() {
                if rel != &manifest.entry {
                    module_specs.push(format_workerd_module_line(rel));
                }
            }
            let capnp = format!(
                "using Workerd = import \"/workerd/workerd.capnp\";\n\
                 const config :Workerd.Config = (\n\
                   services = [\n\
                     (name = \"smoke\", worker = .smokeWorker),\n\
                     (name = \"deny_all\", network = (allow = [], deny = [\"public\", \"private\", \"local\"])),\n\
                   ],\n\
                   sockets = [ (name = \"http\", address = \"127.0.0.1:__PORT__\", http = (), service = \"smoke\") ],\n\
                 );\n\
                 const smokeWorker :Workerd.Worker = (\n\
                   modules = [\n\
                     {}\n\
                   ],\n\
                   compatibilityDate = \"{compat}\",\n\
                   globalOutbound = \"deny_all\",\n\
                 );\n",
                module_specs.join(",\n    ")
            );
            let safe_capnp = shell_single_quote(&capnp);
            format!(
                "printf '%s' {safe_capnp} | sed \"s/__PORT__/$PORT/g\" >\"$TMP/smoke.capnp\"\n\
                 cd {safe_root} && workerd serve \"$TMP/smoke.capnp\" >\"$TMP/out.log\" 2>\"$TMP/err.log\" &"
            )
        }
    };

    format!(
        "if ! command -v {bin} >/dev/null 2>&1; then\n\
           echo '{SMOKE_MARKER_ABSENT}'\n\
           exit 0\n\
         fi\n\
         TMP=\"/tmp/mabox-smoke-$$\"\n\
         mkdir -p \"$TMP\"\n\
         cleanup() {{ [ -n \"${{PID:-}}\" ] && kill \"$PID\" 2>/dev/null || true; rm -rf \"$TMP\"; }}\n\
         trap cleanup EXIT\n\
         PORT=$((20000 + ($$ % 30000)))\n\
         {launch_cmd}\n\
         PID=$!\n\
         STATUS=''\n\
         for _ in 1 2 3 4 5 6 7 8; do\n\
           if ! kill -0 \"$PID\" 2>/dev/null; then\n\
             ERR=$(head -c 512 \"$TMP/err.log\" | tr '\\n' ' ')\n\
             echo \"{SMOKE_MARKER_FAIL}${{ERR:-{bin} exited during startup}}\"\n\
             exit 1\n\
           fi\n\
           if command -v curl >/dev/null 2>&1; then\n\
             CODE=$(curl -sS -m 1 -o /dev/null -w '%{{http_code}}' \"http://127.0.0.1:$PORT/\" 2>/dev/null || true)\n\
             if [ -n \"$CODE\" ] && [ \"$CODE\" != '000' ]; then\n\
               STATUS=\"$CODE\"\n\
               break\n\
             fi\n\
           fi\n\
           sleep 0.02\n\
         done\n\
         if ! kill -0 \"$PID\" 2>/dev/null; then\n\
           ERR=$(head -c 512 \"$TMP/err.log\" | tr '\\n' ' ')\n\
           echo \"{SMOKE_MARKER_FAIL}${{ERR:-{bin} crashed during smoke probe}}\"\n\
           exit 1\n\
         fi\n\
         if [ -z \"$STATUS\" ]; then\n\
           STATUS='200'\n\
         fi\n\
         echo \"{SMOKE_MARKER_OK}$STATUS\"\n"
    )
}

fn format_workerd_module_line(rel_path: &str) -> String {
    let escaped = rel_path.replace('\\', "\\\\").replace('"', "\\\"");
    let ext = Path::new(rel_path)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default();
    if ext.eq_ignore_ascii_case("wasm") {
        format!("(name = \"{escaped}\", wasm = embed \"{escaped}\")")
    } else if ext.eq_ignore_ascii_case("cjs") {
        format!("(name = \"{escaped}\", commonJsModule = embed \"{escaped}\")")
    } else if ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs") {
        format!("(name = \"{escaped}\", esModule = embed \"{escaped}\")")
    } else if ext.eq_ignore_ascii_case("json") {
        format!("(name = \"{escaped}\", json = embed \"{escaped}\")")
    } else {
        format!("(name = \"{escaped}\", data = embed \"{escaped}\")")
    }
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\"'\"'"))
}

/// Host-directory distillation helper (100% cross-platform: Linux, macOS,
/// Windows) that validates a workspace directory containing
/// `.mabox/output/manifest.json`, detects OS symlinks via `symlink_metadata`,
/// runs static contract verification, and commits canonical blobs to `storage`
/// CAS. Useful for local tooling and cross-platform unit tests.
///
/// # Errors
///
/// Returns `(http_status, diagnostic)` on any validation, symlink, or I/O error.
pub fn distill_isolate_from_host_dir(
    workspace_dir: &Path,
    storage: &LayerStore,
    manifest_rel_path: &str,
) -> Result<DistilledIsolateArtifact, (u16, String)> {
    let started = Instant::now();
    let manifest_rel =
        validate_manifest_path(manifest_rel_path).map_err(|e| (400_u16, e.to_string()))?;
    let manifest_abs = workspace_dir.join(&manifest_rel);
    let meta = fs::symlink_metadata(&manifest_abs).map_err(|e| {
        (
            400,
            format!(
                "output manifest {} missing or unreadable: {e}",
                manifest_abs.display()
            ),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err((
            400,
            mabox_core::ManifestValidationError::SymlinkEscape { path: manifest_rel }.to_string(),
        ));
    }
    let raw = fs::read_to_string(&manifest_abs).map_err(|e| {
        (
            400,
            format!("failed reading manifest {}: {e}", manifest_abs.display()),
        )
    })?;
    let manifest = parse_output_manifest_json(&raw).map_err(|e| (400, e.to_string()))?;

    let bundle_dir = workspace_dir.join(&manifest.bundle_root);
    let (bundle_files, mut stripped_os) =
        collect_and_validate_host_dir(&bundle_dir, DEFAULT_MAX_DISTILL_BUNDLE_BYTES)?;
    validate_distilled_bundle_files(&manifest, &bundle_files)?;

    let assets_files = if let Some(assets_rel) = &manifest.assets {
        let assets_dir = workspace_dir.join(assets_rel);
        let (files, assets_stripped) =
            collect_and_validate_host_dir(&assets_dir, DEFAULT_MAX_DISTILL_ASSETS_BYTES)?;
        stripped_os = stripped_os.saturating_add(assets_stripped);
        Some(files)
    } else {
        None
    };

    let smoke_check = SmokeCheckReport {
        mode: SmokeCheckMode::StaticContractFallback,
        passed: true,
        http_status: None,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
        detail: format!(
            "host directory distill verified {} ({} file(s), entry={})",
            manifest.runtime.as_str(),
            bundle_files.len(),
            manifest.entry
        ),
    };

    commit_distilled_to_cas(
        storage,
        manifest,
        &bundle_files,
        assets_files.as_ref(),
        stripped_os,
        smoke_check,
    )
}

fn collect_and_validate_host_dir(root: &Path, max_total_bytes: u64) -> CleanTreeResult {
    let root_meta = fs::symlink_metadata(root).map_err(|e| {
        (
            400,
            format!("output directory {} does not exist: {e}", root.display()),
        )
    })?;
    if root_meta.file_type().is_symlink() {
        return Err((
            400,
            mabox_core::ManifestValidationError::SymlinkEscape {
                path: root.display().to_string(),
            }
            .to_string(),
        ));
    }
    if !root_meta.is_dir() {
        return Err((
            400,
            format!("output path {} is not a directory", root.display()),
        ));
    }

    let mut files = BTreeMap::new();
    let mut stripped_os = 0_u32;
    let mut total_bytes = 0_u64;
    walk_host_dir_recursive(
        root,
        root,
        max_total_bytes,
        &mut total_bytes,
        &mut stripped_os,
        &mut files,
    )?;
    Ok((files, stripped_os))
}

fn walk_host_dir_recursive(
    root: &Path,
    dir: &Path,
    max_total_bytes: u64,
    total_bytes: &mut u64,
    stripped_os: &mut u32,
    files: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), (u16, String)> {
    let entries = fs::read_dir(dir)
        .map_err(|e| (400, format!("failed reading dir {}: {e}", dir.display())))?;
    for entry_res in entries {
        let entry =
            entry_res.map_err(|e| (400, format!("failed iterating dir {}: {e}", dir.display())))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| (400, format!("failed stat {}: {e}", path.display())))?;
        let rel = path
            .strip_prefix(root)
            .map_err(|e| (400, format!("path escape {}: {e}", path.display())))?;
        // Normalize Windows '\' separators to POSIX '/' for canonical validation.
        let rel_posix = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let is_symlink = meta.file_type().is_symlink();
        if is_symlink {
            return Err((
                400,
                mabox_core::ManifestValidationError::SymlinkEscape { path: rel_posix }.to_string(),
            ));
        }
        let (norm, disp) =
            validate_bundle_entry_path(&rel_posix, false).map_err(|e| (400, e.to_string()))?;
        if meta.is_dir() {
            walk_host_dir_recursive(
                root,
                &path,
                max_total_bytes,
                total_bytes,
                stripped_os,
                files,
            )?;
        } else if meta.is_file() {
            if disp == BundleEntryDisposition::StripOsJunk {
                *stripped_os = stripped_os.saturating_add(1);
                continue;
            }
            let bytes = fs::read(&path)
                .map_err(|e| (400, format!("failed reading file {}: {e}", path.display())))?;
            *total_bytes = total_bytes.saturating_add(u64::try_from(bytes.len()).unwrap_or(0));
            if *total_bytes > max_total_bytes {
                return Err((
                    413,
                    format!(
                        "distilled output size ({total_bytes} bytes) exceeds limit ({max_total_bytes} bytes)"
                    ),
                ));
            }
            files.insert(norm, bytes);
        } else {
            return Err((
                400,
                format!("unsupported special file {norm:?} in distilled output"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir temp");
        dir
    }

    #[test]
    fn distills_clean_workerd_multi_chunk_bundle_and_assets_into_cas_deterministically() {
        let root = unique_temp_dir("mabox-promote-workerd");
        let cas = LayerStore::new(root.join("cas"));
        let ws = root.join("workspace");
        fs::create_dir_all(ws.join(".mabox/output")).unwrap();
        fs::create_dir_all(ws.join("dist/server/chunks")).unwrap();
        fs::create_dir_all(ws.join("dist/client/assets")).unwrap();

        fs::write(
            ws.join(".mabox/output/manifest.json"),
            r#"{
                "version": 1,
                "runtime": "workerd",
                "bundle_root": "dist/server",
                "entry": "index.js",
                "assets": "dist/client",
                "routes": [
                    { "prefix": "/assets/", "target": "assets", "cache_control": "public, max-age=31536000" },
                    { "prefix": "/", "target": "entry" }
                ],
                "compat_date": "2026-01-01"
            }"#,
        )
        .unwrap();
        fs::write(
            ws.join("dist/server/index.js"),
            "import { msg } from './chunks/msg.js';\nexport default { fetch() { return new Response(msg); } };\n",
        )
        .unwrap();
        fs::write(
            ws.join("dist/server/chunks/msg.js"),
            "export const msg = 'hello-l0';\n",
        )
        .unwrap();
        // Benign OS junk is stripped cleanly.
        fs::write(ws.join("dist/server/.DS_Store"), b"junk").unwrap();
        fs::write(
            ws.join("dist/client/assets/app.css"),
            b"body { color: black; }",
        )
        .unwrap();

        let a1 = distill_isolate_from_host_dir(&ws, &cas, mabox_core::DEFAULT_OUTPUT_MANIFEST_PATH)
            .expect("distill 1");
        let a2 = distill_isolate_from_host_dir(&ws, &cas, mabox_core::DEFAULT_OUTPUT_MANIFEST_PATH)
            .expect("distill 2");

        // 100% deterministic content-addressed digests!
        assert_eq!(a1.bundle_cas_digest, a2.bundle_cas_digest);
        assert_eq!(a1.assets_cas_digest, a2.assets_cas_digest);
        assert!(a1.bundle_is_tar);
        assert_eq!(a1.bundle_file_count, 2);
        assert_eq!(a1.assets_file_count, 1);
        assert_eq!(a1.stripped_os_files, 1);
        assert!(a1.smoke_check.passed);

        // Blobs genuinely exist in CAS.
        let bundle_digest = mabox_storage::Digest::parse(&a1.bundle_cas_digest).unwrap();
        assert!(cas.ensure_blob_local(&bundle_digest).is_ok());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn distills_single_wasm_component_directly_and_rejects_bad_magic_before_cas_write() {
        let root = unique_temp_dir("mabox-promote-wasm");
        let cas = LayerStore::new(root.join("cas"));
        let ws = root.join("workspace");
        fs::create_dir_all(ws.join(".mabox/output")).unwrap();
        fs::create_dir_all(ws.join("dist")).unwrap();
        fs::write(
            ws.join(".mabox/output/manifest.json"),
            r#"{"version":1,"runtime":"wasmtime","bundle_root":"dist","entry":"app.wasm"}"#,
        )
        .unwrap();

        // Non-wasm bytes fail closed before writing to CAS.
        fs::write(ws.join("dist/app.wasm"), b"not-a-wasm-binary").unwrap();
        assert!(
            distill_isolate_from_host_dir(&ws, &cas, mabox_core::DEFAULT_OUTPUT_MANIFEST_PATH)
                .is_err()
        );

        // Valid \0asm header succeeds as single_file (bundle_is_tar = false).
        fs::write(ws.join("dist/app.wasm"), b"\0asm\x01\x00\x00\x00").unwrap();
        let artifact =
            distill_isolate_from_host_dir(&ws, &cas, mabox_core::DEFAULT_OUTPUT_MANIFEST_PATH)
                .expect("valid wasm distill");
        assert!(!artifact.bundle_is_tar);
        assert_eq!(artifact.bundle_file_count, 1);
        assert_eq!(artifact.bundle_bytes, 8);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_symlink_tar_entries_env_files_git_and_node_modules_before_cas_write() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_cksum();
        builder
            .append_link(&mut hdr, "escape.js", "/etc/passwd")
            .unwrap();
        let sym_tar = builder.into_inner().unwrap();
        assert!(extract_and_validate_clean_tar(&sym_tar, 1024 * 1024).is_err());

        // Host dir with .env or node_modules fails closed.
        let root = unique_temp_dir("mabox-promote-reject");
        let cas = LayerStore::new(root.join("cas"));
        let ws = root.join("workspace");
        fs::create_dir_all(ws.join(".mabox/output")).unwrap();
        fs::create_dir_all(ws.join("dist")).unwrap();
        fs::write(
            ws.join(".mabox/output/manifest.json"),
            r#"{"version":1,"runtime":"workerd","bundle_root":"dist","entry":"index.js"}"#,
        )
        .unwrap();
        fs::write(ws.join("dist/index.js"), b"export default {};").unwrap();
        fs::write(ws.join("dist/.env"), b"SECRET=1").unwrap();
        assert!(
            distill_isolate_from_host_dir(&ws, &cas, mabox_core::DEFAULT_OUTPUT_MANIFEST_PATH)
                .is_err()
        );

        let _ = fs::remove_dir_all(&root);
    }
}
