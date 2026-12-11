//! ADR-024 Phase 4: Isolated `BuildEngine::Buildkit` microVM orchestration,
//! zero-credential `mabox-vfs` `MountKind::ObjectStore` cache prefix fencing,
//! and fail-closed no-host-mount `/dev/vdc` opaque CAS ingestion (`INV-S29`,
//! `INV-L16`).
//!
//! Three mandatory fail-closed boundaries enforced by [`BuildkitSandboxFsm`]:
//! 1. The host kernel **never mounts** `/dev/vdc` produced by an untrusted
//!    `BuildKit` microVM — the host validates the ext4 superblock magic (`0xEF53`)
//!    strictly in pure userspace Rust and ingests opaque bytes into CAS only.
//! 2. The build VM carries **zero raw cloud credentials** — `BuildKit`'s
//!    `--import-cache` / `--export-cache type=local` targets `/mnt/build-cache`,
//!    a host-managed `mabox-vfs` `MountKind::ObjectStore` mount scoped to
//!    `build-cache/<tenant>/<template_id>/` (preventing concurrent cross-template
//!    `index.json` overwrites) while `buildkitd`'s random-write `cache.db` stays
//!    on the VM's ephemeral local disk.
//! 3. `RUN` sub-containers stay isolated from `/mnt/build-cache` and `AF_VSOCK`,
//!    and outbound network remains governed by `default_egress = Deny`,
//!    `allow_private_ips = false` (IMDS blocked), and explicit
//!    `build_network_allowed_hosts`.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use mabox_control::{
    DockerfileBuildSpec, MountKind, MountSpec, MountWriteMode, NetworkAction, NetworkPolicy,
    NetworkMode, ObjectStoreMountConfig, ObjectStorePermissions, SandboxPolicy, TemplateSpec,
    VfsSyncMode,
};
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::buildkit_sandbox::{
    BuildkitPhase, BuildkitSandboxEvent, BuildkitSandboxFsm, BuildkitSandboxState,
    Ext4SuperblockSummary, validate_buildkit_cache_prefix,
    validate_untrusted_ext4_superblock_header,
};
use mabox_oci::compute_step_cache_key;
use mabox_storage::{BlobRef, LayerStore, RootfsChunkIndex};

use crate::metrics::record_buildkit_opaque_ingest;
use crate::template_builder::sanitize_template_path_segment;

/// Guest mount point inside the `BuildKit` daemon namespace backed by host-managed
/// `mabox-vfs` (`MountKind::ObjectStore`). Never bind-mounted into `RUN` steps.
pub const BUILDKIT_VFS_CACHE_MOUNT_PATH: &str = "/mnt/build-cache";
/// Guest mount point holding the unpacked build context and `Dockerfile`.
pub const BUILDKIT_CONTEXT_MOUNT_PATH: &str = "/mnt/build-context";
/// Guest mount point inside the `BuildKit` VM where the ephemeral target ext4
/// block device (`/dev/vdc`) is mounted for zero-tar `--output type=local`.
pub const BUILDKIT_TARGET_OUT_MOUNT_PATH: &str = "/mnt/out_ext4";
/// Guest raw block device path attached as `/dev/vdc` for direct ext4 export.
pub const BUILDKIT_TARGET_BLOCK_DEVICE_PATH: &str = "/dev/vdc";

/// Host-side object-store configuration backing `BuildKit`'s zero-credential
/// `mabox-vfs` `MountKind::ObjectStore` cache mount.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildkitCacheStoreConfig {
    pub endpoint: String,
    pub bucket: String,
    pub region: Option<String>,
    /// Host-side secret reference (`env://...` or `file:///...`) resolved
    /// strictly on the host by `mabox-vfs`; never exposed inside the VM.
    pub credential_ref: Option<String>,
}

/// Complete, validated execution plan for one isolated `BuildEngine::Buildkit`
/// template build.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildkitExecutionPlan {
    pub tenant: String,
    pub template_id: String,
    pub cache_key: String,
    pub cache_prefix: String,
    pub buildctl_args: Vec<String>,
    pub policy: SandboxPolicy,
    pub target_vdc_host_path: PathBuf,
    pub run_step_isolated: bool,
}

/// Output produced after userspace ext4 superblock validation and opaque CAS
/// ingestion of a `BuildKit` target `/dev/vdc` image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildkitIngestResult {
    pub rootfs_blob: BlobRef,
    pub superblock: Ext4SuperblockSummary,
    pub chunk_index: Option<RootfsChunkIndex>,
}

/// Computes the canonical tenant- and template-scoped `mabox-vfs` cache prefix
/// `build-cache/<sanitized_tenant>/<sanitized_template_id>/` and validates it
/// fail-closed via [`validate_buildkit_cache_prefix`] (`INV-S29`).
///
/// Scoping per `(tenant, template_id)` prevents concurrent builds of different
/// templates within the same tenant from racing on OCI-layout `index.json`.
///
/// # Errors
///
/// Returns an error string if the prefix fails fail-closed validation.
pub fn buildkit_cache_prefix(tenant: &str, template_id: &str) -> Result<String, String> {
    let clean_tenant = sanitize_template_path_segment(tenant);
    let clean_template = sanitize_template_path_segment(template_id);
    let prefix = format!("build-cache/{clean_tenant}/{clean_template}/");
    validate_buildkit_cache_prefix(&clean_tenant, &clean_template, &prefix)
        .map_err(|err| format!("invalid BuildKit VFS cache prefix: {err:?}"))?;
    Ok(prefix)
}

/// Computes the deterministic tenant-scoped `BuildKit` `full_cache_key` covering
/// `Dockerfile` content, build context ref, target stage, `build_args`, VM
/// shape, guest-agent digest, and compatibility class.
#[must_use]
pub fn compute_buildkit_full_cache_key(
    tenant: &str,
    spec: &TemplateSpec,
    dockerfile: &DockerfileBuildSpec,
    tap_enabled: bool,
    guest_agent_sha256: &str,
    compat_class_id: &str,
) -> String {
    let payload = serde_json::json!({
        "engine": "buildkit",
        "tenant": tenant,
        "dockerfile": dockerfile.content,
        "context_ref": dockerfile.context_ref,
        "target_stage": dockerfile.target_stage,
        "build_args": dockerfile.build_args,
        "arch": spec.arch,
        "isolation_class": spec.effective_isolation_class(),
        "vcpu_count": spec.vcpu_count,
        "memory_mib": spec.memory_mib,
        "disk_size_mib": spec.disk_size_mib,
        "bake_snapshot": spec.bake_snapshot,
        "tap_enabled": tap_enabled,
        "gpu_count": spec.gpu_count,
        "guest_agent_sha256": guest_agent_sha256,
        "compat_class_id": compat_class_id,
    });
    let encoded = serde_json::to_vec(&payload).unwrap_or_default();
    compute_step_cache_key("buildkit-full-v1", &encoded)
}

/// Constructs a host-managed `MountKind::ObjectStore` [`MountSpec`] for
/// `BuildKit`'s `--import-cache` / `--export-cache type=local` directory
/// (`/mnt/build-cache`), enforcing zero credentials in VM, `WriteThrough`
/// durability, and strict per-`(tenant, template_id)` prefix isolation.
///
/// # Errors
///
/// Returns an error string if the endpoint/bucket is empty or the prefix fails
/// fail-closed tenant validation (`INV-S29`).
pub fn build_buildkit_vfs_cache_mount(
    tenant: &str,
    template_id: &str,
    store: &BuildkitCacheStoreConfig,
) -> Result<MountSpec, String> {
    if store.endpoint.trim().is_empty() || store.bucket.trim().is_empty() {
        return Err("BuildKit VFS cache requires non-empty endpoint and bucket".to_owned());
    }
    let prefix = buildkit_cache_prefix(tenant, template_id)?;
    let cfg = ObjectStoreMountConfig {
        endpoint: store.endpoint.clone(),
        bucket: store.bucket.clone(),
        prefix,
        region: store.region.clone(),
        credential_ref: store.credential_ref.clone(),
        permissions: ObjectStorePermissions {
            allow_create: true,
            // Required solely for BuildKit's atomic OCI-layout `index.json`
            // replacement; content-addressed `blobs/sha256/*` are immutable.
            allow_overwrite: true,
            allow_delete: false,
            max_append_bytes: 0,
        },
        sync_mode: VfsSyncMode::WriteThrough,
        ..ObjectStoreMountConfig::default()
    };
    Ok(MountSpec {
        name: "buildkit-vfs-cache".to_owned(),
        source: String::new(),
        mount_path: BUILDKIT_VFS_CACHE_MOUNT_PATH.to_owned(),
        read_only: false,
        kind: MountKind::ObjectStore,
        write_mode: MountWriteMode::ReadWrite,
        hide_paths: Vec::new(),
        object_store: Some(cfg),
        oci_image: None,
        virtual_fs: None,
        volume: None,
    })
}

/// Builds the isolated, zero-credential [`SandboxPolicy`] for an ephemeral
/// `BuildKit` microVM (`INV-S29`):
/// - `default_egress = Deny`, `allow_private_ips = false` (IMDS blocked),
/// - `allowed_hosts = spec.build_network_allowed_hosts`,
/// - `secrets = []` (zero cloud or runtime secrets inside the VM),
/// - optional host-managed `mabox-vfs` `MountKind::ObjectStore` cache mount +
///   ephemeral target block device `/dev/vdc` (`MountKind::Block`).
///
/// # Errors
///
/// Returns an error string if VFS cache mount validation fails.
pub fn build_isolated_buildkit_policy(
    tenant: &str,
    template_id: &str,
    spec: &TemplateSpec,
    cache_store: Option<&BuildkitCacheStoreConfig>,
    target_vdc_host_path: &Path,
    tap_networking_enabled: bool,
) -> Result<SandboxPolicy, String> {
    let mut mounts = Vec::new();
    if let Some(store) = cache_store {
        mounts.push(build_buildkit_vfs_cache_mount(tenant, template_id, store)?);
    }
    mounts.push(MountSpec {
        name: "buildkit-target-ext4".to_owned(),
        source: target_vdc_host_path.display().to_string(),
        mount_path: BUILDKIT_TARGET_BLOCK_DEVICE_PATH.to_owned(),
        read_only: false,
        kind: MountKind::Block,
        write_mode: MountWriteMode::ReadWrite,
        hide_paths: Vec::new(),
        object_store: None,
        oci_image: None,
        virtual_fs: None,
        volume: None,
    });

    let mode = if tap_networking_enabled {
        NetworkMode::Tap
    } else {
        NetworkMode::Airgapped
    };
    let network = NetworkPolicy {
        default_ingress: NetworkAction::Deny,
        default_egress: NetworkAction::Deny,
        rules: Vec::new(),
        allowed_hosts: spec.build_network_allowed_hosts.clone(),
        blocked_hosts: Vec::new(),
        allow_private_ips: false,
        mode,
        ..NetworkPolicy::default()
    };

    Ok(SandboxPolicy {
        network,
        mounts,
        secrets: Vec::new(),
        ..SandboxPolicy::default()
    })
}

/// Builds the exact `buildctl build` argument vector targeting the in-VM
/// zero-credential `/mnt/build-cache` (`type=local`) and direct ext4 export
/// directory (`/mnt/out_ext4`).
#[must_use]
pub fn build_buildctl_args(
    dockerfile: &DockerfileBuildSpec,
    use_vfs_cache: bool,
) -> Vec<String> {
    let mut args = vec![
        "build".to_owned(),
        "--frontend".to_owned(),
        "dockerfile.v0".to_owned(),
        "--local".to_owned(),
        format!("context={BUILDKIT_CONTEXT_MOUNT_PATH}"),
        "--local".to_owned(),
        format!("dockerfile={BUILDKIT_CONTEXT_MOUNT_PATH}"),
        "--opt".to_owned(),
        "filename=Dockerfile".to_owned(),
    ];
    if let Some(stage) = dockerfile
        .target_stage
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        args.push("--opt".to_owned());
        args.push(format!("target={stage}"));
    }
    for (k, v) in &dockerfile.build_args {
        args.push("--opt".to_owned());
        args.push(format!("build-arg:{k}={v}"));
    }
    if use_vfs_cache {
        args.push("--import-cache".to_owned());
        args.push(format!("type=local,src={BUILDKIT_VFS_CACHE_MOUNT_PATH}"));
        args.push("--export-cache".to_owned());
        args.push(format!(
            "type=local,dest={BUILDKIT_VFS_CACHE_MOUNT_PATH},mode=max"
        ));
    }
    args.push("--output".to_owned());
    args.push(format!("type=local,dest={BUILDKIT_TARGET_OUT_MOUNT_PATH}"));
    args
}

impl BuildkitExecutionPlan {
    /// Compiles and validates a complete fail-closed [`BuildkitExecutionPlan`]
    /// from a [`TemplateSpec`] containing [`TemplateSpec::dockerfile`].
    ///
    /// # Errors
    ///
    /// Returns an error string if `spec.dockerfile` is missing or any security
    /// invariant (`INV-S29`) fails.
    #[allow(clippy::too_many_arguments)]
    pub fn from_spec(
        tenant: &str,
        template_id: &str,
        spec: &TemplateSpec,
        cache_store: Option<&BuildkitCacheStoreConfig>,
        target_vdc_host_path: PathBuf,
        tap_networking_enabled: bool,
        guest_agent_sha256: &str,
        compat_class_id: &str,
    ) -> Result<Self, String> {
        let dockerfile = spec.dockerfile.as_ref().ok_or_else(|| {
            "BuildkitExecutionPlan requires TemplateSpec::dockerfile to be set".to_owned()
        })?;
        let cache_prefix = buildkit_cache_prefix(tenant, template_id)?;
        let cache_key = compute_buildkit_full_cache_key(
            tenant,
            spec,
            dockerfile,
            tap_networking_enabled,
            guest_agent_sha256,
            compat_class_id,
        );
        let policy = build_isolated_buildkit_policy(
            tenant,
            template_id,
            spec,
            cache_store,
            &target_vdc_host_path,
            tap_networking_enabled,
        )?;
        // Double-check fail-closed invariants directly on the generated policy.
        if !policy.secrets.is_empty() {
            return Err("INV-S29 violation: BuildKit VM policy must carry zero secrets".to_owned());
        }
        if policy.network.allow_private_ips
            || policy.network.default_egress != NetworkAction::Deny
        {
            return Err(
                "INV-S29 violation: BuildKit VM policy must deny default egress and block IMDS"
                    .to_owned(),
            );
        }
        let buildctl_args = build_buildctl_args(dockerfile, cache_store.is_some());
        Ok(Self {
            tenant: tenant.to_owned(),
            template_id: template_id.to_owned(),
            cache_key,
            cache_prefix,
            buildctl_args,
            policy,
            target_vdc_host_path,
            run_step_isolated: true,
        })
    }
}

/// Validates and ingests an opaque ext4 block image (`/dev/vdc`) produced by an
/// untrusted `BuildKit` microVM directly into [`LayerStore`] CAS **without ever
/// calling `mount(2)` on the host kernel** (`INV-S29`, `INV-L16`).
///
/// Advances `fsm_state` through `BeginOpaqueIngest -> VerifyExt4MagicUserspace
/// -> CommitOpaqueCas` (or `AbortAndCleanup` on any error), ensuring zero
/// leaked `/dev/vdc` or VFS cache attachments in every terminal state.
///
/// # Errors
///
/// Returns an error string if the FSM rejects the transition, the file lacks a
/// valid ext4 superblock magic (`0xEF53`), or CAS ingestion fails.
pub fn ingest_untrusted_buildkit_ext4_opaque(
    fsm_state: &mut BuildkitSandboxState,
    vdc_path: &Path,
    storage: &LayerStore,
    publish_chunk_index: bool,
) -> Result<BuildkitIngestResult, String> {
    let next = BuildkitSandboxFsm::step(fsm_state, &BuildkitSandboxEvent::BeginOpaqueIngest)
        .map_err(|err| format!("BuildKit FSM begin opaque ingest rejected: {err:?}"))?
        .state;
    *fsm_state = next;

    let outcome = (|| -> Result<BuildkitIngestResult, String> {
        let meta = fs::metadata(vdc_path)
            .map_err(|err| format!("stat opaque /dev/vdc {}: {err}", vdc_path.display()))?;
        if !meta.is_file() || meta.len() < 2048 {
            return Err(format!(
                "opaque /dev/vdc {} must be a regular file >= 2048 bytes (got {})",
                vdc_path.display(),
                meta.len()
            ));
        }
        let mut header = [0_u8; 2048];
        let mut file = File::open(vdc_path)
            .map_err(|err| format!("open opaque /dev/vdc {}: {err}", vdc_path.display()))?;
        file.read_exact(&mut header)
            .map_err(|err| format!("read opaque /dev/vdc superblock header: {err}"))?;
        drop(file);

        let superblock = validate_untrusted_ext4_superblock_header(&header)
            .map_err(|err| format!("fail-closed userspace ext4 validation failed: {err:?}"))?;

        let verified = BuildkitSandboxFsm::step(
            fsm_state,
            &BuildkitSandboxEvent::VerifyExt4MagicUserspace,
        )
        .map_err(|err| format!("BuildKit FSM verify ext4 rejected: {err:?}"))?
        .state;
        *fsm_state = verified;

        let rootfs_blob = storage
            .put_file(vdc_path)
            .map_err(|err| format!("CAS opaque ingest put_file failed: {err}"))?;
        let chunk_index = if publish_chunk_index && storage.has_remote() {
            storage
                .build_and_publish_rootfs_chunk_index(&rootfs_blob.digest)
                .map_err(|err| format!("publish rootfs chunk index failed: {err}"))?
        } else {
            None
        };

        let committed = BuildkitSandboxFsm::step(fsm_state, &BuildkitSandboxEvent::CommitOpaqueCas)
            .map_err(|err| format!("BuildKit FSM commit rejected: {err:?}"))?
            .state;
        *fsm_state = committed;
        debug_assert_eq!(fsm_state.phase, BuildkitPhase::Committed);
        debug_assert!(!fsm_state.host_mounted_vdc);
        record_buildkit_opaque_ingest(true, rootfs_blob.bytes);

        Ok(BuildkitIngestResult {
            rootfs_blob,
            superblock,
            chunk_index,
        })
    })();

    if outcome.is_err() {
        record_buildkit_opaque_ingest(false, 0);
        if let Ok(failed) =
            BuildkitSandboxFsm::step(fsm_state, &BuildkitSandboxEvent::AbortAndCleanup)
        {
            *fsm_state = failed.state;
        }
    }
    outcome
}

/// Runs a complete fail-closed `BuildKit` build lifecycle driving
/// [`BuildkitSandboxFsm`] through `ValidateTenantCachePrefix ->
/// ProvisionSandbox -> StartBuildctl -> ingest_untrusted_buildkit_ext4_opaque`
/// with guaranteed abort/cleanup on error (`INV-S29`, `INV-L16`).
///
/// The `produce_vdc` closure executes the isolated `BuildKit` VM (writing the
/// final ext4 filesystem into `plan.target_vdc_host_path` via direct
/// `--output type=local,dest=/mnt/out_ext4` inside the VM) and returns once the
/// VM has stopped. The host never mounts `plan.target_vdc_host_path`.
///
/// # Errors
///
/// Returns an error string on any security validation, build execution, or
/// opaque CAS ingestion failure.
pub fn run_buildkit_session_with_runner<F>(
    plan: &BuildkitExecutionPlan,
    storage: &LayerStore,
    publish_chunk_index: bool,
    produce_vdc: F,
) -> Result<(BuildkitIngestResult, BuildkitSandboxState), String>
where
    F: FnOnce(&BuildkitExecutionPlan) -> Result<(), String>,
{
    let mut fsm = BuildkitSandboxState::default();
    let clean_tenant = sanitize_template_path_segment(&plan.tenant);
    let clean_template = sanitize_template_path_segment(&plan.template_id);
    validate_buildkit_cache_prefix(&clean_tenant, &clean_template, &plan.cache_prefix)
        .map_err(|err| format!("cache prefix validation failed: {err:?}"))?;

    fsm = BuildkitSandboxFsm::step(&fsm, &BuildkitSandboxEvent::ValidateTenantCachePrefix)
        .map_err(|err| format!("FSM validate prefix failed: {err:?}"))?
        .state;
    fsm = BuildkitSandboxFsm::step(&fsm, &BuildkitSandboxEvent::ProvisionSandbox)
        .map_err(|err| format!("FSM provision failed: {err:?}"))?
        .state;
    fsm = BuildkitSandboxFsm::step(&fsm, &BuildkitSandboxEvent::StartBuildctl)
        .map_err(|err| format!("FSM start buildctl failed: {err:?}"))?
        .state;

    if let Err(err) = produce_vdc(plan) {
        if let Ok(failed) = BuildkitSandboxFsm::step(&fsm, &BuildkitSandboxEvent::AbortAndCleanup) {
            let _ = BuildkitSandboxFsm::check_invariants(&failed.state);
        }
        return Err(err);
    }

    let ingest = ingest_untrusted_buildkit_ext4_opaque(
        &mut fsm,
        &plan.target_vdc_host_path,
        storage,
        publish_chunk_index,
    )?;
    BuildkitSandboxFsm::check_invariants(&fsm).map_err(str::to_owned)?;
    Ok((ingest, fsm))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use mabox_oci::{Ext4PackOptions, find_mke2fs_bin, pack_ext4_rootfs};
    use mabox_storage::LayerStore;

    use super::*;

    fn sample_dockerfile_spec() -> TemplateSpec {
        let mut build_args = BTreeMap::new();
        build_args.insert("PYTHON_VERSION".to_owned(), "3.12".to_owned());
        TemplateSpec {
            base_image: String::new(),
            base_template_id: None,
            isolation_class: None,
            steps: Vec::new(),
            vcpu_count: 2,
            memory_mib: 1024,
            disk_size_mib: Some(256),
            arch: "amd64".to_owned(),
            pool: "default".to_owned(),
            build_network_allowed_hosts: vec!["pypi.org".to_owned()],
            registry_auth_ref: None,
            bake_snapshot: false,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
            dockerfile: Some(DockerfileBuildSpec {
                content: "FROM python:3.12-slim\nRUN pip install fastapi\n".to_owned(),
                context_ref: None,
                target_stage: Some("runtime".to_owned()),
                build_args,
            }),
        }
    }

    #[test]
    fn buildkit_plan_enforces_zero_cred_vfs_cache_imds_block_and_opaque_ext4_ingest() {
        let spec = sample_dockerfile_spec();
        spec.validate().expect("dockerfile spec valid");
        assert_eq!(
            spec.effective_build_engine(),
            mabox_core::fsm::template_build::PureBuildEngine::Buildkit
        );

        let store_cfg = BuildkitCacheStoreConfig {
            endpoint: "https://account.r2.cloudflarestorage.com".to_owned(),
            bucket: "mabox-build-cache".to_owned(),
            region: Some("auto".to_owned()),
            credential_ref: Some("env://R2_CREDS".to_owned()),
        };

        let dir = std::env::temp_dir().join(format!(
            "mabox-buildkit-phase4-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let vdc_path = dir.join("target-vdc.ext4");

        let plan = BuildkitExecutionPlan::from_spec(
            "tenant-alpha",
            "fastapi-app",
            &spec,
            Some(&store_cfg),
            vdc_path.clone(),
            false,
            "agent-sha-1",
            "compat-x86_64",
        )
        .expect("plan");

        // Verify INV-S29 security boundaries on the generated plan & policy.
        assert_eq!(plan.cache_prefix, "build-cache/tenant-alpha/fastapi-app/");
        assert_eq!(plan.policy.secrets.len(), 0);
        assert_eq!(plan.policy.network.default_egress, NetworkAction::Deny);
        assert!(!plan.policy.network.allow_private_ips);
        assert_eq!(
            plan.policy.network.allowed_hosts,
            vec!["pypi.org".to_owned()]
        );
        let cache_mount = plan
            .policy
            .mounts
            .iter()
            .find(|m| m.kind == MountKind::ObjectStore)
            .expect("VFS ObjectStore cache mount");
        assert_eq!(cache_mount.mount_path, BUILDKIT_VFS_CACHE_MOUNT_PATH);
        let os_cfg = cache_mount.object_store.as_ref().expect("os cfg");
        assert_eq!(os_cfg.prefix, "build-cache/tenant-alpha/fastapi-app/");
        assert_eq!(os_cfg.sync_mode, VfsSyncMode::WriteThrough);
        assert!(os_cfg.permissions.allow_create);
        assert!(os_cfg.permissions.allow_overwrite);
        assert!(!os_cfg.permissions.allow_delete);

        assert!(plan.buildctl_args.contains(&"--import-cache".to_owned()));
        assert!(plan.buildctl_args.contains(&"--export-cache".to_owned()));
        assert!(
            plan.buildctl_args
                .contains(&"type=local,dest=/mnt/out_ext4".to_owned())
        );

        let storage = LayerStore::new(dir.join("cas"));

        // 1) Corrupt / non-ext4 /dev/vdc MUST fail closed without host mount.
        let corrupt_res = run_buildkit_session_with_runner(&plan, &storage, false, |p| {
            fs::write(&p.target_vdc_host_path, vec![0xDE_u8; 4096]).map_err(|e| e.to_string())
        });
        assert!(
            corrupt_res.is_err(),
            "non-ext4 /dev/vdc must fail closed in userspace superblock check"
        );

        // 2) Valid ext4 image (real mke2fs when installed, else valid 2 KiB superblock)
        //    ingests opaquely into CAS with zero host mount(2) calls!
        let (ingest, final_fsm) =
            run_buildkit_session_with_runner(&plan, &storage, false, |p| {
                if let Some(mke2fs) = find_mke2fs_bin() {
                    let rootfs_dir = dir.join("rootfs-src");
                    fs::create_dir_all(rootfs_dir.join("app")).map_err(|e| e.to_string())?;
                    fs::write(rootfs_dir.join("app/main.py"), b"print('buildkit')\n")
                        .map_err(|e| e.to_string())?;
                    pack_ext4_rootfs(
                        &rootfs_dir,
                        &p.target_vdc_host_path,
                        &Ext4PackOptions {
                            size_mib: Some(64),
                            mke2fs_bin: Some(mke2fs),
                            ..Ext4PackOptions::default()
                        },
                    )
                    .map_err(|e| e.to_string())?;
                } else {
                    let mut raw = vec![0_u8; 64 * 1024];
                    raw[1024 + 56..1024 + 58].copy_from_slice(&0xEF53_u16.to_le_bytes());
                    raw[1024 + 24..1024 + 28].copy_from_slice(&2_u32.to_le_bytes());
                    fs::write(&p.target_vdc_host_path, &raw).map_err(|e| e.to_string())?;
                }
                Ok(())
            })
            .expect("opaque ext4 ingest");

        assert_eq!(ingest.superblock.block_size_bytes, 4096);
        assert!(!ingest.superblock.has_journal);
        assert_eq!(final_fsm.phase, BuildkitPhase::Committed);
        assert!(!final_fsm.host_mounted_vdc);
        assert!(!final_fsm.vdc_attached);
        assert!(!final_fsm.vfs_cache_attached);

        let _ = fs::remove_dir_all(&dir);
    }
}
