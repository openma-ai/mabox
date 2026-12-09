//! Zero-credential WORM `mabox-vfs` `MountSpec` & hardened `DuckDB` + `DuckLake`
//! sandbox plan generator (RFC-0005 §4 & §5).
//!
//! Emits JSON payloads that conform 1:1 to real `mabox-control` `MountSpec`
//! (`MountKind::ObjectStore`, `VfsSyncMode::WriteThrough`, `ObjectStorePermissions`),
//! `POST /v1/command` (`op: "create"`), and `#95` `ConnectionParkingConfig`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{
    CatalogMode, DEFAULT_BRANCH, DEFAULT_LAKE_MOUNT_PATH, DEFAULT_TEMP_DIR, MaboxDuckConfig,
    ObjectStoreAddressingStyle,
};
use crate::fsm::{WormMountCheck, validate_worm_mount_spec};

/// Canonical OSS prefix for a tenant's lake root.
#[must_use]
pub fn canonical_lake_prefix(tenant: &str, cfg: &MaboxDuckConfig) -> String {
    let raw = cfg
        .lake
        .prefix
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map_or_else(
            || format!("lake/{tenant}/{}/", cfg.lake.name),
            ToOwned::to_owned,
        );
    if raw.ends_with('/') {
        raw
    } else {
        format!("{raw}/")
    }
}

/// Canonical OSS prefix for `DuckLake` Parquet files on a given branch.
#[must_use]
pub fn canonical_branch_data_prefix(tenant: &str, cfg: &MaboxDuckConfig, branch: &str) -> String {
    let base = canonical_lake_prefix(tenant, cfg);
    if branch == DEFAULT_BRANCH {
        format!("{base}ducklake/")
    } else {
        format!("{base}branches/{branch}/")
    }
}

/// Canonical shared-lakehouse sibling prefix for `#116` Serverless `LanceDB`.
#[must_use]
pub fn canonical_lance_sibling_prefix(tenant: &str, cfg: &MaboxDuckConfig) -> String {
    format!("{}lance/", canonical_lake_prefix(tenant, cfg))
}

/// Wire-compatible `mabox-control` `MountSpec` JSON bundle plus hardened `DuckDB`
/// initialization SQL for a tenant lake/branch sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxMountPlan {
    pub tenant: String,
    pub lake_name: String,
    pub branch: String,
    pub read_only: bool,
    pub lake_mount_path: String,
    pub temp_directory: String,
    pub data_prefix: String,
    /// Optional sibling `#116` `LanceDB` prefix when `enable_shared_lance_prefix == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_lance_prefix: Option<String>,
    /// Exact `mabox-control` `MountSpec` entries ready for `POST /v1/command`.
    pub mounts: Vec<Value>,
    /// Hardened `DuckDB` + `DuckLake` bootstrap SQL statements executed on session init.
    pub init_sql: Vec<String>,
    /// Exact `mabox-control` sandbox `policy` payload (fail-closed `allow_hosts = []`).
    pub sandbox_policy: Value,
    /// Recommended `#95` `mabox-edge-proxy` PG v3 connection parking contract for Phase 2.
    pub connection_parking: Value,
}

fn addressing_style_wire(style: ObjectStoreAddressingStyle) -> &'static str {
    match style {
        ObjectStoreAddressingStyle::Auto => "auto",
        ObjectStoreAddressingStyle::Path => "path",
        ObjectStoreAddressingStyle::VirtualHosted => "virtual_hosted",
    }
}

fn sql_single_quote_escape(raw: &str) -> String {
    raw.replace('\'', "''")
}

/// Builds the fail-closed WORM `MountSpec` bundle, hardened `DuckDB` initialization
/// SQL, and `mabox-control` sandbox creation policy for `(tenant, cfg, branch)`.
///
/// # Errors
///
/// Returns an error string if the generated mount violates `INV-S19` or `INV-SEC8`.
#[allow(clippy::too_many_lines)]
pub fn build_sandbox_mount_plan(
    tenant: &str,
    cfg: &MaboxDuckConfig,
    branch: &str,
    read_only: bool,
) -> Result<SandboxMountPlan, String> {
    let data_prefix = canonical_branch_data_prefix(tenant, cfg, branch);
    let allow_create = !read_only;
    let sync_mode = "write_through";

    validate_worm_mount_spec(&WormMountCheck {
        sync_mode,
        allow_create,
        allow_overwrite: false,
        allow_delete: false,
        max_append_bytes: 0,
        endpoint: &cfg.lake.endpoint,
    })
    .map_err(ToOwned::to_owned)?;

    let mut object_store_cfg = json!({
        "endpoint": cfg.lake.endpoint,
        "bucket": cfg.lake.bucket,
        "prefix": canonical_lake_prefix(tenant, cfg),
        "addressing_style": addressing_style_wire(cfg.lake.addressing_style),
        "sync_mode": sync_mode,
        "permissions": {
            "allow_create": allow_create,
            "allow_overwrite": false,
            "allow_delete": false,
            "max_append_bytes": 0,
        },
        "use_if_match": true,
    });
    if let Some(region) = &cfg.lake.region {
        object_store_cfg["region"] = json!(region);
    }
    if let Some(cred_ref) = &cfg.lake.credential_ref {
        object_store_cfg["credential_ref"] = json!(cred_ref);
    }

    let mut mounts = vec![json!({
        "name": format!("ducklake-{}", cfg.lake.name),
        "mount_path": DEFAULT_LAKE_MOUNT_PATH,
        "read_only": read_only,
        "kind": "object_store",
        "write_mode": if read_only { "read_only" } else { "read_write" },
        "object_store": object_store_cfg,
    })];

    let shared_lance_prefix = if cfg.lake.enable_shared_lance_prefix {
        let lance_prefix = canonical_lance_sibling_prefix(tenant, cfg);
        let mut lance_obj = json!({
            "endpoint": cfg.lake.endpoint,
            "bucket": cfg.lake.bucket,
            "prefix": lance_prefix,
            "addressing_style": addressing_style_wire(cfg.lake.addressing_style),
            "sync_mode": "write_through",
            "permissions": {
                "allow_create": false,
                "allow_overwrite": false,
                "allow_delete": false,
                "max_append_bytes": 0,
            },
            "use_if_match": true,
        });
        if let Some(region) = &cfg.lake.region {
            lance_obj["region"] = json!(region);
        }
        if let Some(cred_ref) = &cfg.lake.credential_ref {
            lance_obj["credential_ref"] = json!(cred_ref);
        }
        mounts.push(json!({
            "name": format!("lance-shared-{}", cfg.lake.name),
            "mount_path": "/mnt/lance",
            "read_only": true,
            "kind": "object_store",
            "write_mode": "read_only",
            "object_store": lance_obj,
        }));
        Some(lance_prefix)
    } else {
        None
    };

    let lake_data_dir = if branch == DEFAULT_BRANCH {
        format!("{DEFAULT_LAKE_MOUNT_PATH}/ducklake")
    } else {
        format!("{DEFAULT_LAKE_MOUNT_PATH}/branches/{branch}")
    };
    let mut allowed_dirs = vec![DEFAULT_LAKE_MOUNT_PATH, DEFAULT_TEMP_DIR];
    if shared_lance_prefix.is_some() {
        allowed_dirs.push("/mnt/lance");
    }
    let allowed_dirs_sql = allowed_dirs
        .iter()
        .map(|d| format!("'{}'", sql_single_quote_escape(d)))
        .collect::<Vec<_>>()
        .join(", ");

    let attach_sql = match cfg.catalog.mode {
        CatalogMode::Embedded => format!(
            "ATTACH 'ducklake:{DEFAULT_TEMP_DIR}/{}_{}.ducklake' AS \"{}\" (DATA_PATH '{}', DATA_INLINING_ROW_LIMIT {});",
            sql_single_quote_escape(&cfg.lake.name),
            sql_single_quote_escape(branch),
            cfg.lake.name.replace('"', "\"\""),
            sql_single_quote_escape(&lake_data_dir),
            cfg.catalog.data_inlining_row_limit,
        ),
        CatalogMode::Postgres => {
            let host = cfg
                .catalog
                .postgres_mesh_host
                .as_deref()
                .unwrap_or("ducklake-pg.internal");
            let db = cfg.catalog.postgres_database.as_deref().map_or_else(
                || format!("ducklake_{tenant}_{}", cfg.lake.name),
                ToOwned::to_owned,
            );
            format!(
                "ATTACH 'ducklake:postgres:host={} port={} dbname={} sslmode=require' AS \"{}\" (DATA_PATH '{}', DATA_INLINING_ROW_LIMIT {});",
                sql_single_quote_escape(host),
                cfg.catalog.postgres_port,
                sql_single_quote_escape(&db),
                cfg.lake.name.replace('"', "\"\""),
                sql_single_quote_escape(&lake_data_dir),
                cfg.catalog.data_inlining_row_limit,
            )
        }
    };

    // Reserve ~15% headroom for OS + Python/Polars overhead inside cgroup memory limit.
    let duckdb_mem_mib = (u64::from(cfg.compute.memory_mib) * 85 / 100).max(96);
    let init_sql = vec![
        format!("SET temp_directory = '{DEFAULT_TEMP_DIR}';"),
        format!("SET memory_limit = '{duckdb_mem_mib}MiB';"),
        format!("SET threads = {};", cfg.compute.vcpu),
        format!("SET allowed_directories = [{allowed_dirs_sql}];"),
        "SET enable_external_access = true;".to_owned(),
        attach_sql,
        format!("USE \"{}\";", cfg.lake.name.replace('"', "\"\"")),
        // Lock DuckDB configuration fail-closed so user SQL / UDFs cannot bypass
        // allowed_directories, memory_limit, or temp_directory.
        "SET lock_configuration = true;".to_owned(),
    ];

    let sandbox_policy = json!({
        "network": {
            "allow_hosts": [],
            "deny_private_ips": true,
        },
        "autopause": {
            "enabled": true,
            "idle_ms": cfg.compute.idle_pause_ms,
        },
        "isolation": {
            "min_class": cfg.compute.isolation_class.as_mabox_wire(),
        },
    });

    let connection_parking = json!({
        "mode": "postgres",
        "idle_park_timeout_ms": cfg.compute.idle_pause_ms,
        "max_wake_buffer_bytes": 65_536,
    });

    Ok(SandboxMountPlan {
        tenant: tenant.to_owned(),
        lake_name: cfg.lake.name.clone(),
        branch: branch.to_owned(),
        read_only,
        lake_mount_path: DEFAULT_LAKE_MOUNT_PATH.to_owned(),
        temp_directory: DEFAULT_TEMP_DIR.to_owned(),
        data_prefix,
        shared_lance_prefix,
        mounts,
        init_sql,
        sandbox_policy,
        connection_parking,
    })
}

/// Builds a `POST /v1/command` (`op: "create"`) payload aligned 1:1 with real
/// `mabox-control` routes (`crates/mabox-cli/src/main.rs`).
#[must_use]
pub fn build_create_sandbox_command(
    sandbox_id: &str,
    idempotency_key: &str,
    now_unix_ms: u64,
    cfg: &MaboxDuckConfig,
    plan: &SandboxMountPlan,
) -> Value {
    let mut labels = BTreeMap::new();
    labels.insert("mabox.duck/lake".to_owned(), plan.lake_name.clone());
    labels.insert("mabox.duck/branch".to_owned(), plan.branch.clone());
    labels.insert("mabox.duck/managed".to_owned(), "true".to_owned());
    if cfg.compute.allow_udf_python {
        labels.insert("mabox.duck/udf_python".to_owned(), "true".to_owned());
    }

    let template = cfg
        .compute
        .template_id
        .as_deref()
        .unwrap_or("mabox-duck-default");

    json!({
        "op": "create",
        "tenant": plan.tenant,
        "sandbox": sandbox_id,
        "template": template,
        "idempotency_key": idempotency_key,
        "now_unix_ms": now_unix_ms,
        "spec": {
            "vcpu_count": cfg.compute.vcpu,
            "memory_mib": cfg.compute.memory_mib,
            "mounts": plan.mounts,
            "labels": labels,
        },
        "policy": plan.sandbox_policy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_duck_toml;

    #[test]
    fn generated_mount_plan_is_worm_zero_secret_and_locks_duckdb_config() {
        let cfg = parse_duck_toml(
            r#"
[lake]
name = "sales"
bucket = "corp-lake"
endpoint = "https://oss-cn-hangzhou.aliyuncs.com"
credential_ref = "vault://corp-oss"
enable_shared_lance_prefix = true

[catalog]
mode = "postgres"
postgres_mesh_host = "ducklake-pg.internal"
data_inlining_row_limit = 500
"#,
        )
        .unwrap();

        let plan = build_sandbox_mount_plan("acme", &cfg, "main", false).unwrap();
        assert_eq!(plan.mounts.len(), 2);
        let lake_mount = &plan.mounts[0];
        assert_eq!(lake_mount["kind"], "object_store");
        assert_eq!(lake_mount["object_store"]["sync_mode"], "write_through");
        assert_eq!(
            lake_mount["object_store"]["permissions"]["allow_create"],
            true
        );
        assert_eq!(
            lake_mount["object_store"]["permissions"]["allow_overwrite"],
            false
        );
        assert_eq!(
            lake_mount["object_store"]["permissions"]["allow_delete"],
            false
        );
        assert_eq!(
            lake_mount["object_store"]["permissions"]["max_append_bytes"],
            0
        );
        // Zero plaintext S3 keys anywhere in init SQL.
        let joined_sql = plan.init_sql.join("\n");
        assert!(joined_sql.contains("SET temp_directory = '/tmp/duckdb';"));
        assert!(joined_sql.contains("DATA_INLINING_ROW_LIMIT 500"));
        assert!(joined_sql.contains("SET lock_configuration = true;"));
        assert!(!joined_sql.contains("SECRET_ACCESS_KEY"));
        assert_eq!(plan.sandbox_policy["network"]["allow_hosts"], json!([]));
        assert_eq!(plan.connection_parking["mode"], "postgres");
    }

    #[test]
    fn branch_plan_isolates_write_prefix_from_main() {
        let cfg = parse_duck_toml(
            r#"
[lake]
name = "sales"
bucket = "corp-lake"
"#,
        )
        .unwrap();
        let main_plan = build_sandbox_mount_plan("acme", &cfg, "main", false).unwrap();
        let exp_plan = build_sandbox_mount_plan("acme", &cfg, "exp-q4", false).unwrap();
        assert_eq!(main_plan.data_prefix, "lake/acme/sales/ducklake/");
        assert_eq!(exp_plan.data_prefix, "lake/acme/sales/branches/exp-q4/");
    }
}
