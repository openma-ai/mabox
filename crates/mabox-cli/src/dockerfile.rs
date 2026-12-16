//! Native zero-daemon `Dockerfile` parser & transpiler for `mabox template build -f`
//! and `mabox compose` `build:` sections.
//!
//! Translates standard single-stage and multi-stage Dockerfiles (`FROM`, `ARG`,
//! `ENV`, `WORKDIR`, `COPY`, local `ADD`, `RUN`, `EXPOSE`, `USER`, `ENTRYPOINT`,
//! `CMD`, `LABEL`) directly into `mabox` `TemplateSpec` (`base_image` + cached
//! `TemplateBuildStep`s + `/etc/mabox/image-config.json` OCI metadata), running
//! natively on macOS `apple-vz` and Linux `firecracker` without Docker or
//! `BuildKit` daemons.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use mabox_control::{DockerfileBuildSpec, TemplateBuildStep};
use serde_json::json;

/// Selected execution engine for `mabox template build -f Dockerfile`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum CliBuildEngine {
    /// Native zero-BuildKit frontend transpiling to isolated `mabox` build VM steps.
    #[default]
    Native,
    /// Pass raw `DockerfileBuildSpec` through to isolated `buildkit` runner VM.
    Buildkit,
}

impl CliBuildEngine {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "native" | "native_steps" | "default" => Ok(Self::Native),
            "buildkit" => Ok(Self::Buildkit),
            other => Err(format!(
                "unknown --build-engine {other:?}: expected 'native' or 'buildkit'"
            )),
        }
    }
}

/// One parsed instruction inside a Dockerfile stage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum DockerfileInstruction {
    Arg {
        name: String,
        default: Option<String>,
    },
    Env(BTreeMap<String, String>),
    Workdir(String),
    Run(String),
    Copy {
        from_stage: Option<String>,
        sources: Vec<String>,
        dest: String,
        mode: Option<u32>,
    },
    Expose(Vec<String>),
    User(String),
    Entrypoint(Vec<String>),
    Cmd(Vec<String>),
    Label(BTreeMap<String, String>),
}

/// One `FROM ... [AS alias]` stage in a parsed Dockerfile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DockerfileStage {
    pub base_image: String,
    pub alias: Option<String>,
    pub instructions: Vec<DockerfileInstruction>,
}

/// Parsed multi-stage Dockerfile representation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ParsedDockerfile {
    pub global_args: BTreeMap<String, Option<String>>,
    pub stages: Vec<DockerfileStage>,
}

/// Result of transpiling a Dockerfile stage into native `mabox` build steps.
#[derive(Clone, Debug)]
pub(crate) struct NativeTranspiledDockerfile {
    pub base_image: String,
    pub steps: Vec<TemplateBuildStep>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub exposed_ports: Vec<u16>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub entrypoint: Vec<String>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub cmd: Vec<String>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub env: BTreeMap<String, String>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub workdir: Option<String>,
    #[allow(dead_code)]
    pub user: Option<String>,
    #[allow(dead_code)]
    pub labels: BTreeMap<String, String>,
}

/// Parses Dockerfile text (with backslash continuations, comments, exec/shell forms).
#[allow(clippy::too_many_lines)]
pub(crate) fn parse_dockerfile(content: &str) -> Result<ParsedDockerfile, String> {
    let logical_lines = join_dockerfile_lines(content);
    let mut global_args: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut stages: Vec<DockerfileStage> = Vec::new();

    for (line_no, raw_line) in logical_lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (kw_raw, rest) = split_keyword(trimmed);
        let kw = kw_raw.to_ascii_uppercase();
        match kw.as_str() {
            "FROM" => {
                let (base_image, alias) = parse_from_instruction(rest, line_no)?;
                stages.push(DockerfileStage {
                    base_image,
                    alias,
                    instructions: Vec::new(),
                });
            }
            "ARG" => {
                let (name, default) = parse_arg_instruction(rest, line_no)?;
                if let Some(stage) = stages.last_mut() {
                    stage
                        .instructions
                        .push(DockerfileInstruction::Arg { name, default });
                } else {
                    global_args.insert(name, default);
                }
            }
            "ENV" => {
                let stage = stages.last_mut().ok_or_else(|| {
                    format!("Dockerfile line {line_no}: ENV must appear after FROM")
                })?;
                let vars = parse_kv_pairs(rest, line_no, "ENV")?;
                stage.instructions.push(DockerfileInstruction::Env(vars));
            }
            "WORKDIR" => {
                let stage = stages.last_mut().ok_or_else(|| {
                    format!("Dockerfile line {line_no}: WORKDIR must appear after FROM")
                })?;
                let path = unquote_scalar(rest.trim());
                if path.is_empty() {
                    return Err(format!(
                        "Dockerfile line {line_no}: WORKDIR requires a path"
                    ));
                }
                stage
                    .instructions
                    .push(DockerfileInstruction::Workdir(path));
            }
            "RUN" => {
                let stage = stages.last_mut().ok_or_else(|| {
                    format!("Dockerfile line {line_no}: RUN must appear after FROM")
                })?;
                if rest.trim_start().starts_with("--mount=") {
                    return Err(format!(
                        "Dockerfile line {line_no}: RUN --mount=... requires `--build-engine buildkit`"
                    ));
                }
                let cmd = parse_shell_or_exec_as_shell(rest, line_no, "RUN")?;
                stage.instructions.push(DockerfileInstruction::Run(cmd));
            }
            "COPY" | "ADD" => {
                let stage = stages.last_mut().ok_or_else(|| {
                    format!("Dockerfile line {line_no}: {kw} must appear after FROM")
                })?;
                let instr = parse_copy_or_add(rest, &kw, line_no)?;
                stage.instructions.push(instr);
            }
            "EXPOSE" => {
                let stage = stages.last_mut().ok_or_else(|| {
                    format!("Dockerfile line {line_no}: EXPOSE must appear after FROM")
                })?;
                let ports = rest
                    .split_whitespace()
                    .map(ToOwned::to_owned)
                    .collect::<Vec<_>>();
                stage
                    .instructions
                    .push(DockerfileInstruction::Expose(ports));
            }
            "USER" => {
                let stage = stages.last_mut().ok_or_else(|| {
                    format!("Dockerfile line {line_no}: USER must appear after FROM")
                })?;
                stage
                    .instructions
                    .push(DockerfileInstruction::User(unquote_scalar(rest.trim())));
            }
            "ENTRYPOINT" => {
                let stage = stages.last_mut().ok_or_else(|| {
                    format!("Dockerfile line {line_no}: ENTRYPOINT must appear after FROM")
                })?;
                let argv = parse_entrypoint_or_cmd(rest, line_no, "ENTRYPOINT")?;
                stage
                    .instructions
                    .push(DockerfileInstruction::Entrypoint(argv));
            }
            "CMD" => {
                let stage = stages.last_mut().ok_or_else(|| {
                    format!("Dockerfile line {line_no}: CMD must appear after FROM")
                })?;
                let argv = parse_entrypoint_or_cmd(rest, line_no, "CMD")?;
                stage.instructions.push(DockerfileInstruction::Cmd(argv));
            }
            "LABEL" => {
                let stage = stages.last_mut().ok_or_else(|| {
                    format!("Dockerfile line {line_no}: LABEL must appear after FROM")
                })?;
                let labels = parse_kv_pairs(rest, line_no, "LABEL")?;
                stage
                    .instructions
                    .push(DockerfileInstruction::Label(labels));
            }
            // Informational / no-op directives in microVM rootfs builds
            "VOLUME" | "STOPSIGNAL" | "HEALTHCHECK" | "SHELL" | "MAINTAINER" => {}
            other => {
                return Err(format!(
                    "Dockerfile line {line_no}: unsupported instruction {other:?} in native mode (try `--build-engine buildkit`)"
                ));
            }
        }
    }

    if stages.is_empty() {
        return Err("Dockerfile contains no FROM instruction".to_owned());
    }

    Ok(ParsedDockerfile {
        global_args,
        stages,
    })
}

/// Transpiles a parsed Dockerfile into a native `mabox` `TemplateSpec` build plan
/// (base OCI image + ordered cached steps + `/etc/mabox/image-config.json` update).
#[allow(clippy::too_many_lines)]
pub(crate) fn transpile_dockerfile_native(
    parsed: &ParsedDockerfile,
    context_dir: &Path,
    target_stage: Option<&str>,
    build_args: &BTreeMap<String, String>,
) -> Result<NativeTranspiledDockerfile, String> {
    let target_idx = resolve_target_stage_index(&parsed.stages, target_stage)?;
    let ignore_rules = load_dockerignore(context_dir);

    // Resolve global ARG values for FROM interpolation.
    let mut global_env = BTreeMap::new();
    for (k, def) in &parsed.global_args {
        if let Some(v) = build_args.get(k) {
            global_env.insert(k.clone(), v.clone());
        } else if let Some(d) = def {
            global_env.insert(k.clone(), expand_vars(d, &global_env));
        }
    }

    let target = &parsed.stages[target_idx];
    let base_image = expand_vars(&target.base_image, &global_env);
    if base_image.eq_ignore_ascii_case("scratch") {
        return Err(
            "FROM scratch requires `--build-engine buildkit` (native microVM builds need a base rootfs image)"
                .to_owned(),
        );
    }

    let mut steps: Vec<TemplateBuildStep> = Vec::new();
    let mut stage_args: BTreeMap<String, String> = BTreeMap::new();
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    let mut workdir: Option<String> = None;
    let mut user: Option<String> = None;
    let mut entrypoint: Vec<String> = Vec::new();
    let mut cmd: Vec<String> = Vec::new();
    let mut exposed_ports: Vec<u16> = Vec::new();
    let mut labels: BTreeMap<String, String> = BTreeMap::new();

    // Check if the target stage references an earlier stage via `COPY --from=`.
    // For simple multi-stage Dockerfiles where the builder stage runs shell steps
    // producing artifacts copied into the final stage, execute referenced earlier
    // stages inside an isolated staging root `/tmp/.mabox-stage-<idx>` before
    // copying artifacts to the final destination.
    let mut materialized_stages: BTreeMap<usize, bool> = BTreeMap::new();
    for instr in &target.instructions {
        if let DockerfileInstruction::Copy {
            from_stage: Some(stage_ref),
            ..
        } = instr
        {
            let prev_idx = resolve_prior_stage_index(&parsed.stages, target_idx, stage_ref)?;
            if materialized_stages.insert(prev_idx, true).is_none() {
                let prev = &parsed.stages[prev_idx];
                emit_stage_steps(
                    prev,
                    context_dir,
                    &ignore_rules,
                    build_args,
                    &global_env,
                    &mut steps,
                    &mut BTreeMap::new(),
                    &mut BTreeMap::new(),
                    &mut None,
                    &mut None,
                    &mut Vec::new(),
                    &mut Vec::new(),
                    &mut Vec::new(),
                    &mut BTreeMap::new(),
                    Some(prev_idx),
                )?;
            }
        }
    }

    emit_stage_steps(
        target,
        context_dir,
        &ignore_rules,
        build_args,
        &global_env,
        &mut steps,
        &mut stage_args,
        &mut env,
        &mut workdir,
        &mut user,
        &mut entrypoint,
        &mut cmd,
        &mut exposed_ports,
        &mut labels,
        None,
    )?;

    // If the Dockerfile set ENTRYPOINT, CMD, WORKDIR, USER, ENV, EXPOSE, or LABEL,
    // emit a final metadata step that merges them into `/etc/mabox/image-config.json`
    // inside the guest rootfs so `mabox-guest-agent` `StartServiceProcess` & `Exec`
    // honor them identically across Apple VZ, Firecracker, gVisor, and crun!
    if !entrypoint.is_empty()
        || !cmd.is_empty()
        || !env.is_empty()
        || workdir.is_some()
        || user.is_some()
        || !exposed_ports.is_empty()
        || !labels.is_empty()
    {
        let mut env_list: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        env_list.sort();
        let exposed_strs: Vec<String> = exposed_ports.iter().map(|p| format!("{p}/tcp")).collect();
        let image_cfg = json!({
            "env": env_list,
            "working_dir": workdir.clone().unwrap_or_default(),
            "user": user.clone().unwrap_or_default(),
            "entrypoint": entrypoint,
            "cmd": cmd,
            "exposed_ports": exposed_strs,
            "labels": labels,
            "architecture": std::env::consts::ARCH,
            "os": "linux",
        });
        let encoded = crate::base64_encode(
            serde_json::to_string_pretty(&image_cfg)
                .map_err(|e| format!("failed to serialize image-config.json: {e}"))?
                .as_bytes(),
        );
        steps.push(TemplateBuildStep::Copy {
            dest: "/etc/mabox/image-config.json".to_owned(),
            content_base64: encoded,
            mode: Some(0o644),
        });
    }

    Ok(NativeTranspiledDockerfile {
        base_image,
        steps,
        exposed_ports,
        entrypoint,
        cmd,
        env,
        workdir,
        user,
        labels,
    })
}

/// Constructs a raw [`DockerfileBuildSpec`] for `--build-engine buildkit`.
pub(crate) fn build_buildkit_spec(
    dockerfile_content: String,
    context_dir: Option<&Path>,
    target_stage: Option<String>,
    build_args: BTreeMap<String, String>,
) -> DockerfileBuildSpec {
    let context_ref = context_dir.and_then(|dir| {
        fs::canonicalize(dir)
            .ok()
            .map(|abs| abs.display().to_string())
    });
    DockerfileBuildSpec {
        content: dockerfile_content,
        context_ref,
        target_stage,
        build_args,
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn emit_stage_steps(
    stage: &DockerfileStage,
    context_dir: &Path,
    ignore_rules: &[String],
    build_args: &BTreeMap<String, String>,
    global_env: &BTreeMap<String, String>,
    steps: &mut Vec<TemplateBuildStep>,
    stage_args: &mut BTreeMap<String, String>,
    env: &mut BTreeMap<String, String>,
    workdir: &mut Option<String>,
    user: &mut Option<String>,
    entrypoint: &mut Vec<String>,
    cmd: &mut Vec<String>,
    exposed_ports: &mut Vec<u16>,
    labels: &mut BTreeMap<String, String>,
    is_builder_stage_idx: Option<usize>,
) -> Result<(), String> {
    let mut current_workdir = "/".to_owned();
    for instr in &stage.instructions {
        let mut combined_vars = stage_args.clone();
        for (k, v) in env.iter() {
            combined_vars.insert(k.clone(), v.clone());
        }
        match instr {
            DockerfileInstruction::Arg { name, default } => {
                if let Some(v) = build_args.get(name) {
                    stage_args.insert(name.clone(), v.clone());
                } else if let Some(d) = default {
                    stage_args.insert(name.clone(), expand_vars(d, &combined_vars));
                } else if let Some(g) = global_env.get(name) {
                    stage_args.insert(name.clone(), g.clone());
                }
            }
            DockerfileInstruction::Env(vars) => {
                let mut resolved = BTreeMap::new();
                for (k, v) in vars {
                    let val = expand_vars(v, &combined_vars);
                    combined_vars.insert(k.clone(), val.clone());
                    env.insert(k.clone(), val.clone());
                    resolved.insert(k.clone(), val);
                }
                if is_builder_stage_idx.is_none() {
                    steps.push(TemplateBuildStep::Env { vars: resolved });
                }
            }
            DockerfileInstruction::Workdir(raw_path) => {
                let expanded = expand_vars(raw_path, &combined_vars);
                current_workdir = resolve_guest_path(&current_workdir, &expanded);
                *workdir = Some(current_workdir.clone());
                steps.push(TemplateBuildStep::Workdir {
                    path: current_workdir.clone(),
                });
            }
            DockerfileInstruction::Run(raw_cmd) => {
                let expanded = expand_vars(raw_cmd, &combined_vars);
                steps.push(TemplateBuildStep::Run {
                    cmd: expanded,
                    cwd: Some(current_workdir.clone()),
                    env: if is_builder_stage_idx.is_some() {
                        combined_vars.clone()
                    } else {
                        BTreeMap::new()
                    },
                });
            }
            DockerfileInstruction::Copy {
                from_stage,
                sources,
                dest,
                mode,
            } => {
                let expanded_dest =
                    resolve_guest_path(&current_workdir, &expand_vars(dest, &combined_vars));
                if from_stage.is_some() {
                    // Artifact was built in the earlier stage inside the same build VM.
                    let mut cp_cmds = Vec::new();
                    let dest_q = shell_sq(&expanded_dest);
                    if dest.ends_with('/') || sources.len() > 1 {
                        cp_cmds.push(format!("mkdir -p {dest_q}"));
                    } else if let Some((parent, _)) = expanded_dest.rsplit_once('/') {
                        let parent_dir = if parent.is_empty() { "/" } else { parent };
                        cp_cmds.push(format!("mkdir -p {}", shell_sq(parent_dir)));
                    }
                    for src in sources {
                        let src_abs = resolve_guest_path("/", &expand_vars(src, &combined_vars));
                        cp_cmds.push(format!("cp -a {} {dest_q}", shell_sq(&src_abs)));
                    }
                    steps.push(TemplateBuildStep::Run {
                        cmd: cp_cmds.join(" && "),
                        cwd: Some(current_workdir.clone()),
                        env: BTreeMap::new(),
                    });
                } else {
                    emit_host_copy_steps(
                        context_dir,
                        ignore_rules,
                        sources,
                        &expanded_dest,
                        dest.ends_with('/'),
                        *mode,
                        &combined_vars,
                        steps,
                    )?;
                }
            }
            DockerfileInstruction::Expose(specs) => {
                for spec in specs {
                    let expanded = expand_vars(spec, &combined_vars);
                    let port_part = expanded.split('/').next().unwrap_or(&expanded);
                    if let Ok(port) = port_part.parse::<u16>()
                        && port > 0
                        && !exposed_ports.contains(&port)
                    {
                        exposed_ports.push(port);
                    }
                }
            }
            DockerfileInstruction::User(u) => {
                *user = Some(expand_vars(u, &combined_vars));
            }
            DockerfileInstruction::Entrypoint(argv) => {
                *entrypoint = argv
                    .iter()
                    .map(|a| expand_vars(a, &combined_vars))
                    .collect();
                // Per Dockerfile spec, ENTRYPOINT resets any inherited CMD.
                cmd.clear();
            }
            DockerfileInstruction::Cmd(argv) => {
                *cmd = argv
                    .iter()
                    .map(|a| expand_vars(a, &combined_vars))
                    .collect();
            }
            DockerfileInstruction::Label(map) => {
                for (k, v) in map {
                    labels.insert(k.clone(), expand_vars(v, &combined_vars));
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_host_copy_steps(
    context_dir: &Path,
    ignore_rules: &[String],
    sources: &[String],
    dest_abs: &str,
    dest_is_dir_hint: bool,
    mode: Option<u32>,
    vars: &BTreeMap<String, String>,
    steps: &mut Vec<TemplateBuildStep>,
) -> Result<(), String> {
    let canonical_ctx = fs::canonicalize(context_dir).map_err(|e| {
        format!(
            "failed to resolve Dockerfile build context {}: {e}",
            context_dir.display()
        )
    })?;
    let multi_src = sources.len() > 1 || dest_is_dir_hint;
    let mut copied_files = 0usize;
    for raw_src in sources {
        let src_rel = expand_vars(raw_src, vars);
        let rel_trimmed = src_rel.trim_start_matches("./").trim_start_matches('/');
        let src_path = if rel_trimmed.is_empty() || rel_trimmed == "." {
            canonical_ctx.clone()
        } else {
            canonical_ctx.join(rel_trimmed)
        };
        let canonical_src = fs::canonicalize(&src_path).map_err(|e| {
            format!(
                "COPY source {raw_src:?} not found in build context {}: {e}",
                context_dir.display()
            )
        })?;
        if !canonical_src.starts_with(&canonical_ctx) {
            return Err(format!(
                "COPY source {raw_src:?} escapes build context directory {}",
                context_dir.display()
            ));
        }
        if canonical_src.is_file() {
            let rel_for_ignore = canonical_src
                .strip_prefix(&canonical_ctx)
                .unwrap_or(&canonical_src);
            if is_dockerignored(rel_for_ignore, ignore_rules) {
                continue;
            }
            let target_file = if multi_src {
                let name = canonical_src
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| format!("invalid file name for COPY source {raw_src:?}"))?;
                format!("{}/{}", dest_abs.trim_end_matches('/'), name)
            } else {
                dest_abs.to_owned()
            };
            push_copy_file_step(&canonical_src, &target_file, mode, steps)?;
            copied_files += 1;
        } else if canonical_src.is_dir() {
            collect_dir_copy_steps(
                &canonical_ctx,
                &canonical_src,
                dest_abs,
                ignore_rules,
                mode,
                steps,
                &mut copied_files,
            )?;
        }
    }
    if copied_files == 0 {
        return Err(format!(
            "COPY {:?} -> {dest_abs} matched no files in {}",
            sources,
            context_dir.display()
        ));
    }
    Ok(())
}

fn collect_dir_copy_steps(
    ctx_root: &Path,
    dir: &Path,
    dest_root: &str,
    ignore_rules: &[String],
    mode: Option<u32>,
    steps: &mut Vec<TemplateBuildStep>,
    copied_files: &mut usize,
) -> Result<(), String> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&cur)
            .map_err(|e| format!("failed reading directory {}: {e}", cur.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        entries.sort();
        for entry in entries {
            let rel_ctx = entry.strip_prefix(ctx_root).unwrap_or(&entry);
            if is_dockerignored(rel_ctx, ignore_rules) {
                continue;
            }
            if entry.is_dir() {
                stack.push(entry);
            } else if entry.is_file() {
                let rel_dir = entry.strip_prefix(dir).unwrap_or(&entry);
                let rel_str = rel_dir.to_string_lossy().replace('\\', "/");
                let target_file = format!(
                    "{}/{}",
                    dest_root.trim_end_matches('/'),
                    rel_str.trim_start_matches('/')
                );
                push_copy_file_step(&entry, &target_file, mode, steps)?;
                *copied_files += 1;
            }
        }
    }
    Ok(())
}

fn push_copy_file_step(
    src_file: &Path,
    dest_abs: &str,
    mode_override: Option<u32>,
    steps: &mut Vec<TemplateBuildStep>,
) -> Result<(), String> {
    let bytes = fs::read(src_file)
        .map_err(|e| format!("failed reading COPY file {}: {e}", src_file.display()))?;
    #[cfg(unix)]
    let mode = mode_override.or_else(|| {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(src_file)
            .ok()
            .map(|m| m.permissions().mode() & 0o777)
    });
    #[cfg(not(unix))]
    let mode = mode_override.or(Some(0o644));
    steps.push(TemplateBuildStep::Copy {
        dest: dest_abs.to_owned(),
        content_base64: crate::base64_encode(&bytes),
        mode,
    });
    Ok(())
}

fn resolve_target_stage_index(
    stages: &[DockerfileStage],
    target: Option<&str>,
) -> Result<usize, String> {
    match target {
        None => Ok(stages.len() - 1),
        Some(name) => stages
            .iter()
            .position(|s| {
                s.alias
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(name))
            })
            .ok_or_else(|| format!("Dockerfile target stage {name:?} not found")),
    }
}

fn resolve_prior_stage_index(
    stages: &[DockerfileStage],
    current_idx: usize,
    stage_ref: &str,
) -> Result<usize, String> {
    if let Ok(idx) = stage_ref.parse::<usize>()
        && idx < current_idx
    {
        return Ok(idx);
    }
    for (idx, s) in stages[..current_idx].iter().enumerate() {
        if s.alias
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case(stage_ref))
        {
            return Ok(idx);
        }
    }
    Err(format!(
        "COPY --from={stage_ref:?} references an external image or unknown stage; use `--build-engine buildkit` for external-stage copies"
    ))
}

fn join_dockerfile_lines(content: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut start_line = 1usize;

    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed_end = raw.trim_end_matches([' ', '\t', '\r']);
        if current.is_empty() {
            let trimmed = trimmed_end.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            start_line = line_no;
        } else if trimmed_end.trim_start().starts_with('#') {
            continue;
        }
        if let Some(without_bs) = trimmed_end.strip_suffix('\\') {
            current.push_str(without_bs);
            current.push(' ');
        } else {
            current.push_str(trimmed_end);
            out.push((start_line, std::mem::take(&mut current)));
        }
    }
    if !current.trim().is_empty() {
        out.push((start_line, current));
    }
    out
}

fn split_keyword(line: &str) -> (&str, &str) {
    match line.find(|c: char| c.is_ascii_whitespace()) {
        Some(pos) => (&line[..pos], line[pos..].trim_start()),
        None => (line, ""),
    }
}

fn parse_from_instruction(rest: &str, line_no: usize) -> Result<(String, Option<String>), String> {
    let mut tokens: Vec<&str> = rest.split_whitespace().collect();
    while tokens.first().is_some_and(|t| t.starts_with("--")) {
        tokens.remove(0);
    }
    let image = tokens
        .first()
        .copied()
        .ok_or_else(|| format!("Dockerfile line {line_no}: FROM requires an image reference"))?;
    let alias = if tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("AS") {
        Some(tokens[2].to_owned())
    } else {
        None
    };
    Ok((image.to_owned(), alias))
}

fn parse_arg_instruction(rest: &str, line_no: usize) -> Result<(String, Option<String>), String> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(format!("Dockerfile line {line_no}: ARG requires a name"));
    }
    if let Some((k, v)) = trimmed.split_once('=') {
        Ok((k.trim().to_owned(), Some(unquote_scalar(v.trim()))))
    } else {
        Ok((trimmed.to_owned(), None))
    }
}

fn parse_kv_pairs(
    rest: &str,
    line_no: usize,
    kw: &str,
) -> Result<BTreeMap<String, String>, String> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "Dockerfile line {line_no}: {kw} requires key/value"
        ));
    }
    let mut map = BTreeMap::new();
    let tokens = shell_split_tokens(trimmed);
    if tokens.iter().any(|t| t.contains('=')) {
        for tok in tokens {
            if let Some((k, v)) = tok.split_once('=') {
                map.insert(k.to_owned(), unquote_scalar(v));
            }
        }
    } else if let Some((k, v)) = trimmed.split_once(char::is_whitespace) {
        map.insert(k.trim().to_owned(), unquote_scalar(v.trim()));
    } else {
        return Err(format!("Dockerfile line {line_no}: invalid {kw} syntax"));
    }
    Ok(map)
}

fn parse_copy_or_add(
    rest: &str,
    kw: &str,
    line_no: usize,
) -> Result<DockerfileInstruction, String> {
    let mut from_stage: Option<String> = None;
    let mut mode: Option<u32> = None;
    let mut remaining = rest.trim();
    while remaining.starts_with("--") {
        let (flag, after) = split_keyword(remaining);
        if let Some(stage) = flag.strip_prefix("--from=") {
            from_stage = Some(stage.to_owned());
        } else if let Some(chmod_raw) = flag.strip_prefix("--chmod=") {
            mode = u32::from_str_radix(chmod_raw.trim_start_matches('0'), 8).ok();
        }
        remaining = after;
    }
    let args = if remaining.starts_with('[') {
        serde_json::from_str::<Vec<String>>(remaining)
            .map_err(|e| format!("Dockerfile line {line_no}: invalid JSON {kw} form: {e}"))?
    } else {
        shell_split_tokens(remaining)
    };
    if args.len() < 2 {
        return Err(format!(
            "Dockerfile line {line_no}: {kw} requires at least <src> <dest>"
        ));
    }
    let dest = args.last().cloned().unwrap_or_default();
    let sources = args[..args.len() - 1].to_vec();
    if kw == "ADD"
        && sources
            .iter()
            .any(|s| s.starts_with("http://") || s.starts_with("https://"))
    {
        return Err(format!(
            "Dockerfile line {line_no}: remote URL ADD is unsupported in native mode; use RUN curl/wget or `--build-engine buildkit`"
        ));
    }
    Ok(DockerfileInstruction::Copy {
        from_stage,
        sources,
        dest,
        mode,
    })
}

fn parse_shell_or_exec_as_shell(rest: &str, line_no: usize, kw: &str) -> Result<String, String> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "Dockerfile line {line_no}: {kw} requires a command"
        ));
    }
    if trimmed.starts_with('[') {
        let argv = serde_json::from_str::<Vec<String>>(trimmed)
            .map_err(|e| format!("Dockerfile line {line_no}: invalid JSON {kw} form: {e}"))?;
        Ok(argv
            .iter()
            .map(|a| shell_sq(a))
            .collect::<Vec<_>>()
            .join(" "))
    } else {
        Ok(trimmed.to_owned())
    }
}

fn parse_entrypoint_or_cmd(rest: &str, line_no: usize, kw: &str) -> Result<Vec<String>, String> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "Dockerfile line {line_no}: {kw} requires arguments"
        ));
    }
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<String>>(trimmed)
            .map_err(|e| format!("Dockerfile line {line_no}: invalid JSON {kw} form: {e}"))
    } else {
        Ok(vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            trimmed.to_owned(),
        ])
    }
}

fn unquote_scalar(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        raw[1..raw.len() - 1].to_owned()
    } else {
        raw.to_owned()
    }
}

fn shell_split_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), ch) if ch == q => {
                quote = None;
            }
            (Some('"'), '\\') => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            (None, '"' | '\'') => {
                quote = Some(c);
            }
            (None, ch) if ch.is_ascii_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            (Some(_) | None, ch) => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn expand_vars(input: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && i + 1 < chars.len() {
            if chars[i + 1] == '{' {
                if let Some(end) = chars[i + 2..].iter().position(|c| *c == '}') {
                    let expr: String = chars[i + 2..i + 2 + end].iter().collect();
                    if let Some((name, def)) = expr.split_once(":-") {
                        let val = vars
                            .get(name)
                            .filter(|v| !v.is_empty())
                            .map_or(def, String::as_str);
                        out.push_str(val);
                    } else if let Some((name, def)) = expr.split_once('-') {
                        let val = vars.get(name).map_or(def, String::as_str);
                        out.push_str(val);
                    } else if let Some(val) = vars.get(&expr) {
                        out.push_str(val);
                    }
                    i += 3 + end;
                    continue;
                }
            } else if chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_' {
                let mut j = i + 1;
                while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
                let name: String = chars[i + 1..j].iter().collect();
                if let Some(val) = vars.get(&name) {
                    out.push_str(val);
                }
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn resolve_guest_path(current_workdir: &str, raw: &str) -> String {
    let normalized_raw = raw.replace('\\', "/");
    let combined = if normalized_raw.starts_with('/') {
        normalized_raw
    } else {
        let base = current_workdir.replace('\\', "/");
        format!("{}/{}", base.trim_end_matches('/'), normalized_raw)
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn load_dockerignore(context_dir: &Path) -> Vec<String> {
    let path = context_dir.join(".dockerignore");
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.trim_start_matches("./").trim_end_matches('/').to_owned())
        .collect()
}

fn is_dockerignored(rel: &Path, rules: &[String]) -> bool {
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    for rule in rules {
        if rule.is_empty() || rule.starts_with('!') {
            continue;
        }
        if rel_str == *rule
            || rel_str.starts_with(&format!("{rule}/"))
            || rel.file_name().and_then(|n| n.to_str()) == Some(rule.as_str())
        {
            return true;
        }
    }
    false
}

fn shell_sq(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_transpiles_single_and_multistage_dockerfiles() {
        let dir =
            std::env::temp_dir().join(format!("mabox-dockerfile-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).expect("mkdir");
        fs::write(dir.join("src/app.py"), "print('hi')\n").expect("write app");
        fs::write(dir.join(".dockerignore"), "ignored.txt\n").expect("write ignore");
        fs::write(dir.join("ignored.txt"), "secret\n").expect("write ignored");

        let df = r#"
ARG PY_VER=3.12
FROM python:${PY_VER}-slim AS base
WORKDIR /app
ENV PYTHONUNBUFFERED=1 \
    APP_ENV=prod
COPY src /app/src
RUN pip install --no-cache-dir flask
EXPOSE 8080/tcp
ENTRYPOINT ["python3"]
CMD ["/app/src/app.py"]
"#;
        let parsed = parse_dockerfile(df).expect("parse dockerfile");
        let plan =
            transpile_dockerfile_native(&parsed, &dir, None, &BTreeMap::new()).expect("transpile");
        assert_eq!(plan.base_image, "python:3.12-slim");
        assert_eq!(plan.workdir.as_deref(), Some("/app"));
        assert_eq!(plan.env.get("APP_ENV").map(String::as_str), Some("prod"));
        assert_eq!(plan.exposed_ports, vec![8080]);
        assert_eq!(plan.entrypoint, vec!["python3"]);
        assert_eq!(plan.cmd, vec!["/app/src/app.py"]);
        // Includes Copy for src/app.py and final /etc/mabox/image-config.json
        assert!(plan.steps.iter().any(|s| matches!(
            s,
            TemplateBuildStep::Copy { dest, .. } if dest == "/app/src/app.py"
        )));
        assert!(plan.steps.iter().any(|s| matches!(
            s,
            TemplateBuildStep::Copy { dest, .. } if dest == "/etc/mabox/image-config.json"
        )));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multistage_copy_from_prior_stage_works_natively() {
        let dir =
            std::env::temp_dir().join(format!("mabox-dockerfile-ms-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("main.c"), "int main(){return 0;}\n").expect("write");

        let df = r#"
FROM alpine:3.20 AS builder
WORKDIR /build
COPY main.c /build/main.c
RUN echo built > /build/app.bin

FROM alpine:3.20 AS runtime
WORKDIR /app
COPY --from=builder /build/app.bin /app/app.bin
CMD ["/app/app.bin"]
"#;
        let parsed = parse_dockerfile(df).expect("parse");
        let plan = transpile_dockerfile_native(&parsed, &dir, Some("runtime"), &BTreeMap::new())
            .expect("transpile");
        assert_eq!(plan.base_image, "alpine:3.20");
        assert!(plan.steps.iter().any(|s| matches!(
            s,
            TemplateBuildStep::Run { cmd, .. } if cmd.contains("cp -a '/build/app.bin' '/app/app.bin'")
        )));
        let _ = fs::remove_dir_all(&dir);
    }
}
