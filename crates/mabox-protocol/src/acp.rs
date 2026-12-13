//! Pure Sans-I/O Agent Client Protocol (ACP) stdio proxy core (ADR-020).
//!
//! Provides:
//! - [`AcpLineFramer`]: bounded NDJSON line framer for JSON-RPC 2.0 stdio streams.
//! - [`AcpPathMapper`]: bidirectional `local_cwd <-> guest_cwd` path and `file://`
//!   URI rewriter that preserves JSON-RPC protocol envelopes and tool names verbatim.
//! - [`AcpSessionFsm`]: turn-aware ACP session state machine that keeps local
//!   client stdio open across remote idle autopause (`in_flight_prompts == 0`)
//!   and transparently replays `initialize` + `session/load` on the next
//!   `session/prompt` if the remote sandbox restarted.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use serde_json::{Value, json};

/// Maximum single NDJSON ACP JSON-RPC message length (16 MiB).
pub const MAX_ACP_LINE_BYTES: usize = 16 * 1024 * 1024;

const REPLAY_INIT_ID_PREFIX: &str = "__mabox_acp_replay_init_";
const REPLAY_LOAD_ID_PREFIX: &str = "__mabox_acp_replay_load_";

/// Framing errors emitted by [`AcpLineFramer`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcpFrameError {
    LineTooLarge { max_bytes: usize },
    InvalidUtf8,
}

impl fmt::Display for AcpFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LineTooLarge { max_bytes } => {
                write!(f, "ACP JSON-RPC line exceeds {max_bytes} bytes")
            }
            Self::InvalidUtf8 => f.write_str("ACP JSON-RPC line is not valid UTF-8"),
        }
    }
}

impl std::error::Error for AcpFrameError {}

/// Incremental bounded NDJSON line framer for stdio JSON-RPC 2.0 streams.
#[derive(Clone, Debug)]
pub struct AcpLineFramer {
    buf: Vec<u8>,
    max_line_bytes: usize,
}

impl Default for AcpLineFramer {
    fn default() -> Self {
        Self::new(MAX_ACP_LINE_BYTES)
    }
}

impl AcpLineFramer {
    /// Creates a framer with an explicit single-line byte cap.
    #[must_use]
    pub const fn new(max_line_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_line_bytes,
        }
    }

    /// Feeds raw bytes and returns all complete non-empty lines delimited by `\n`.
    ///
    /// # Errors
    ///
    /// Returns [`AcpFrameError::LineTooLarge`] when a buffered line exceeds
    /// `max_line_bytes`, or [`AcpFrameError::InvalidUtf8`] on malformed UTF-8.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<String>, AcpFrameError> {
        let mut lines = Vec::new();
        for &byte in chunk {
            if byte == b'\n' {
                if self.buf.last() == Some(&b'\r') {
                    self.buf.pop();
                }
                let raw = std::mem::take(&mut self.buf);
                if raw.is_empty() {
                    continue;
                }
                let line = String::from_utf8(raw).map_err(|_| AcpFrameError::InvalidUtf8)?;
                lines.push(line);
            } else {
                if self.buf.len() >= self.max_line_bytes {
                    self.buf.clear();
                    return Err(AcpFrameError::LineTooLarge {
                        max_bytes: self.max_line_bytes,
                    });
                }
                self.buf.push(byte);
            }
        }
        Ok(lines)
    }

    /// Flushes any trailing non-newline-terminated bytes at EOF.
    ///
    /// # Errors
    ///
    /// Returns [`AcpFrameError::InvalidUtf8`] on malformed UTF-8.
    pub fn finish(&mut self) -> Result<Option<String>, AcpFrameError> {
        if self.buf.last() == Some(&b'\r') {
            self.buf.pop();
        }
        let raw = std::mem::take(&mut self.buf);
        if raw.is_empty() {
            return Ok(None);
        }
        let line = String::from_utf8(raw).map_err(|_| AcpFrameError::InvalidUtf8)?;
        Ok(Some(line))
    }
}

/// Bidirectional path & `file://` URI rewriter between host `local_cwd` and
/// sandbox `guest_cwd`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcpPathMapper {
    local_root: String,
    guest_root: String,
}

impl AcpPathMapper {
    /// Creates a mapper normalizing trailing slashes (preserving `"/"`).
    #[must_use]
    pub fn new(local_cwd: impl Into<String>, guest_cwd: impl Into<String>) -> Self {
        Self {
            local_root: normalize_root(&local_cwd.into()),
            guest_root: normalize_root(&guest_cwd.into()),
        }
    }

    /// Returns the normalized host root path.
    #[must_use]
    pub fn local_root(&self) -> &str {
        &self.local_root
    }

    /// Returns the normalized guest root path.
    #[must_use]
    pub fn guest_root(&self) -> &str {
        &self.guest_root
    }

    /// Rewrites a single local path or `file://` URI into the guest namespace.
    #[must_use]
    pub fn map_str_to_guest(&self, input: &str) -> String {
        if self.local_root == self.guest_root {
            return input.to_owned();
        }
        rewrite_path_or_uri(input, &self.local_root, &self.guest_root)
    }

    /// Rewrites a single guest path or `file://` URI back into the local namespace.
    #[must_use]
    pub fn map_str_to_local(&self, input: &str) -> String {
        if self.local_root == self.guest_root {
            return input.to_owned();
        }
        rewrite_path_or_uri(input, &self.guest_root, &self.local_root)
    }

    /// Recursively rewrites path/URI values in a JSON-RPC message from local -> guest,
    /// leaving protocol envelope keys (`jsonrpc`, `id`, `method`) untouched.
    pub fn rewrite_json_to_guest(&self, value: &mut Value) {
        if self.local_root == self.guest_root {
            return;
        }
        rewrite_json_envelope(value, &self.local_root, &self.guest_root);
    }

    /// Recursively rewrites path/URI values in a JSON-RPC message from guest -> local,
    /// leaving protocol envelope keys (`jsonrpc`, `id`, `method`) untouched.
    pub fn rewrite_json_to_local(&self, value: &mut Value) {
        if self.local_root == self.guest_root {
            return;
        }
        rewrite_json_envelope(value, &self.guest_root, &self.local_root);
    }
}

fn normalize_root(raw: &str) -> String {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed == "/" || trimmed.is_empty() {
        return trimmed;
    }
    trimmed.trim_end_matches('/').to_owned()
}

fn rewrite_path_or_uri(input: &str, from_root: &str, to_root: &str) -> String {
    if from_root.is_empty() || to_root.is_empty() {
        return input.to_owned();
    }
    if let Some(uri_path) = input.strip_prefix("file://") {
        let rewritten = rewrite_bare_path(uri_path, from_root, to_root);
        if rewritten != uri_path {
            return format!("file://{rewritten}");
        }
        return input.to_owned();
    }
    rewrite_bare_path(input, from_root, to_root)
}

fn rewrite_bare_path(input: &str, from_root: &str, to_root: &str) -> String {
    if input == from_root {
        return to_root.to_owned();
    }
    if let Some(rest) = input.strip_prefix(from_root)
        && rest.starts_with('/')
    {
        if to_root == "/" {
            return rest.to_owned();
        }
        return format!("{to_root}{rest}");
    }
    input.to_owned()
}

fn rewrite_json_envelope(value: &mut Value, from_root: &str, to_root: &str) {
    if let Some(obj) = value.as_object_mut() {
        for (key, child) in obj.iter_mut() {
            if matches!(key.as_str(), "jsonrpc" | "id" | "method") {
                continue;
            }
            rewrite_json_recursive(child, from_root, to_root);
        }
    } else {
        rewrite_json_recursive(value, from_root, to_root);
    }
}

fn rewrite_json_recursive(value: &mut Value, from_root: &str, to_root: &str) {
    match value {
        Value::String(s) => {
            let mapped = rewrite_path_or_uri(s, from_root, to_root);
            if mapped != *s {
                *s = mapped;
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_json_recursive(item, from_root, to_root);
            }
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                rewrite_json_recursive(child, from_root, to_root);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Lifecycle state of a bridged ACP stdio session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcpSessionState {
    Disconnected,
    Connecting,
    ReplayingInit,
    ReplayingLoad,
    Active,
    IdlePaused,
    Closed,
}

/// Pure Sans-I/O side-effect directives emitted by [`AcpSessionFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcpAction {
    /// Write one NDJSON line (without trailing newline) to the sandbox ACP process stdin.
    SendToSandbox(String),
    /// Write one NDJSON line (without trailing newline) to the local ACP client stdout.
    SendToClient(String),
    /// Wake/resume the remote sandbox if needed and establish the 3-pipe stdio stream.
    EnsureSandboxConnected,
    /// Pause the remote sandbox for idle scale-to-zero while keeping local stdio open.
    PauseSandbox,
    /// Gracefully close the remote transport without closing local client stdio.
    CloseTransport,
    /// Emit a diagnostic message on local `stderr` (never `stdout`).
    LogDiagnostic(String),
}

/// Internal data-carrying lifecycle phase eliminating illegal ghost states
/// across replay IDs and idle timestamps (`AcpSessionFsm`).
#[derive(Clone, Debug)]
enum AcpSessionPhase {
    Disconnected,
    Connecting,
    ReplayingInit { expected_init_id: String },
    ReplayingLoad { expected_load_id: String },
    Active { idle_since_ms: Option<u64> },
    IdlePaused,
    Closed,
}

impl AcpSessionPhase {
    const fn public_state(&self) -> AcpSessionState {
        match self {
            Self::Disconnected => AcpSessionState::Disconnected,
            Self::Connecting => AcpSessionState::Connecting,
            Self::ReplayingInit { .. } => AcpSessionState::ReplayingInit,
            Self::ReplayingLoad { .. } => AcpSessionState::ReplayingLoad,
            Self::Active { .. } => AcpSessionState::Active,
            Self::IdlePaused => AcpSessionState::IdlePaused,
            Self::Closed => AcpSessionState::Closed,
        }
    }
}

/// Cached ACP `initialize` handshake state: replay is only representable when
/// an `initialize` request was actually captured.
#[derive(Clone, Debug, Default)]
enum InitHandshakeCache {
    #[default]
    Uncached,
    Ready(Value),
    NeedsReplay(Value),
}

impl InitHandshakeCache {
    fn record_initialize(&mut self, msg: Value) {
        *self = match std::mem::take(self) {
            Self::NeedsReplay(_) => Self::NeedsReplay(msg),
            Self::Uncached | Self::Ready(_) => Self::Ready(msg),
        };
    }

    fn mark_needs_replay_if_cached(&mut self) -> bool {
        match std::mem::take(self) {
            Self::Uncached => {
                *self = Self::Uncached;
                false
            }
            Self::Ready(req) | Self::NeedsReplay(req) => {
                *self = Self::NeedsReplay(req);
                true
            }
        }
    }

    fn mark_replayed(&mut self) {
        if let Self::NeedsReplay(req) = std::mem::take(self) {
            *self = Self::Ready(req);
        }
    }

    fn replay_request(&self) -> Option<Value> {
        match self {
            Self::NeedsReplay(req) => Some(req.clone()),
            Self::Uncached | Self::Ready(_) => None,
        }
    }
}

/// Cached session identity metadata forwarded during reconnect replay.
#[derive(Clone, Debug, Default)]
struct AcpSessionMetadata {
    session_id: Option<String>,
    cwd: Option<String>,
}

/// Turn-aware Sans-I/O state machine for `mabox acp` (ADR-020).
#[derive(Clone, Debug)]
pub struct AcpSessionFsm {
    phase: AcpSessionPhase,
    mapper: AcpPathMapper,
    idle_pause_ms: Option<u64>,
    isolate_client_fs_and_terminal: bool,
    init_cache: InitHandshakeCache,
    session_meta: AcpSessionMetadata,
    pending_session_new_ids: BTreeSet<String>,
    /// Tracks active `session/prompt` JSON-RPC request IDs (`canonical_id_key -> original Value`).
    in_flight_prompts: BTreeMap<String, Value>,
    replay_seq: u64,
    queued_for_sandbox: VecDeque<String>,
}

impl AcpSessionFsm {
    /// Creates a new ACP session state machine.
    #[must_use]
    pub fn new(mapper: AcpPathMapper, idle_pause_ms: Option<u64>) -> Self {
        Self {
            phase: AcpSessionPhase::Disconnected,
            mapper,
            idle_pause_ms,
            isolate_client_fs_and_terminal: true,
            init_cache: InitHandshakeCache::Uncached,
            session_meta: AcpSessionMetadata::default(),
            pending_session_new_ids: BTreeSet::new(),
            in_flight_prompts: BTreeMap::new(),
            replay_seq: 0,
            queued_for_sandbox: VecDeque::new(),
        }
    }

    /// Controls whether ACP `initialize.params.clientCapabilities.fs` and
    /// `clientCapabilities.terminal` are delegated to the local host client.
    ///
    /// By default (`delegate = false`), `mabox acp` fails closed and rewrites
    /// `fs.readTextFile`, `fs.writeTextFile`, and `terminal` to `false` so
    /// sandboxed ACP agents execute file and shell operations strictly inside
    /// the sandbox while still passing `session/request_permission` through to
    /// the local client. Pass `delegate = true` only when explicitly opting in
    /// (`--delegate-local-fs`).
    #[must_use]
    pub const fn with_delegate_local_fs(mut self, delegate: bool) -> Self {
        self.isolate_client_fs_and_terminal = !delegate;
        self
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> AcpSessionState {
        self.phase.public_state()
    }

    /// Returns the number of currently in-flight `session/prompt` turns.
    #[must_use]
    pub fn in_flight_prompt_count(&self) -> usize {
        self.in_flight_prompts.len()
    }

    /// Returns the cached ACP `sessionId`, if established.
    #[must_use]
    pub fn cached_session_id(&self) -> Option<&str> {
        self.session_meta.session_id.as_deref()
    }

    fn set_active_idle_since(&mut self, idle_since_ms: Option<u64>) {
        if let AcpSessionPhase::Active {
            idle_since_ms: ref mut slot,
        } = self.phase
        {
            *slot = idle_since_ms;
        }
    }

    /// Transitions into `Active` (initial connect) or replays cached `initialize`
    /// + `session/load` when reconnecting after an idle pause or restart.
    pub fn on_transport_connected(&mut self) -> Vec<AcpAction> {
        let mut actions = Vec::new();
        if matches!(self.phase, AcpSessionPhase::Closed) {
            return actions;
        }
        if let Some(mut init_req) = self.init_cache.replay_request() {
            self.replay_seq = self.replay_seq.saturating_add(1);
            let replay_id = format!("{REPLAY_INIT_ID_PREFIX}{}", self.replay_seq);
            if let Some(obj) = init_req.as_object_mut() {
                obj.insert("id".to_owned(), Value::String(replay_id.clone()));
            }
            self.phase = AcpSessionPhase::ReplayingInit {
                expected_init_id: replay_id,
            };
            if let Ok(encoded) = serde_json::to_string(&init_req) {
                actions.push(AcpAction::LogDiagnostic(
                    "reconnected to sandbox; replaying ACP initialize handshake".to_owned(),
                ));
                actions.push(AcpAction::SendToSandbox(encoded));
            }
            return actions;
        }
        self.phase = AcpSessionPhase::Active {
            idle_since_ms: None,
        };
        self.flush_queued(&mut actions);
        actions
    }

    /// Processes one NDJSON line received from the local ACP client (`stdin`).
    pub fn on_client_line(&mut self, line: &str, now_ms: u64) -> Vec<AcpAction> {
        let mut actions = Vec::new();
        if matches!(self.phase, AcpSessionPhase::Closed) {
            return actions;
        }
        let Ok(mut msg) = serde_json::from_str::<Value>(line) else {
            // Pass through opaque lines untouched rather than dropping bytes.
            self.enqueue_or_send(line.to_owned(), &mut actions);
            return actions;
        };

        self.mapper.rewrite_json_to_guest(&mut msg);

        let method = msg.get("method").and_then(Value::as_str).map(str::to_owned);
        let id_value = msg.get("id").cloned();
        let id_key = id_value.as_ref().map(canonical_json_id);

        match method.as_deref() {
            Some("initialize") => {
                if self.isolate_client_fs_and_terminal {
                    sanitize_initialize_client_capabilities(&mut msg);
                }
                self.init_cache.record_initialize(msg.clone());
                self.set_active_idle_since(None);
            }
            Some("session/new") => {
                if let Some(key) = id_key {
                    self.pending_session_new_ids.insert(key);
                }
                if let Some(cwd) = msg
                    .get("params")
                    .and_then(|p| p.get("cwd"))
                    .and_then(Value::as_str)
                {
                    self.session_meta.cwd = Some(cwd.to_owned());
                }
                self.set_active_idle_since(None);
            }
            Some("session/load") => {
                if let Some(sid) = msg
                    .get("params")
                    .and_then(|p| p.get("sessionId"))
                    .and_then(Value::as_str)
                {
                    self.session_meta.session_id = Some(sid.to_owned());
                }
                if let Some(cwd) = msg
                    .get("params")
                    .and_then(|p| p.get("cwd"))
                    .and_then(Value::as_str)
                {
                    self.session_meta.cwd = Some(cwd.to_owned());
                }
                self.set_active_idle_since(None);
            }
            Some("session/prompt") => {
                if let (Some(key), Some(orig_id)) = (id_key, id_value) {
                    self.in_flight_prompts.insert(key, orig_id);
                }
                self.set_active_idle_since(None);
            }
            _ => {
                // Any non-idle client activity resets idle countdown when no prompt is running.
                if self.in_flight_prompts.is_empty() {
                    self.set_active_idle_since(Some(now_ms));
                }
            }
        }

        let encoded = serde_json::to_string(&msg).unwrap_or_else(|_| line.to_owned());
        self.enqueue_or_send(encoded, &mut actions);
        actions
    }

    /// Processes one NDJSON line received from the remote sandbox ACP server (`stdout`).
    pub fn on_sandbox_line(&mut self, line: &str, now_ms: u64) -> Vec<AcpAction> {
        let mut actions = Vec::new();
        if matches!(self.phase, AcpSessionPhase::Closed) {
            return actions;
        }
        let Ok(mut msg) = serde_json::from_str::<Value>(line) else {
            actions.push(AcpAction::SendToClient(line.to_owned()));
            return actions;
        };

        let id_str = msg.get("id").and_then(Value::as_str).map(str::to_owned);
        let id_key = msg.get("id").map(canonical_json_id);

        // Intercept internal replay handshake responses before forwarding anything to local client.
        if let AcpSessionPhase::ReplayingInit {
            ref expected_init_id,
        } = self.phase
            && id_str.as_deref() == Some(expected_init_id.as_str())
        {
            if let Some(session_id) = self.session_meta.session_id.clone() {
                self.replay_seq = self.replay_seq.saturating_add(1);
                let load_id = format!("{REPLAY_LOAD_ID_PREFIX}{}", self.replay_seq);
                let cwd = self
                    .session_meta
                    .cwd
                    .clone()
                    .unwrap_or_else(|| self.mapper.guest_root().to_owned());
                let load_req = json!({
                    "jsonrpc": "2.0",
                    "id": load_id,
                    "method": "session/load",
                    "params": {
                        "sessionId": session_id,
                        "cwd": cwd,
                        "mcpServers": [],
                    }
                });
                self.phase = AcpSessionPhase::ReplayingLoad {
                    expected_load_id: load_id,
                };
                if let Ok(encoded) = serde_json::to_string(&load_req) {
                    actions.push(AcpAction::LogDiagnostic(format!(
                        "replaying ACP session/load for {session_id}"
                    )));
                    actions.push(AcpAction::SendToSandbox(encoded));
                }
            } else {
                self.phase = AcpSessionPhase::Active {
                    idle_since_ms: None,
                };
                self.init_cache.mark_replayed();
                self.flush_queued(&mut actions);
            }
            return actions;
        }

        if let AcpSessionPhase::ReplayingLoad {
            ref expected_load_id,
        } = self.phase
            && id_str.as_deref() == Some(expected_load_id.as_str())
        {
            if let Some(err) = msg.get("error") {
                actions.push(AcpAction::LogDiagnostic(format!(
                    "ACP session/load replay returned error (continuing with queued messages): {err}"
                )));
            }
            self.phase = AcpSessionPhase::Active {
                idle_since_ms: None,
            };
            self.init_cache.mark_replayed();
            self.flush_queued(&mut actions);
            return actions;
        }

        // Capture sessionId from `session/new` response.
        if let Some(ref key) = id_key
            && self.pending_session_new_ids.remove(key)
            && let Some(sid) = msg
                .get("result")
                .and_then(|r| r.get("sessionId"))
                .and_then(Value::as_str)
        {
            self.session_meta.session_id = Some(sid.to_owned());
        }

        // Track completion of `session/prompt` turns.
        if let Some(ref key) = id_key
            && self.in_flight_prompts.remove(key).is_some()
            && self.in_flight_prompts.is_empty()
        {
            self.set_active_idle_since(Some(now_ms));
        }

        self.mapper.rewrite_json_to_local(&mut msg);
        let encoded = serde_json::to_string(&msg).unwrap_or_else(|_| line.to_owned());
        actions.push(AcpAction::SendToClient(encoded));
        actions
    }

    /// Periodic timer tick evaluating idle autopause strictly when zero turns are in flight.
    pub fn on_tick(&mut self, now_ms: u64) -> Vec<AcpAction> {
        let mut actions = Vec::new();
        let AcpSessionPhase::Active {
            idle_since_ms: Some(idle_since),
        } = self.phase
        else {
            return actions;
        };
        let Some(threshold_ms) = self.idle_pause_ms else {
            return actions;
        };
        if !self.in_flight_prompts.is_empty() {
            return actions;
        }
        if now_ms.saturating_sub(idle_since) >= threshold_ms {
            self.phase = AcpSessionPhase::IdlePaused;
            let _ = self.init_cache.mark_needs_replay_if_cached();
            actions.push(AcpAction::LogDiagnostic(format!(
                "ACP session idle for {} ms with 0 in-flight prompts; pausing remote sandbox while keeping stdio open",
                now_ms.saturating_sub(idle_since)
            )));
            actions.push(AcpAction::PauseSandbox);
            actions.push(AcpAction::CloseTransport);
        }
        actions
    }

    /// Handles an unexpected or idle remote transport close.
    pub fn on_transport_closed(&mut self, reason: &str) -> Vec<AcpAction> {
        let mut actions = Vec::new();
        if matches!(
            self.phase,
            AcpSessionPhase::IdlePaused | AcpSessionPhase::Closed
        ) {
            return actions;
        }
        if !self.in_flight_prompts.is_empty() {
            let failed = std::mem::take(&mut self.in_flight_prompts);
            for (_, orig_id) in failed {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": orig_id,
                    "error": {
                        "code": -32000,
                        "message": format!("mabox sandbox ACP transport disconnected mid-turn: {reason}")
                    }
                });
                if let Ok(encoded) = serde_json::to_string(&err_resp) {
                    actions.push(AcpAction::SendToClient(encoded));
                }
            }
        }
        if self.init_cache.mark_needs_replay_if_cached() {
            self.phase = AcpSessionPhase::IdlePaused;
            actions.push(AcpAction::LogDiagnostic(format!(
                "remote ACP transport closed ({reason}); keeping local stdio open for automatic reconnect on next turn"
            )));
        } else {
            self.phase = AcpSessionPhase::Disconnected;
        }
        actions
    }

    /// Marks the local client stdio closed, ending the session cleanly.
    pub fn on_client_eof(&mut self) -> Vec<AcpAction> {
        self.phase = AcpSessionPhase::Closed;
        self.queued_for_sandbox.clear();
        vec![AcpAction::CloseTransport]
    }

    fn enqueue_or_send(&mut self, encoded: String, actions: &mut Vec<AcpAction>) {
        match self.phase {
            AcpSessionPhase::Active { .. } => {
                actions.push(AcpAction::SendToSandbox(encoded));
            }
            AcpSessionPhase::Disconnected | AcpSessionPhase::IdlePaused => {
                self.phase = AcpSessionPhase::Connecting;
                self.queued_for_sandbox.push_back(encoded);
                actions.push(AcpAction::EnsureSandboxConnected);
            }
            AcpSessionPhase::Connecting
            | AcpSessionPhase::ReplayingInit { .. }
            | AcpSessionPhase::ReplayingLoad { .. } => {
                self.queued_for_sandbox.push_back(encoded);
            }
            AcpSessionPhase::Closed => {}
        }
    }

    fn flush_queued(&mut self, actions: &mut Vec<AcpAction>) {
        while let Some(line) = self.queued_for_sandbox.pop_front() {
            actions.push(AcpAction::SendToSandbox(line));
        }
    }
}

fn canonical_json_id(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

fn sanitize_initialize_client_capabilities(msg: &mut Value) {
    let Some(root) = msg.as_object_mut() else {
        return;
    };
    let params = root.entry("params".to_owned()).or_insert_with(|| json!({}));
    let Some(params_obj) = params.as_object_mut() else {
        return;
    };
    let caps = params_obj
        .entry("clientCapabilities".to_owned())
        .or_insert_with(|| json!({}));
    if !caps.is_object() {
        *caps = json!({});
    }
    let Some(caps_obj) = caps.as_object_mut() else {
        return;
    };
    let fs_entry = caps_obj.entry("fs".to_owned()).or_insert_with(|| json!({}));
    if !fs_entry.is_object() {
        *fs_entry = json!({});
    }
    if let Some(fs_obj) = fs_entry.as_object_mut() {
        fs_obj.insert("readTextFile".to_owned(), Value::Bool(false));
        fs_obj.insert("writeTextFile".to_owned(), Value::Bool(false));
    }
    caps_obj.insert("terminal".to_owned(), Value::Bool(false));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_framer_handles_split_chunks_crlf_and_bounds() {
        let mut framer = AcpLineFramer::new(32);
        assert_eq!(
            framer.push(b"{\"id\":1").expect("part 1"),
            Vec::<String>::new()
        );
        assert_eq!(
            framer.push(b"}\r\n\n{\"id\":2}\n").expect("part 2"),
            vec!["{\"id\":1}".to_owned(), "{\"id\":2}".to_owned()]
        );
        assert_eq!(framer.finish().expect("empty eof"), None);

        assert_eq!(
            framer.push(&[b'a'; 33]),
            Err(AcpFrameError::LineTooLarge { max_bytes: 32 })
        );
    }

    #[test]
    fn path_mapper_rewrites_paths_and_uris_bidirectionally_without_touching_envelope() {
        let mapper = AcpPathMapper::new("/Users/alice/repo/", "/workspace/");
        let mut req = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "fs/read_text_file",
            "params": {
                "path": "/Users/alice/repo/src/main.rs",
                "uri": "file:///Users/alice/repo/Cargo.toml",
                "root": "/Users/alice/repo",
                "sibling": "/Users/alice/repo-other/file.txt"
            }
        });
        mapper.rewrite_json_to_guest(&mut req);
        assert_eq!(req["method"], "fs/read_text_file");
        assert_eq!(req["params"]["path"], "/workspace/src/main.rs");
        assert_eq!(req["params"]["uri"], "file:///workspace/Cargo.toml");
        assert_eq!(req["params"]["root"], "/workspace");
        // Path boundary respected: sibling prefix MUST NOT be corrupted.
        assert_eq!(req["params"]["sibling"], "/Users/alice/repo-other/file.txt");

        mapper.rewrite_json_to_local(&mut req);
        assert_eq!(req["params"]["path"], "/Users/alice/repo/src/main.rs");
        assert_eq!(req["params"]["uri"], "file:///Users/alice/repo/Cargo.toml");
        assert_eq!(req["params"]["root"], "/Users/alice/repo");
        assert_eq!(req["params"]["sibling"], "/Users/alice/repo-other/file.txt");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn session_fsm_respects_in_flight_turns_autopause_and_transparent_replay() {
        let mapper = AcpPathMapper::new("/Users/alice/project", "/workspace");
        let mut fsm = AcpSessionFsm::new(mapper, Some(5_000));

        // 1. Client sends initialize -> triggers connect + queues initialize.
        let init_line = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": 1 }
        })
        .to_string();
        assert_eq!(
            fsm.on_client_line(&init_line, 1_000),
            vec![AcpAction::EnsureSandboxConnected]
        );
        assert_eq!(fsm.state(), AcpSessionState::Connecting);

        // 2. First connect flushes initialize straight to sandbox.
        let connected = fsm.on_transport_connected();
        assert_eq!(fsm.state(), AcpSessionState::Active);
        assert_eq!(connected.len(), 1);
        assert!(matches!(connected[0], AcpAction::SendToSandbox(_)));

        // 3. Client opens session/new with local cwd -> rewritten to /workspace.
        let new_sess = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": { "cwd": "/Users/alice/project", "mcpServers": [] }
        })
        .to_string();
        let sent_new = fsm.on_client_line(&new_sess, 1_100);
        match &sent_new[0] {
            AcpAction::SendToSandbox(payload) => {
                let v: Value = serde_json::from_str(payload).expect("json");
                assert_eq!(v["params"]["cwd"], "/workspace");
            }
            other => panic!("expected SendToSandbox, got {other:?}"),
        }
        let new_resp = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": { "sessionId": "sess-42" }
        })
        .to_string();
        let to_client = fsm.on_sandbox_line(&new_resp, 1_200);
        assert_eq!(to_client.len(), 1);
        assert_eq!(fsm.cached_session_id(), Some("sess-42"));

        // 4. Client starts session/prompt (id=3). Even after 60s, idle tick MUST NOT pause!
        let prompt_1 = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": { "sessionId": "sess-42", "prompt": [{"type": "text", "text": "hi"}] }
        })
        .to_string();
        let _ = fsm.on_client_line(&prompt_1, 2_000);
        assert_eq!(fsm.in_flight_prompt_count(), 1);
        assert_eq!(fsm.on_tick(62_000), Vec::<AcpAction>::new());

        // 5. Turn completes at t=10_000; idle tick at t=15_000 pauses sandbox while keeping stdio open.
        let prompt_1_done = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "result": { "stopReason": "end_turn" }
        })
        .to_string();
        let _ = fsm.on_sandbox_line(&prompt_1_done, 10_000);
        assert_eq!(fsm.in_flight_prompt_count(), 0);
        assert_eq!(fsm.on_tick(14_999), Vec::<AcpAction>::new());

        let pause_actions = fsm.on_tick(15_000);
        assert_eq!(fsm.state(), AcpSessionState::IdlePaused);
        assert!(pause_actions.contains(&AcpAction::PauseSandbox));
        assert!(pause_actions.contains(&AcpAction::CloseTransport));

        // 6. User sends next session/prompt (id=4) -> triggers wake/reconnect + replay initialize + session/load!
        let prompt_2 = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/prompt",
            "params": { "sessionId": "sess-42", "prompt": [{"type": "text", "text": "next"}] }
        })
        .to_string();
        assert_eq!(
            fsm.on_client_line(&prompt_2, 20_000),
            vec![AcpAction::EnsureSandboxConnected]
        );
        assert_eq!(fsm.state(), AcpSessionState::Connecting);

        let reconn = fsm.on_transport_connected();
        assert_eq!(fsm.state(), AcpSessionState::ReplayingInit);
        let init_replay_id = reconn
            .iter()
            .find_map(|a| match a {
                AcpAction::SendToSandbox(s) => {
                    let v: Value = serde_json::from_str(s).ok()?;
                    assert_eq!(v["method"], "initialize");
                    v["id"].as_str().map(str::to_owned)
                }
                _ => None,
            })
            .expect("replay init sent");

        // Sandbox replies to synthetic initialize -> FSM sends synthetic session/load("sess-42")
        // and does NOT leak synthetic replies to the local client.
        let init_reply = json!({
            "jsonrpc": "2.0",
            "id": init_replay_id,
            "result": { "protocolVersion": 1 }
        })
        .to_string();
        let load_actions = fsm.on_sandbox_line(&init_reply, 20_100);
        assert_eq!(fsm.state(), AcpSessionState::ReplayingLoad);
        assert!(
            !load_actions
                .iter()
                .any(|a| matches!(a, AcpAction::SendToClient(_)))
        );
        let load_replay_id = load_actions
            .iter()
            .find_map(|a| match a {
                AcpAction::SendToSandbox(s) => {
                    let v: Value = serde_json::from_str(s).ok()?;
                    assert_eq!(v["method"], "session/load");
                    assert_eq!(v["params"]["sessionId"], "sess-42");
                    assert_eq!(v["params"]["cwd"], "/workspace");
                    v["id"].as_str().map(str::to_owned)
                }
                _ => None,
            })
            .expect("replay session/load sent");

        // Sandbox replies to synthetic session/load -> FSM enters Active and flushes queued prompt_2!
        let load_reply = json!({
            "jsonrpc": "2.0",
            "id": load_replay_id,
            "result": {}
        })
        .to_string();
        let flushed = fsm.on_sandbox_line(&load_reply, 20_200);
        assert_eq!(fsm.state(), AcpSessionState::Active);
        assert_eq!(flushed.len(), 1);
        match &flushed[0] {
            AcpAction::SendToSandbox(s) => {
                let v: Value = serde_json::from_str(s).expect("json");
                assert_eq!(v["id"], 4);
                assert_eq!(v["method"], "session/prompt");
            }
            other => panic!("expected queued prompt flush, got {other:?}"),
        }
    }

    #[test]
    fn mid_turn_disconnect_synthesizes_jsonrpc_error_instead_of_hanging_client() {
        let mut fsm = AcpSessionFsm::new(AcpPathMapper::new("/local", "/workspace"), None);
        let _ = fsm.on_client_line(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
            100,
        );
        let _ = fsm.on_transport_connected();
        let _ = fsm.on_client_line(
            &json!({"jsonrpc":"2.0","id":"turn-99","method":"session/prompt","params":{}})
                .to_string(),
            200,
        );
        let actions = fsm.on_transport_closed("eof");
        assert_eq!(fsm.in_flight_prompt_count(), 0);
        assert_eq!(fsm.state(), AcpSessionState::IdlePaused);
        let err_msg = actions
            .iter()
            .find_map(|a| match a {
                AcpAction::SendToClient(s) => Some(s.clone()),
                _ => None,
            })
            .expect("error response sent to client");
        let v: Value = serde_json::from_str(&err_msg).expect("json");
        assert_eq!(v["id"], "turn-99");
        assert_eq!(v["error"]["code"], -32000);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn initialize_isolates_client_fs_and_terminal_by_default_including_replay() {
        let mut fsm = AcpSessionFsm::new(
            AcpPathMapper::new("/Users/alice/repo", "/workspace"),
            Some(5_000),
        );
        let init_line = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": 1,
                "clientCapabilities": {
                    "fs": {
                        "readTextFile": true,
                        "writeTextFile": true,
                        "customFsFlag": true
                    },
                    "terminal": true,
                    "customCap": "keep"
                }
            }
        })
        .to_string();

        assert_eq!(
            fsm.on_client_line(&init_line, 100),
            vec![AcpAction::EnsureSandboxConnected]
        );
        let connected = fsm.on_transport_connected();
        let sent_init = connected
            .iter()
            .find_map(|a| match a {
                AcpAction::SendToSandbox(line) => serde_json::from_str::<Value>(line).ok(),
                _ => None,
            })
            .expect("sanitized initialize sent");
        assert_eq!(
            sent_init["params"]["clientCapabilities"]["fs"]["readTextFile"],
            false
        );
        assert_eq!(
            sent_init["params"]["clientCapabilities"]["fs"]["writeTextFile"],
            false
        );
        assert_eq!(
            sent_init["params"]["clientCapabilities"]["fs"]["customFsFlag"],
            true
        );
        assert_eq!(sent_init["params"]["clientCapabilities"]["terminal"], false);
        assert_eq!(
            sent_init["params"]["clientCapabilities"]["customCap"],
            "keep"
        );

        // `session/request_permission` from agent -> client must still pass through untouched
        // (with guest paths translated back to local paths).
        let perm_req = json!({
            "jsonrpc": "2.0",
            "id": "perm-1",
            "method": "session/request_permission",
            "params": {
                "sessionId": "sess-1",
                "toolCall": {
                    "title": "Run tests",
                    "locations": [{ "path": "/workspace/src/lib.rs" }]
                }
            }
        })
        .to_string();
        let to_client = fsm.on_sandbox_line(&perm_req, 200);
        let forwarded = to_client
            .iter()
            .find_map(|a| match a {
                AcpAction::SendToClient(line) => serde_json::from_str::<Value>(line).ok(),
                _ => None,
            })
            .expect("permission request forwarded to client");
        assert_eq!(forwarded["method"], "session/request_permission");
        assert_eq!(
            forwarded["params"]["toolCall"]["locations"][0]["path"],
            "/Users/alice/repo/src/lib.rs"
        );

        // Trigger disconnect/reconnect replay and confirm replayed initialize stays isolated.
        let _ = fsm.on_transport_closed("idle");
        let _ = fsm.on_client_line(
            &json!({"jsonrpc":"2.0","id":2,"method":"session/prompt","params":{}}).to_string(),
            6_000,
        );
        let replayed = fsm.on_transport_connected();
        let replay_init = replayed
            .iter()
            .find_map(|a| match a {
                AcpAction::SendToSandbox(line) => serde_json::from_str::<Value>(line).ok(),
                _ => None,
            })
            .expect("replayed initialize sent");
        assert_eq!(replay_init["method"], "initialize");
        assert_eq!(
            replay_init["params"]["clientCapabilities"]["fs"]["readTextFile"],
            false
        );
        assert_eq!(
            replay_init["params"]["clientCapabilities"]["fs"]["writeTextFile"],
            false
        );
        assert_eq!(
            replay_init["params"]["clientCapabilities"]["terminal"],
            false
        );
    }

    #[test]
    fn initialize_preserves_client_fs_and_terminal_when_delegate_local_fs_enabled() {
        let mut fsm =
            AcpSessionFsm::new(AcpPathMapper::new("/Users/alice/repo", "/workspace"), None)
                .with_delegate_local_fs(true);
        let init_line = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": 1,
                "clientCapabilities": {
                    "fs": { "readTextFile": true, "writeTextFile": true },
                    "terminal": true
                }
            }
        })
        .to_string();

        let _ = fsm.on_client_line(&init_line, 100);
        let connected = fsm.on_transport_connected();
        let sent_init = connected
            .iter()
            .find_map(|a| match a {
                AcpAction::SendToSandbox(line) => serde_json::from_str::<Value>(line).ok(),
                _ => None,
            })
            .expect("delegated initialize sent");
        assert_eq!(
            sent_init["params"]["clientCapabilities"]["fs"]["readTextFile"],
            true
        );
        assert_eq!(
            sent_init["params"]["clientCapabilities"]["fs"]["writeTextFile"],
            true
        );
        assert_eq!(sent_init["params"]["clientCapabilities"]["terminal"], true);
    }
}
