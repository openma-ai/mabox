//! Bidirectional GitHub Shadow Companion client, HMAC-SHA256 webhook
//! verification, webhook event parser, and signed PR evidence comment renderer
//! (RFC-0003 Phase 1).

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::time::Duration;

use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::domain::ExecutionAttestation;
use crate::mabox_api::BoxFuture;

/// Error returned by GitHub API or webhook verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitHubError {
    pub status: Option<u16>,
    pub message: String,
}

impl GitHubError {
    #[must_use]
    pub fn new(status: Option<u16>, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl fmt::Display for GitHubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(code) => write!(f, "GitHub API ({code}): {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for GitHubError {}

/// Basic repository metadata fetched from GitHub.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitHubRepoInfo {
    pub owner: String,
    pub repo: String,
    pub default_branch: String,
    pub head_sha: String,
}

/// GitHub Issue payload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitHubIssue {
    pub number: u64,
    pub title: String,
    pub body: String,
    pub author: String,
}

/// Open GitHub Pull Request metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitHubPullRequest {
    pub number: u64,
    pub title: String,
    pub head_sha: String,
    pub base_sha: String,
    pub head_ref: String,
    pub base_ref: String,
}

/// Receipt returned when posting an evidence comment onto a GitHub PR.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitHubCommentReceipt {
    pub comment_id: u64,
    pub url: String,
}

/// GitHub commit status writeback payload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CommitStatusPayload {
    pub state: String,
    pub context: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
}

/// GitHub REST API client trait (mockable for deterministic E2E tests).
pub trait GitHubApiClient: Send + Sync {
    fn fetch_repo_info(
        &self,
        owner: &str,
        repo: &str,
    ) -> BoxFuture<'_, Result<GitHubRepoInfo, GitHubError>>;

    fn fetch_repo_files(
        &self,
        owner: &str,
        repo: &str,
        git_ref: &str,
        paths: &[String],
    ) -> BoxFuture<'_, Result<BTreeMap<String, String>, GitHubError>>;

    fn fetch_issue(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
    ) -> BoxFuture<'_, Result<GitHubIssue, GitHubError>>;

    fn list_open_pull_requests(
        &self,
        owner: &str,
        repo: &str,
    ) -> BoxFuture<'_, Result<Vec<GitHubPullRequest>, GitHubError>>;

    fn post_pr_comment(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        body: &str,
    ) -> BoxFuture<'_, Result<GitHubCommentReceipt, GitHubError>>;

    fn set_commit_status(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        status: CommitStatusPayload,
    ) -> BoxFuture<'_, Result<(), GitHubError>>;
}

/// Real GitHub REST API v3 client using `reqwest`.
#[derive(Clone, Debug)]
pub struct HttpGitHubApiClient {
    api_base: String,
    token: Option<String>,
    http: reqwest::Client,
}

impl HttpGitHubApiClient {
    /// Constructs a new GitHub API client (`api_base` defaults to `https://api.github.com`).
    ///
    /// # Errors
    ///
    /// Returns [`GitHubError`] if `reqwest` client construction fails.
    pub fn new(api_base: impl Into<String>, token: Option<String>) -> Result<Self, GitHubError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| GitHubError::new(None, format!("reqwest init failed: {e}")))?;
        Ok(Self {
            api_base: api_base.into().trim_end_matches('/').to_owned(),
            token: token.filter(|t| !t.trim().is_empty()),
            http,
        })
    }

    async fn request_bytes(
        &self,
        method: reqwest::Method,
        path: &str,
        accept: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), GitHubError> {
        let url = format!("{}{path}", self.api_base);
        let mut req = self
            .http
            .request(method, &url)
            .header("user-agent", "mabox-git-server/0.1")
            .header("accept", accept)
            .header("x-github-api-version", "2022-11-28");
        if let Some(tok) = &self.token {
            req = req.header("authorization", format!("Bearer {tok}"));
        }
        if let Some(payload) = body {
            req = req.header("content-type", "application/json").body(payload);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| GitHubError::new(None, format!("GitHub request {url} failed: {e}")))?;
        let status = resp.status().as_u16();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| GitHubError::new(Some(status), format!("read body {url}: {e}")))?;
        Ok((status, bytes.to_vec()))
    }
}

impl GitHubApiClient for HttpGitHubApiClient {
    fn fetch_repo_info(
        &self,
        owner: &str,
        repo: &str,
    ) -> BoxFuture<'_, Result<GitHubRepoInfo, GitHubError>> {
        let o = owner.to_owned();
        let r = repo.to_owned();
        Box::pin(async move {
            let (status, bytes) = self
                .request_bytes(
                    reqwest::Method::GET,
                    &format!("/repos/{o}/{r}"),
                    "application/vnd.github+json",
                    None,
                )
                .await?;
            if !(200..300).contains(&status) {
                return Err(GitHubError::new(
                    Some(status),
                    String::from_utf8_lossy(&bytes).into_owned(),
                ));
            }
            let val: Value = serde_json::from_slice(&bytes)
                .map_err(|e| GitHubError::new(Some(status), e.to_string()))?;
            let default_branch = val["default_branch"].as_str().unwrap_or("main").to_owned();
            let (b_status, b_bytes) = self
                .request_bytes(
                    reqwest::Method::GET,
                    &format!("/repos/{o}/{r}/commits/{default_branch}"),
                    "application/vnd.github+json",
                    None,
                )
                .await?;
            let head_sha = if (200..300).contains(&b_status) {
                serde_json::from_slice::<Value>(&b_bytes)
                    .ok()
                    .and_then(|v| v["sha"].as_str().map(str::to_owned))
                    .unwrap_or_else(|| "0000000000000000000000000000000000000000".to_owned())
            } else {
                "0000000000000000000000000000000000000000".to_owned()
            };
            Ok(GitHubRepoInfo {
                owner: o,
                repo: r,
                default_branch,
                head_sha,
            })
        })
    }

    fn fetch_repo_files(
        &self,
        owner: &str,
        repo: &str,
        git_ref: &str,
        paths: &[String],
    ) -> BoxFuture<'_, Result<BTreeMap<String, String>, GitHubError>> {
        let o = owner.to_owned();
        let r = repo.to_owned();
        let gref = git_ref.to_owned();
        let wanted = paths.to_vec();
        Box::pin(async move {
            let mut out = BTreeMap::new();
            for rel in wanted {
                let (status, bytes) = self
                    .request_bytes(
                        reqwest::Method::GET,
                        &format!("/repos/{o}/{r}/contents/{rel}?ref={gref}"),
                        "application/vnd.github.raw+json",
                        None,
                    )
                    .await?;
                if status == 404 {
                    continue;
                }
                if (200..300).contains(&status)
                    && let Ok(text) = String::from_utf8(bytes)
                {
                    out.insert(rel, text);
                }
            }
            Ok(out)
        })
    }

    fn fetch_issue(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
    ) -> BoxFuture<'_, Result<GitHubIssue, GitHubError>> {
        let o = owner.to_owned();
        let r = repo.to_owned();
        Box::pin(async move {
            let (status, bytes) = self
                .request_bytes(
                    reqwest::Method::GET,
                    &format!("/repos/{o}/{r}/issues/{issue_number}"),
                    "application/vnd.github+json",
                    None,
                )
                .await?;
            if !(200..300).contains(&status) {
                return Err(GitHubError::new(
                    Some(status),
                    String::from_utf8_lossy(&bytes).into_owned(),
                ));
            }
            let val: Value = serde_json::from_slice(&bytes)
                .map_err(|e| GitHubError::new(Some(status), e.to_string()))?;
            Ok(GitHubIssue {
                number: issue_number,
                title: val["title"].as_str().unwrap_or_default().to_owned(),
                body: val["body"].as_str().unwrap_or_default().to_owned(),
                author: val
                    .pointer("/user/login")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned(),
            })
        })
    }

    fn list_open_pull_requests(
        &self,
        owner: &str,
        repo: &str,
    ) -> BoxFuture<'_, Result<Vec<GitHubPullRequest>, GitHubError>> {
        let o = owner.to_owned();
        let r = repo.to_owned();
        Box::pin(async move {
            let (status, bytes) = self
                .request_bytes(
                    reqwest::Method::GET,
                    &format!("/repos/{o}/{r}/pulls?state=open&per_page=50"),
                    "application/vnd.github+json",
                    None,
                )
                .await?;
            if !(200..300).contains(&status) {
                return Err(GitHubError::new(
                    Some(status),
                    String::from_utf8_lossy(&bytes).into_owned(),
                ));
            }
            let arr: Vec<Value> = serde_json::from_slice(&bytes)
                .map_err(|e| GitHubError::new(Some(status), e.to_string()))?;
            let mut out = Vec::new();
            for item in arr {
                out.push(GitHubPullRequest {
                    number: item["number"].as_u64().unwrap_or(0),
                    title: item["title"].as_str().unwrap_or_default().to_owned(),
                    head_sha: item
                        .pointer("/head/sha")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    base_sha: item
                        .pointer("/base/sha")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    head_ref: item
                        .pointer("/head/ref")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    base_ref: item
                        .pointer("/base/ref")
                        .and_then(Value::as_str)
                        .unwrap_or("main")
                        .to_owned(),
                });
            }
            Ok(out)
        })
    }

    fn post_pr_comment(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        body: &str,
    ) -> BoxFuture<'_, Result<GitHubCommentReceipt, GitHubError>> {
        let o = owner.to_owned();
        let r = repo.to_owned();
        let payload = serde_json::to_vec(&json!({ "body": body })).unwrap_or_default();
        Box::pin(async move {
            let (status, bytes) = self
                .request_bytes(
                    reqwest::Method::POST,
                    &format!("/repos/{o}/{r}/issues/{pr_number}/comments"),
                    "application/vnd.github+json",
                    Some(payload),
                )
                .await?;
            if !(200..300).contains(&status) {
                return Err(GitHubError::new(
                    Some(status),
                    String::from_utf8_lossy(&bytes).into_owned(),
                ));
            }
            let val: Value = serde_json::from_slice(&bytes)
                .map_err(|e| GitHubError::new(Some(status), e.to_string()))?;
            Ok(GitHubCommentReceipt {
                comment_id: val["id"].as_u64().unwrap_or(0),
                url: val["html_url"].as_str().unwrap_or_default().to_owned(),
            })
        })
    }

    fn set_commit_status(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        status_payload: CommitStatusPayload,
    ) -> BoxFuture<'_, Result<(), GitHubError>> {
        let o = owner.to_owned();
        let r = repo.to_owned();
        let commit = sha.to_owned();
        let body = serde_json::to_vec(&status_payload).unwrap_or_default();
        Box::pin(async move {
            let (status, bytes) = self
                .request_bytes(
                    reqwest::Method::POST,
                    &format!("/repos/{o}/{r}/statuses/{commit}"),
                    "application/vnd.github+json",
                    Some(body),
                )
                .await?;
            if !(200..300).contains(&status) {
                return Err(GitHubError::new(
                    Some(status),
                    String::from_utf8_lossy(&bytes).into_owned(),
                ));
            }
            Ok(())
        })
    }
}

/// Verifies a GitHub `X-Hub-Signature-256: sha256=<hex>` HMAC signature in
/// constant time (`ring::hmac::verify`), failing closed on missing or invalid signatures.
///
/// # Errors
///
/// Returns [`GitHubError`] if the header is missing, malformed, or does not verify.
pub fn verify_github_webhook_signature(
    secret: &str,
    raw_body: &[u8],
    signature_header: Option<&str>,
) -> Result<(), GitHubError> {
    let header = signature_header
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| {
            GitHubError::new(
                Some(401),
                "missing X-Hub-Signature-256 webhook signature header",
            )
        })?;
    let hex_sig = header.strip_prefix("sha256=").ok_or_else(|| {
        GitHubError::new(Some(401), "malformed X-Hub-Signature-256 header prefix")
    })?;
    let sig_bytes = decode_hex(hex_sig)
        .ok_or_else(|| GitHubError::new(Some(401), "non-hex X-Hub-Signature-256 signature"))?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, raw_body, &sig_bytes)
        .map_err(|_| GitHubError::new(Some(401), "invalid X-Hub-Signature-256 webhook signature"))
}

/// Computes `sha256=<hex>` header value for testing or outbound signing.
#[must_use]
pub fn compute_github_webhook_signature(secret: &str, raw_body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, raw_body);
    let mut out = String::from("sha256=");
    for b in tag.as_ref() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let bytes = raw.as_bytes();
    let (chunks, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for pair in chunks {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parsed incoming GitHub webhook event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GitHubWebhookEvent {
    Push {
        repo_id: String,
        branch: String,
        before_sha: Option<String>,
        after_sha: String,
    },
    PullRequest {
        repo_id: String,
        action: String,
        pr_number: u64,
        title: String,
        head_sha: String,
        base_sha: String,
        head_ref: String,
        base_ref: String,
    },
    IssueCommentRun {
        repo_id: String,
        issue_number: u64,
        commenter: String,
        harnesses: Vec<String>,
        verify: bool,
    },
    Ignored {
        reason: String,
    },
}

/// Pure Sans-I/O parser for GitHub webhook events (`push`, `pull_request`, `issue_comment`).
///
/// # Errors
///
/// Returns [`GitHubError`] if the JSON body is malformed or missing required fields.
#[allow(clippy::too_many_lines)]
pub fn parse_github_webhook(
    event_name: &str,
    raw_body: &[u8],
) -> Result<GitHubWebhookEvent, GitHubError> {
    let val: Value = serde_json::from_slice(raw_body)
        .map_err(|e| GitHubError::new(Some(400), format!("invalid webhook JSON: {e}")))?;
    let repo_id = val
        .pointer("/repository/full_name")
        .and_then(Value::as_str)
        .ok_or_else(|| GitHubError::new(Some(400), "webhook missing repository.full_name"))?
        .to_owned();

    match event_name {
        "push" => {
            let git_ref = val["ref"].as_str().unwrap_or_default();
            let Some(branch) = git_ref.strip_prefix("refs/heads/") else {
                return Ok(GitHubWebhookEvent::Ignored {
                    reason: format!("non-branch ref {git_ref:?}"),
                });
            };
            let after_sha = val["after"].as_str().unwrap_or_default().to_owned();
            if after_sha.is_empty() || after_sha.chars().all(|c| c == '0') {
                return Ok(GitHubWebhookEvent::Ignored {
                    reason: "branch deletion push".to_owned(),
                });
            }
            let before_sha = val["before"]
                .as_str()
                .filter(|s| !s.is_empty() && !s.chars().all(|c| c == '0'))
                .map(str::to_owned);
            Ok(GitHubWebhookEvent::Push {
                repo_id,
                branch: branch.to_owned(),
                before_sha,
                after_sha,
            })
        }
        "pull_request" => {
            let action = val["action"].as_str().unwrap_or_default().to_owned();
            if !matches!(action.as_str(), "opened" | "synchronize" | "reopened") {
                return Ok(GitHubWebhookEvent::Ignored {
                    reason: format!("pull_request action {action:?} ignored"),
                });
            }
            let pr = &val["pull_request"];
            let pr_number = val["number"]
                .as_u64()
                .or_else(|| pr["number"].as_u64())
                .ok_or_else(|| GitHubError::new(Some(400), "pull_request missing number"))?;
            Ok(GitHubWebhookEvent::PullRequest {
                repo_id,
                action,
                pr_number,
                title: pr["title"].as_str().unwrap_or_default().to_owned(),
                head_sha: pr
                    .pointer("/head/sha")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                base_sha: pr
                    .pointer("/base/sha")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                head_ref: pr
                    .pointer("/head/ref")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                base_ref: pr
                    .pointer("/base/ref")
                    .and_then(Value::as_str)
                    .unwrap_or("main")
                    .to_owned(),
            })
        }
        "issue_comment" => {
            let action = val["action"].as_str().unwrap_or_default();
            if action != "created" {
                return Ok(GitHubWebhookEvent::Ignored {
                    reason: format!("issue_comment action {action:?} ignored"),
                });
            }
            let body = val
                .pointer("/comment/body")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let Some((harnesses, verify)) = parse_slash_mabox_run_command(body) else {
                return Ok(GitHubWebhookEvent::Ignored {
                    reason: "comment does not contain /mabox run trigger".to_owned(),
                });
            };
            let issue_number = val
                .pointer("/issue/number")
                .and_then(Value::as_u64)
                .ok_or_else(|| GitHubError::new(Some(400), "issue_comment missing issue.number"))?;
            let commenter = val
                .pointer("/comment/user/login")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            Ok(GitHubWebhookEvent::IssueCommentRun {
                repo_id,
                issue_number,
                commenter,
                harnesses,
                verify,
            })
        }
        other => Ok(GitHubWebhookEvent::Ignored {
            reason: format!("unsupported webhook event {other:?}"),
        }),
    }
}

fn parse_slash_mabox_run_command(body: &str) -> Option<(Vec<String>, bool)> {
    for line in body.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("/mabox run") else {
            continue;
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let mut harnesses = Vec::new();
        let mut verify = true;
        let mut i = 0;
        while i < tokens.len() {
            match tokens[i] {
                "--harnesses" => {
                    if let Some(val) = tokens.get(i + 1) {
                        for h in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            harnesses.push(h.to_owned());
                        }
                        i += 2;
                        continue;
                    }
                }
                "--no-verify" => {
                    verify = false;
                }
                "--verify" => {
                    verify = true;
                }
                _ => {}
            }
            i += 1;
        }
        if harnesses.is_empty() {
            harnesses = vec![
                "codex".to_owned(),
                "claude-code".to_owned(),
                "openma".to_owned(),
            ];
        }
        return Some((harnesses, verify));
    }
    None
}

/// Deterministic structured evidence card posted to GitHub PRs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrEvidenceCard {
    pub schema_version: u32,
    pub change_id: String,
    pub repo_id: String,
    pub pr_number: u64,
    pub commit_sha: String,
    pub base_template_id: String,
    pub verified: bool,
    pub verifier_exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_isolation_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_cas_ref: Option<String>,
    pub training_opt_in: bool,
    #[serde(default)]
    pub observed_egress_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<ExecutionAttestation>,
}

/// Renders a deterministic Markdown + machine-readable JSON evidence card for a GitHub PR.
#[must_use]
pub fn render_pr_evidence_comment(card: &PrEvidenceCard) -> String {
    let status_badge = if card.verified { "VERIFIED" } else { "FAILED" };
    let egress_display = if card.observed_egress_hosts.is_empty() {
        "none (airgapped)".to_owned()
    } else {
        card.observed_egress_hosts.join(", ")
    };
    let preview_display = card.preview_url.as_deref().map_or_else(
        || "_none_".to_owned(),
        |u| format!("{u} (Scale-to-Zero `min_replicas=0`)"),
    );
    let checkpoint_display = card.checkpoint_id.as_deref().map_or_else(
        || "_none_".to_owned(),
        |cp| format!("`{cp}` (`mabox fork --checkpoint {cp}`)"),
    );
    let attestation_display = card.attestation.as_ref().map_or_else(
        || "_unsigned_".to_owned(),
        |att| {
            let short_sig = &att.signature_hex[..att.signature_hex.len().min(16)];
            format!(
                "`{}` (`{}`, key `{}`)",
                short_sig, att.algorithm, att.key_id
            )
        },
    );
    let trace_display = card.trace_cas_ref.as_deref().unwrap_or("_none_");
    let json_payload = serde_json::to_string_pretty(card).unwrap_or_else(|_| "{}".to_owned());

    format!(
        "<!-- mabox-git-evidence:v1 -->\n\
         ### mabox git Verification Evidence ({status_badge})\n\n\
         | Field | Value |\n\
         | :--- | :--- |\n\
         | **Change ID** | `{change_id}` |\n\
         | **Commit** | `{commit_sha}` |\n\
         | **Golden Snapshot** | `{base_template_id}` |\n\
         | **Verifier Exit Code** | `{exit_code}` |\n\
         | **Signed Attestation** | {attestation_display} |\n\
         | **Observed Egress Hosts** | `{egress_display}` |\n\
         | **Live Preview** | {preview_display} |\n\
         | **Forkable Checkpoint** | {checkpoint_display} |\n\
         | **Human ACP Takeover** | `mabox git attach mr/{pr_number}` |\n\
         | **Sidecar Trace CAS** | `{trace_display}` (`training_opt_in={training_opt_in}`) |\n\n\
         <details>\n\
         <summary>Machine-readable signed evidence JSON</summary>\n\n\
         ```json\n\
         {json_payload}\n\
         ```\n\
         </details>\n",
        change_id = card.change_id,
        commit_sha = card.commit_sha,
        base_template_id = card.base_template_id,
        exit_code = card.verifier_exit_code,
        pr_number = card.pr_number,
        training_opt_in = card.training_opt_in,
    )
}
