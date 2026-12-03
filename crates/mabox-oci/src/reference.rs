//! OCI image reference parser with Docker Hub canonicalization and local
//! `oci-layout://` directory support.

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::OciError;

const DOCKER_HUB_REGISTRY: &str = "registry-1.docker.io";

/// Reference selector for an OCI manifest: mutable tag or immutable SHA-256 digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OciReferenceKind {
    Tag(String),
    Digest(String),
}

impl OciReferenceKind {
    /// Returns the raw reference string for Distribution v2 `/manifests/{ref}` paths.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Tag(tag) => tag.as_str(),
            Self::Digest(digest) => digest.as_str(),
        }
    }
}

/// Parsed OCI registry image reference.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OciImageRef {
    pub registry: String,
    pub repository: String,
    pub reference: OciReferenceKind,
    /// Explicitly requested HTTP scheme override (`http` or `https`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme_override: Option<String>,
}

/// Parsed OCI image source: either a remote registry reference or a local OCI
/// Image Layout directory (`oci-layout:///path/to/dir`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OciSource {
    Registry(OciImageRef),
    LocalLayout {
        path: PathBuf,
        selector: Option<String>,
    },
}

impl OciSource {
    /// Parses a remote OCI reference or `oci-layout://` local layout path.
    ///
    /// # Errors
    ///
    /// Returns [`OciError::InvalidReference`] when the input is malformed.
    pub fn parse(raw: &str) -> Result<Self, OciError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(OciError::InvalidReference(
                "empty image reference".to_owned(),
            ));
        }
        if let Some(rest) = trimmed.strip_prefix("oci-layout://") {
            let (path_part, selector) = match rest.split_once('#') {
                Some((p, sel)) if !sel.trim().is_empty() => (p, Some(sel.trim().to_owned())),
                _ => (rest, None),
            };
            if path_part.trim().is_empty() {
                return Err(OciError::InvalidReference(
                    "oci-layout:// requires a directory path".to_owned(),
                ));
            }
            return Ok(Self::LocalLayout {
                path: PathBuf::from(path_part),
                selector,
            });
        }
        Ok(Self::Registry(OciImageRef::parse(trimmed)?))
    }
}

impl OciImageRef {
    /// Parses a Docker / OCI image reference and normalizes Docker Hub defaults.
    ///
    /// Examples:
    /// - `python:3.12-slim` -> `registry-1.docker.io/library/python:3.12-slim`
    /// - `ubuntu` -> `registry-1.docker.io/library/ubuntu:latest`
    /// - `myorg/app:v2` -> `registry-1.docker.io/myorg/app:v2`
    /// - `ghcr.io/org/app@sha256:...` -> `ghcr.io/org/app@sha256:...`
    /// - `oci://localhost:5000/test/img:1` -> `localhost:5000/test/img:1`
    ///
    /// # Errors
    ///
    /// Returns [`OciError::InvalidReference`] on invalid syntax or disallowed characters.
    pub fn parse(raw: &str) -> Result<Self, OciError> {
        let mut s = raw.trim();
        if s.is_empty() {
            return Err(OciError::InvalidReference(
                "image reference cannot be empty".to_owned(),
            ));
        }
        if s.bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(OciError::InvalidReference(format!(
                "image reference contains whitespace or control chars: {raw:?}"
            )));
        }

        let mut scheme_override = None;
        if let Some(stripped) = s.strip_prefix("oci://") {
            s = stripped;
        } else if let Some(stripped) = s.strip_prefix("docker://") {
            s = stripped;
        } else if let Some(stripped) = s.strip_prefix("http://") {
            scheme_override = Some("http".to_owned());
            s = stripped;
        } else if let Some(stripped) = s.strip_prefix("https://") {
            scheme_override = Some("https".to_owned());
            s = stripped;
        }

        if s.starts_with('/') {
            return Err(OciError::InvalidReference(format!(
                "filesystem path {raw:?} is not an OCI registry reference"
            )));
        }

        // Split optional `@sha256:...` digest first (may also follow a tag, e.g. `img:tag@sha256:...`).
        let (before_digest, digest_opt) = match s.split_once('@') {
            Some((left, right)) => {
                validate_digest_ref(right)?;
                (left, Some(right.to_ascii_lowercase()))
            }
            None => (s, None),
        };

        // Split optional `:tag` ONLY after the last `/` so registry `:port` is preserved.
        let last_slash = before_digest.rfind('/');
        let tag_split_pos = before_digest
            .rfind(':')
            .filter(|&colon| last_slash.is_none_or(|slash| colon > slash));
        let (name_part, tag_opt) = match tag_split_pos {
            Some(pos) => {
                let tag = &before_digest[pos + 1..];
                validate_tag(tag)?;
                (&before_digest[..pos], Some(tag.to_owned()))
            }
            None => (before_digest, None),
        };

        if name_part.is_empty() {
            return Err(OciError::InvalidReference(format!(
                "missing repository name in {raw:?}"
            )));
        }

        let (registry, repository) = split_registry_and_repo(name_part)?;
        validate_registry(&registry)?;
        validate_repository(&repository)?;

        let reference = if let Some(digest) = digest_opt {
            OciReferenceKind::Digest(digest)
        } else if let Some(tag) = tag_opt {
            OciReferenceKind::Tag(tag)
        } else {
            OciReferenceKind::Tag("latest".to_owned())
        };

        Ok(Self {
            registry,
            repository,
            reference,
            scheme_override,
        })
    }

    /// Returns the URL scheme (`http` for loopback hosts or explicit override,
    /// otherwise `https`).
    #[must_use]
    pub fn scheme(&self) -> &str {
        if let Some(scheme) = &self.scheme_override {
            return scheme.as_str();
        }
        let host = self
            .registry
            .split(':')
            .next()
            .unwrap_or(self.registry.as_str());
        if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]" {
            "http"
        } else {
            "https"
        }
    }

    /// Returns the canonical `registry/repository:tag` or `@digest` string.
    #[must_use]
    pub fn canonical_ref(&self) -> String {
        match &self.reference {
            OciReferenceKind::Tag(tag) => format!("{}/{}:{tag}", self.registry, self.repository),
            OciReferenceKind::Digest(digest) => {
                format!("{}/{}@{digest}", self.registry, self.repository)
            }
        }
    }
}

impl fmt::Display for OciImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical_ref())
    }
}

fn split_registry_and_repo(name: &str) -> Result<(String, String), OciError> {
    if let Some((first, rest)) = name.split_once('/') {
        let is_registry = first == "localhost" || first.contains('.') || first.contains(':');
        if is_registry {
            if rest.is_empty() {
                return Err(OciError::InvalidReference(format!(
                    "missing repository after registry {first:?}"
                )));
            }
            let normalized_reg = normalize_docker_hub_host(first);
            let normalized_repo = if normalized_reg == DOCKER_HUB_REGISTRY && !rest.contains('/') {
                format!("library/{rest}")
            } else {
                rest.to_owned()
            };
            return Ok((normalized_reg, normalized_repo));
        }
        return Ok((DOCKER_HUB_REGISTRY.to_owned(), name.to_owned()));
    }
    Ok((DOCKER_HUB_REGISTRY.to_owned(), format!("library/{name}")))
}

fn normalize_docker_hub_host(host: &str) -> String {
    match host.to_ascii_lowercase().as_str() {
        "docker.io" | "index.docker.io" | "registry-1.docker.io" => DOCKER_HUB_REGISTRY.to_owned(),
        _ => host.to_owned(),
    }
}

fn validate_registry(registry: &str) -> Result<(), OciError> {
    if registry.is_empty()
        || registry.contains('/')
        || registry.contains("..")
        || registry.contains('@')
    {
        return Err(OciError::InvalidReference(format!(
            "invalid registry host: {registry:?}"
        )));
    }
    Ok(())
}

fn validate_repository(repo: &str) -> Result<(), OciError> {
    if repo.is_empty() || repo.starts_with('/') || repo.ends_with('/') || repo.contains("//") {
        return Err(OciError::InvalidReference(format!(
            "invalid repository path: {repo:?}"
        )));
    }
    for segment in repo.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
        {
            return Err(OciError::InvalidReference(format!(
                "invalid repository segment {segment:?} in {repo:?}"
            )));
        }
    }
    Ok(())
}

fn validate_tag(tag: &str) -> Result<(), OciError> {
    if tag.is_empty()
        || tag.len() > 128
        || tag.starts_with('.')
        || tag.starts_with('-')
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(OciError::InvalidReference(format!(
            "invalid OCI tag: {tag:?}"
        )));
    }
    Ok(())
}

fn validate_digest_ref(digest: &str) -> Result<(), OciError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(OciError::InvalidReference(format!(
            "unsupported OCI digest algorithm (expected sha256:<64 hex>): {digest:?}"
        )));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(OciError::InvalidReference(format!(
            "invalid sha256 digest: {digest:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_docker_hub_and_custom_refs() {
        let py = OciImageRef::parse("python:3.12-slim").expect("parse python");
        assert_eq!(py.registry, "registry-1.docker.io");
        assert_eq!(py.repository, "library/python");
        assert_eq!(py.reference, OciReferenceKind::Tag("3.12-slim".to_owned()));
        assert_eq!(py.scheme(), "https");

        let bare = OciImageRef::parse("ubuntu").expect("parse bare");
        assert_eq!(
            bare.canonical_ref(),
            "registry-1.docker.io/library/ubuntu:latest"
        );

        let user_repo = OciImageRef::parse("openma/agent:v1").expect("parse user repo");
        assert_eq!(user_repo.registry, "registry-1.docker.io");
        assert_eq!(user_repo.repository, "openma/agent");

        let ghcr = OciImageRef::parse("ghcr.io/openma-ai/mabox:main").expect("parse ghcr");
        assert_eq!(ghcr.registry, "ghcr.io");
        assert_eq!(ghcr.repository, "openma-ai/mabox");

        let local = OciImageRef::parse("localhost:5000/team/img:dev").expect("parse local");
        assert_eq!(local.registry, "localhost:5000");
        assert_eq!(local.repository, "team/img");
        assert_eq!(local.scheme(), "http");

        let digest_hex = "a".repeat(64);
        let pinned = OciImageRef::parse(&format!("ghcr.io/org/app:v1@sha256:{digest_hex}"))
            .expect("parse pinned");
        assert_eq!(
            pinned.reference,
            OciReferenceKind::Digest(format!("sha256:{digest_hex}"))
        );
    }

    #[test]
    fn rejects_invalid_or_path_refs() {
        assert!(OciImageRef::parse("").is_err());
        assert!(OciImageRef::parse("/rootfs.ext4").is_err());
        assert!(OciImageRef::parse("ghcr.io/org/../evil:latest").is_err());
        assert!(OciImageRef::parse("python:bad tag").is_err());
        assert!(OciImageRef::parse("python@md5:1234").is_err());
    }

    #[test]
    fn parses_local_oci_layout() {
        let src = OciSource::parse("oci-layout:///tmp/my-image#v1").expect("parse layout");
        assert_eq!(
            src,
            OciSource::LocalLayout {
                path: PathBuf::from("/tmp/my-image"),
                selector: Some("v1".to_owned()),
            }
        );
    }
}
