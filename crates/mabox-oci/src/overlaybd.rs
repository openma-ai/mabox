//! Pure-Rust OCI `OverlayBD` / `zfile` Referrer manifest detection (ADR-024
//! Phase 3).
//!
//! Recognizes pre-accelerated `OverlayBD` OCI manifests and referrer layers
//! (`application/vnd.overlaybd.layer.v1`, `application/vnd.overlaybd.zfile.v1`,
//! and standard `containerd.io/snapshot/overlaybd/*` annotations) so `mabox`
//! can auto-promote zero-conversion streaming mounts via
//! `mabox_ublk::OverlayBdCowBlockDevice` without invoking any external C++
//! `OverlayBD` toolchain.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Standard `OverlayBD` layer media type used by ACR / Aliyun Container Registry
/// and `accelerated-container-image`.
pub const OVERLAYBD_LAYER_MEDIA_TYPE: &str = "application/vnd.overlaybd.layer.v1";
/// Seekable compressed `zfile` `OverlayBD` layer media type.
pub const OVERLAYBD_ZFILE_MEDIA_TYPE: &str = "application/vnd.overlaybd.zfile.v1";
/// `OverlayBD` commit/config annotation carrying the accelerated blob digest.
pub const OVERLAYBD_BLOB_DIGEST_ANNOTATION: &str = "containerd.io/snapshot/overlaybd/blob-digest";
/// `OverlayBD` annotation carrying the accelerated blob byte size.
pub const OVERLAYBD_BLOB_SIZE_ANNOTATION: &str = "containerd.io/snapshot/overlaybd/blob-size";

/// One read-only `OverlayBD` / `zfile` layer descriptor extracted from an OCI
/// manifest (ordered bottom-to-top, base layer first).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OverlayBdLayerDescriptor {
    pub digest: String,
    pub size_bytes: u64,
    pub media_type: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct RawOciManifest {
    #[serde(default)]
    layers: Vec<RawOciLayer>,
}

#[derive(Deserialize)]
struct RawOciLayer {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    digest: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

/// Returns `true` when an OCI layer media type or annotations advertise an
/// `OverlayBD` / `zfile` pre-accelerated block layer.
#[must_use]
pub fn is_overlaybd_layer(media_type: &str, annotations: &BTreeMap<String, String>) -> bool {
    let mt = media_type.trim();
    mt == OVERLAYBD_LAYER_MEDIA_TYPE
        || mt == OVERLAYBD_ZFILE_MEDIA_TYPE
        || mt.starts_with("application/vnd.overlaybd.")
        || annotations.contains_key(OVERLAYBD_BLOB_DIGEST_ANNOTATION)
}

/// Inspects raw OCI manifest JSON bytes and returns the ordered list of
/// `OverlayBD` / `zfile` layers when EVERY layer in the manifest is an
/// `OverlayBD` layer (all-or-nothing fail-closed detection so mixed/unrecognized
/// manifests fall back cleanly to normal OCI unpacking).
#[must_use]
pub fn detect_overlaybd_layers_from_manifest(
    manifest_json: &[u8],
) -> Option<Vec<OverlayBdLayerDescriptor>> {
    let parsed: RawOciManifest = serde_json::from_slice(manifest_json).ok()?;
    if parsed.layers.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(parsed.layers.len());
    for layer in parsed.layers {
        if !is_overlaybd_layer(&layer.media_type, &layer.annotations) {
            return None;
        }
        let digest = layer
            .annotations
            .get(OVERLAYBD_BLOB_DIGEST_ANNOTATION)
            .cloned()
            .unwrap_or(layer.digest);
        let size_bytes = layer
            .annotations
            .get(OVERLAYBD_BLOB_SIZE_ANNOTATION)
            .and_then(|raw| raw.parse::<u64>().ok())
            .unwrap_or(layer.size);
        out.push(OverlayBdLayerDescriptor {
            digest,
            size_bytes,
            media_type: layer.media_type,
            annotations: layer.annotations,
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_overlaybd_referrer_manifest_and_rejects_standard_tar_manifest() {
        let overlaybd_manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "layers": [
                {
                    "mediaType": OVERLAYBD_ZFILE_MEDIA_TYPE,
                    "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    "size": 4096
                },
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                    "size": 1024,
                    "annotations": {
                        OVERLAYBD_BLOB_DIGEST_ANNOTATION: "sha256:3333333333333333333333333333333333333333333333333333333333333333",
                        OVERLAYBD_BLOB_SIZE_ANNOTATION: "8192"
                    }
                }
            ]
        });
        let detected = detect_overlaybd_layers_from_manifest(
            &serde_json::to_vec(&overlaybd_manifest).expect("json"),
        )
        .expect("overlaybd detected");
        assert_eq!(detected.len(), 2);
        assert_eq!(detected[0].size_bytes, 4096);
        assert_eq!(
            detected[1].digest,
            "sha256:3333333333333333333333333333333333333333333333333333333333333333"
        );
        assert_eq!(detected[1].size_bytes, 8192);

        let standard_manifest = serde_json::json!({
            "schemaVersion": 2,
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": "sha256:4444444444444444444444444444444444444444444444444444444444444444",
                "size": 1024
            }]
        });
        assert!(
            detect_overlaybd_layers_from_manifest(
                &serde_json::to_vec(&standard_manifest).expect("json")
            )
            .is_none()
        );
    }
}
