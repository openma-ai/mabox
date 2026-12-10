//! Block XOR + LZ4 delta framing for 4 KiB `mabox-ublk` dirty pages (`INV-S19`).
//!
//! Each `REQ_OP_FLUSH` / `FUA` captures dirty 4 KiB blocks written or discarded
//! since the previous durable LSN. Computing `new_block ^ prior_block` before
//! LZ4 compression collapses typical SQLite / ext4 partial-page updates by ~10x
//! while keeping decoding deterministic and zero-copy-friendly during tail replay.

use std::io;

use serde::{Deserialize, Serialize};

/// Canonical block granularity shared with `mabox-ublk::COW_BLOCK_BYTES` (4 KiB).
pub const WAL_BLOCK_BYTES: usize = 4096;

/// Single 4 KiB block mutation recorded inside a [`WalBatchPayload`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BlockDeltaOp {
    /// Writes a 4 KiB block using XOR delta against the prior block image
    /// (`is_xor == true`) or against an all-zero block (`is_xor == false`),
    /// compressed with LZ4 (`lz4_flex::compress_prepend_size`).
    WriteLz4 {
        block_index: u64,
        /// `true` when `compressed_data` encodes `new_block ^ prior_block`;
        /// `false` when it encodes the full `new_block` directly (e.g. first write
        /// or when prior image was unavailable).
        is_xor: bool,
        /// LZ4-compressed 4 KiB block (or XOR delta) with prepended uncompressed size.
        ///
        /// Serialized as compact Base64 on JSON wire transports (avoiding ~3.5x `[u8]` JSON
        /// array expansion) while accepting both Base64 strings and legacy `[u8]` arrays on
        /// deserialize.
        #[serde(with = "compact_bytes")]
        compressed_data: Vec<u8>,
    },
    /// Discards / zeroes a 4 KiB block (`REQ_OP_DISCARD` / `WRITE_ZEROES`).
    Discard { block_index: u64 },
}

/// Ordered, crash-consistent batch of block deltas committed in a single
/// `(vol_id, epoch, vol_lsn)` Raft log entry.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct WalBatchPayload {
    /// Monotonically ordered block operations since the previous `durable_lsn`.
    pub ops: Vec<BlockDeltaOp>,
    /// End-to-end CRC32C over all encoded operations for corruption detection.
    pub payload_crc32c: u32,
}

impl WalBatchPayload {
    /// Builds a validated [`WalBatchPayload`] and computes its CRC32C checksum.
    #[must_use]
    pub fn new(ops: Vec<BlockDeltaOp>) -> Self {
        let payload_crc32c = compute_ops_crc32c(&ops);
        Self {
            ops,
            payload_crc32c,
        }
    }

    /// Verifies the end-to-end CRC32C checksum over `self.ops`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] if checksum verification fails.
    pub fn verify_crc(&self) -> io::Result<()> {
        let actual = compute_ops_crc32c(&self.ops);
        if actual != self.payload_crc32c {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "WAL batch CRC32C mismatch: expected={:#010x}, actual={:#010x}",
                    self.payload_crc32c, actual
                ),
            ));
        }
        Ok(())
    }

    /// Number of block operations in this batch.
    #[must_use]
    pub const fn op_count(&self) -> usize {
        self.ops.len()
    }

    /// Approximate compressed wire size in bytes.
    #[must_use]
    pub fn compressed_bytes(&self) -> usize {
        self.ops
            .iter()
            .map(|op| match op {
                BlockDeltaOp::WriteLz4 {
                    compressed_data, ..
                } => compressed_data.len() + 16,
                BlockDeltaOp::Discard { .. } => 16,
            })
            .sum()
    }
}

/// Encodes a 4 KiB write as an XOR + LZ4 [`BlockDeltaOp`].
///
/// When `prior_block` is `Some`, computes `new_block ^ prior_block` before LZ4
/// compression (`is_xor = true`). When `prior_block` is `None`, compresses
/// `new_block` directly (`is_xor = false`).
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if `new_block` (or `prior_block`) is
/// not exactly [`WAL_BLOCK_BYTES`] bytes.
pub fn encode_block_delta(
    block_index: u64,
    prior_block: Option<&[u8]>,
    new_block: &[u8],
) -> io::Result<BlockDeltaOp> {
    if new_block.len() != WAL_BLOCK_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "WAL block length {} != expected {}",
                new_block.len(),
                WAL_BLOCK_BYTES
            ),
        ));
    }
    let (is_xor, raw_buf) = if let Some(prior) = prior_block {
        if prior.len() != WAL_BLOCK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "WAL prior block length {} != expected {}",
                    prior.len(),
                    WAL_BLOCK_BYTES
                ),
            ));
        }
        let mut xor_buf = [0_u8; WAL_BLOCK_BYTES];
        for i in 0..WAL_BLOCK_BYTES {
            xor_buf[i] = new_block[i] ^ prior[i];
        }
        (true, xor_buf)
    } else {
        let mut full_buf = [0_u8; WAL_BLOCK_BYTES];
        full_buf.copy_from_slice(new_block);
        (false, full_buf)
    };

    let compressed_data = lz4_flex::compress_prepend_size(&raw_buf);
    Ok(BlockDeltaOp::WriteLz4 {
        block_index,
        is_xor,
        compressed_data,
    })
}

/// Applies a [`BlockDeltaOp`] onto a 4 KiB target block buffer in place.
///
/// - For `WriteLz4 { is_xor: true, .. }`, `target_block` MUST contain the prior
///   4 KiB block contents before applying the XOR delta.
/// - For `WriteLz4 { is_xor: false, .. }`, `target_block` is overwritten directly.
/// - For `Discard`, `target_block` is zeroed.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidData`] if LZ4 decompression fails or yields
/// a block length other than [`WAL_BLOCK_BYTES`].
pub fn apply_block_delta(op: &BlockDeltaOp, target_block: &mut [u8]) -> io::Result<()> {
    if target_block.len() != WAL_BLOCK_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "target block length {} != expected {}",
                target_block.len(),
                WAL_BLOCK_BYTES
            ),
        ));
    }
    match op {
        BlockDeltaOp::WriteLz4 {
            is_xor,
            compressed_data,
            ..
        } => {
            let decoded = lz4_flex::decompress_size_prepended(compressed_data).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("LZ4 WAL delta decode failed: {err}"),
                )
            })?;
            if decoded.len() != WAL_BLOCK_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "decompressed WAL block length {} != expected {}",
                        decoded.len(),
                        WAL_BLOCK_BYTES
                    ),
                ));
            }
            if *is_xor {
                for i in 0..WAL_BLOCK_BYTES {
                    target_block[i] ^= decoded[i];
                }
            } else {
                target_block.copy_from_slice(&decoded);
            }
            Ok(())
        }
        BlockDeltaOp::Discard { .. } => {
            target_block.fill(0);
            Ok(())
        }
    }
}

fn compute_ops_crc32c(ops: &[BlockDeltaOp]) -> u32 {
    let mut crc = 0_u32;
    crc = crc32c::crc32c_append(crc, &(ops.len() as u64).to_le_bytes());
    for op in ops {
        match op {
            BlockDeltaOp::WriteLz4 {
                block_index,
                is_xor,
                compressed_data,
            } => {
                crc = crc32c::crc32c_append(crc, &[1_u8, u8::from(*is_xor)]);
                crc = crc32c::crc32c_append(crc, &block_index.to_le_bytes());
                crc = crc32c::crc32c_append(crc, &(compressed_data.len() as u64).to_le_bytes());
                crc = crc32c::crc32c_append(crc, compressed_data);
            }
            BlockDeltaOp::Discard { block_index } => {
                crc = crc32c::crc32c_append(crc, &[2_u8]);
                crc = crc32c::crc32c_append(crc, &block_index.to_le_bytes());
            }
        }
    }
    crc
}

/// Zero-dependency RFC 4648 Base64 serde codec for [`BlockDeltaOp::WriteLz4::compressed_data`].
///
/// Serializes as a compact Base64 string on human-readable transports (`serde_json`, avoiding
/// ~3.5x `[u8]` JSON array bloat) and raw bytes on binary codecs, while accepting both Base64
/// strings and legacy `[u8]` arrays on deserialization.
mod compact_bytes {
    use std::fmt;

    use serde::de::{self, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    const B64_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn encode_b64(input: &[u8]) -> String {
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        let (chunks, rem) = input.as_chunks::<3>();
        for c in chunks {
            let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
            out.push(B64_ENC[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64_ENC[((n >> 12) & 0x3f) as usize] as char);
            out.push(B64_ENC[((n >> 6) & 0x3f) as usize] as char);
            out.push(B64_ENC[(n & 0x3f) as usize] as char);
        }
        match rem {
            [a] => {
                let n = u32::from(*a) << 16;
                out.push(B64_ENC[((n >> 18) & 0x3f) as usize] as char);
                out.push(B64_ENC[((n >> 12) & 0x3f) as usize] as char);
                out.push('=');
                out.push('=');
            }
            [a, b] => {
                let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
                out.push(B64_ENC[((n >> 18) & 0x3f) as usize] as char);
                out.push(B64_ENC[((n >> 12) & 0x3f) as usize] as char);
                out.push(B64_ENC[((n >> 6) & 0x3f) as usize] as char);
                out.push('=');
            }
            _ => {}
        }
        out
    }

    const fn decode_val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    fn decode_b64(input: &str) -> Result<Vec<u8>, &'static str> {
        let bytes = input.as_bytes();
        if !bytes.len().is_multiple_of(4) {
            return Err("invalid base64 length");
        }
        let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
        let (chunks, _) = bytes.as_chunks::<4>();
        for chunk in chunks {
            let a = decode_val(chunk[0]).ok_or("invalid base64 byte")?;
            let b = decode_val(chunk[1]).ok_or("invalid base64 byte")?;
            out.push((a << 2) | (b >> 4));
            if chunk[2] == b'=' {
                if chunk[3] != b'=' {
                    return Err("invalid base64 padding");
                }
                break;
            }
            let c = decode_val(chunk[2]).ok_or("invalid base64 byte")?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] == b'=' {
                break;
            }
            let d = decode_val(chunk[3]).ok_or("invalid base64 byte")?;
            out.push((c << 6) | d);
        }
        Ok(out)
    }

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&encode_b64(bytes))
        } else {
            serializer.serialize_bytes(bytes)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CompactBytesVisitor;

        impl<'de> Visitor<'de> for CompactBytesVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a base64 string, byte slice, or byte sequence")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                decode_b64(v).map_err(E::custom)
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(byte) = seq.next_element::<u8>()? {
                    out.push(byte);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_any(CompactBytesVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_lz4_delta_round_trips_and_compresses_sparse_page_updates() {
        let mut prior = vec![0x5A_u8; WAL_BLOCK_BYTES];
        for (i, b) in prior.iter_mut().enumerate() {
            *b = u8::try_from(i % 251).unwrap_or(0);
        }
        let mut updated = prior.clone();
        // Mutate 64 bytes inside a 4 KiB page (typical SQLite B-tree / ext4 inode update).
        updated[512..576].copy_from_slice(&[0xEE_u8; 64]);

        let op = encode_block_delta(42, Some(&prior), &updated).expect("encode xor delta");
        let BlockDeltaOp::WriteLz4 {
            block_index,
            is_xor,
            ref compressed_data,
        } = op
        else {
            panic!("expected WriteLz4");
        };
        assert_eq!(block_index, 42);
        assert!(is_xor);
        // 4096-byte page with 64-byte mutation compresses well under 256 bytes (>16x!).
        assert!(
            compressed_data.len() < 256,
            "expected >16x XOR+LZ4 compression, got {} bytes",
            compressed_data.len()
        );

        let batch =
            WalBatchPayload::new(vec![op.clone(), BlockDeltaOp::Discard { block_index: 99 }]);
        batch.verify_crc().expect("valid CRC");

        let mut replay = prior.clone();
        apply_block_delta(&op, &mut replay).expect("apply xor delta");
        assert_eq!(replay, updated);

        // Discard zeroes target block cleanly.
        apply_block_delta(&BlockDeltaOp::Discard { block_index: 99 }, &mut replay)
            .expect("apply discard");
        assert!(replay.iter().all(|&b| b == 0));

        // Corrupt CRC must fail closed.
        let mut tampered = batch;
        tampered.payload_crc32c ^= 0xDEAD_BEEF;
        assert!(tampered.verify_crc().is_err());

        // Compact Base64 serde roundtrip & legacy JSON `[u8]` array backwards compatibility.
        let json = serde_json::to_string(&op).expect("serialize compact b64");
        assert!(
            json.contains("\"compressed_data\":\""),
            "expected compact base64 string, got: {json}"
        );
        let decoded: BlockDeltaOp = serde_json::from_str(&json).expect("deserialize compact b64");
        assert_eq!(decoded, op);

        let legacy =
            r#"{"WriteLz4":{"block_index":7,"is_xor":false,"compressed_data":[1,2,3,255]}}"#;
        let legacy_decoded: BlockDeltaOp =
            serde_json::from_str(legacy).expect("deserialize legacy byte array");
        assert_eq!(
            legacy_decoded,
            BlockDeltaOp::WriteLz4 {
                block_index: 7,
                is_xor: false,
                compressed_data: vec![1, 2, 3, 255],
            }
        );
    }
}
