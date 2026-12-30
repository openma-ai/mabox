# `mabox-torch`

Zero-invasion PyTorch Distributed Checkpoint (`torch.distributed.checkpoint` /
DCP) storage adapter over `mabox` `BulkMemory` + Tier-2 `WriteBack` (`#231`,
`#232`, `#234`, `#237`).

- **`MaboxDcpStorageWriter` / `MaboxDcpStorageReader`**: streams sharded FSDP2 /
  Torchtitan / `verl` model weights and optimizer state over persistent binary
  `BulkMemory` (`MBBM` v1 striped TCP) into Tier-2 `WriteBack` NVMe Ring.
- **Crash-safe atomic `step_N.manifest.json` barrier (`INV-S44` / `INV-S47`)**:
  uses `#234`'s exact `GangCheckpointManifestWire` schema and write-temp +
  `fsync` + atomic rename strictly AFTER all `0..world_size` ranks stage
  SHA-256-verified shards. A crash or Spot preemption mid-save NEVER corrupts
  `step_{N-1}.manifest.json`.
- **`SpotPreemptionEvacuateHook`**: installs a non-blocking `SIGTERM` handler
  with a 30s drain budget, escalates DCP write priority to `REALTIME`, triggers
  emergency checkpoint + optional control-plane `/v1/jobs/{job_id}/evacuate`,
  and enables exact cross-node `Hydrate` resume.
