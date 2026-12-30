# `mabox-rl-bridge`

Zero-invasion external sidecar and Python library for **Disaggregated Async RL
(`T + R + S`)** built strictly on top of `mabox` domain-agnostic primitives
(`#231` `VolatileCache` + `BulkMemory`, `#233` tenant key namespaces, `#235`
`NodeLifecycleEventBus` UDS NDJSON stream, `#237`).

- **2-Competitive Ski-Rental KV Offload (`~250 ms` break-even threshold)**:
  dynamically offloads idle trajectory KV from HBM to Tier-1/Tier-2 during long
  sandbox tool calls (`S`), keeping short sub-250ms tool calls hot in HBM.
- **Deterministic `ExecExited -> Prefetch` pipeline**: subscribes directly to
  `#235`'s `mabox-node` Unix Domain Socket NDJSON stream and triggers
  `BulkMemory::Prefetch` (`REALTIME` priority) before the next Rollout (`R`)
  decode step resumes.
- **Shared Prefix & Generation Lifecycle**: acquires `Pin(ref_count)` for
  shared prompts (surviving Tier-2 LRU eviction pressure) and issues `O(1)`
  `EvictByTag(policy_gen)` on policy weight updates with optional bounded
  Partial Rollout admission.
- **Zero-Copy Replay Buffer**: writes completed trajectories as immutable
  columnar chunks (Arrow IPC / Parquet when `pyarrow` is installed, or
  zero-dependency Arrow-compatible binary chunks with CRC32C) in Tier-1/Tier-2
  for streaming consumption by Trainer (`T`).
- **Elastic Scaling Hooks**: scales Rollout (`R`) on Replay Buffer watermarks
  and Sandbox (`S`) on `< 50 ms` sandbox queue wait.
