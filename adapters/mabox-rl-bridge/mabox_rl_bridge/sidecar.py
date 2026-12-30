"""Unified Disaggregated Async RL (`T + R + S`) external bridge & CLI sidecar (#237)."""

from __future__ import annotations

import argparse
import signal
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence

from mabox_kv_connector import DualPathKvClientConfig, DualPathMaboxKvClient, TenantNamespace

from .events import ExecExitedPrefetchPipeline
from .lifecycle import SharedPrefixAndGenManager
from .replay_buffer import ZeroCopyReplayBuffer
from .scaler import DisaggregatedRlScaler, ElasticScalingConfig
from .ski_rental import DEFAULT_SKI_RENTAL_OFFLOAD_THRESHOLD_MS, SkiRentalKvOffloadController


@dataclass(frozen=True)
class DisaggregatedRlBridgeConfig:
    bulk_endpoints: Sequence[str]
    namespace: TenantNamespace
    model_id: str
    auth_token: Optional[str] = None
    offload_threshold_ms: float = DEFAULT_SKI_RENTAL_OFFLOAD_THRESHOLD_MS
    initial_policy_gen: int = 1
    partial_rollout_max_staleness: int = 0
    lifecycle_uds_path: Optional[Path] = None
    scaling: ElasticScalingConfig = ElasticScalingConfig()
    prefer_native_pyo3: bool = True


class DisaggregatedRlBridge:
    """High-level coordinator wiring all 5 Disaggregated Async RL (`T + R + S`) primitives."""

    def __init__(self, config: DisaggregatedRlBridgeConfig) -> None:
        self.config = config
        self.kv_client = DualPathMaboxKvClient(
            DualPathKvClientConfig(
                endpoints=config.bulk_endpoints,
                namespace=config.namespace,
                model_id=config.model_id,
                role="unified",
                auth_token=config.auth_token,
                prefer_native_pyo3=config.prefer_native_pyo3,
            )
        )
        self.offload = SkiRentalKvOffloadController(
            self.kv_client,
            offload_threshold_ms=config.offload_threshold_ms,
        )
        self.lifecycle = SharedPrefixAndGenManager(
            self.kv_client,
            initial_policy_gen=config.initial_policy_gen,
            partial_rollout_max_staleness=config.partial_rollout_max_staleness,
        )
        self.prefetch_pipeline = ExecExitedPrefetchPipeline(
            self.kv_client,
            self.offload,
            self.lifecycle,
        )
        self.replay_buffer = ZeroCopyReplayBuffer(self.kv_client)
        self.scaler = DisaggregatedRlScaler(config.scaling)

    def start(self) -> None:
        if self.config.lifecycle_uds_path is not None:
            self.prefetch_pipeline.start_uds_subscriber(self.config.lifecycle_uds_path)

    def close(self) -> None:
        self.prefetch_pipeline.stop()
        self.kv_client.close()

    def __enter__(self) -> "DisaggregatedRlBridge":
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mabox-rl-bridge",
        description="External sidecar bridging mabox lifecycle UDS events and BulkMemory KV/Replay for Async RL (T+R+S).",
    )
    parser.add_argument("--bulk-endpoint", action="append", required=True, help="BulkMemory host:port")
    parser.add_argument("--tenant-id", required=True, help="Gateway tenant ID")
    parser.add_argument("--cache-salt", required=True, help="64-hex-char 256-bit gateway cache_salt")
    parser.add_argument("--model-id", required=True, help="Model identifier")
    parser.add_argument("--auth-token", default=None, help="Optional BulkMemory auth token")
    parser.add_argument("--lifecycle-uds", required=True, help="Path to #235 mabox-node lifecycle UDS")
    parser.add_argument("--offload-threshold-ms", type=float, default=DEFAULT_SKI_RENTAL_OFFLOAD_THRESHOLD_MS)
    parser.add_argument("--partial-rollout-max-staleness", type=int, default=0)
    args = parser.parse_args(argv)

    cfg = DisaggregatedRlBridgeConfig(
        bulk_endpoints=args.bulk_endpoint,
        namespace=TenantNamespace(args.tenant_id, args.cache_salt),
        model_id=args.model_id,
        auth_token=args.auth_token,
        offload_threshold_ms=args.offload_threshold_ms,
        partial_rollout_max_staleness=args.partial_rollout_max_staleness,
        lifecycle_uds_path=Path(args.lifecycle_uds),
    )
    stop = False

    def _sig(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)
    with DisaggregatedRlBridge(cfg) as bridge:
        while not stop:
            bridge.offload.evaluate_offloads()
            time.sleep(0.025)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
