"""Elastic scaling hooks for Disaggregated Async RL (Rollout `R` & Sandbox `S`, #237)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ElasticScalingConfig:
    replay_low_watermark: int = 8
    replay_high_watermark: int = 64
    sandbox_target_queue_wait_ms: float = 50.0
    sandbox_scale_down_wait_ms: float = 10.0
    min_rollout_workers: int = 1
    max_rollout_workers: int = 128
    min_sandbox_workers: int = 1
    max_sandbox_workers: int = 512


@dataclass(frozen=True)
class ElasticScalingDecision:
    desired_rollout_workers: int
    desired_sandbox_workers: int
    rollout_reason: str
    sandbox_reason: str


class DisaggregatedRlScaler:
    """Deterministic elastic scaling controller for Rollout (`R`) and Sandbox (`S`) pools.

    - Scales `R` up when Replay Buffer drops below `replay_low_watermark` (starving Trainer `T`)
      and down when Replay Buffer exceeds `replay_high_watermark` (backpressure).
    - Scales `S` up whenever sandbox queue wait meets/exceeds `50 ms` (`sandbox_target_queue_wait_ms`)
      and trims idle capacity gently below `sandbox_scale_down_wait_ms`.
    """

    def __init__(self, config: ElasticScalingConfig = ElasticScalingConfig()) -> None:
        if config.replay_low_watermark >= config.replay_high_watermark:
            raise ValueError("replay_low_watermark must be < replay_high_watermark")
        if config.sandbox_target_queue_wait_ms <= 0:
            raise ValueError("sandbox_target_queue_wait_ms must be positive")
        self.config = config

    def evaluate(
        self,
        *,
        current_rollout_workers: int,
        current_sandbox_workers: int,
        replay_pending_chunks: int,
        sandbox_queue_wait_p95_ms: float,
    ) -> ElasticScalingDecision:
        cfg = self.config
        if replay_pending_chunks < cfg.replay_low_watermark:
            step = max(1, current_rollout_workers // 2)
            desired_r = min(cfg.max_rollout_workers, current_rollout_workers + step)
            r_reason = (
                f"replay_chunks={replay_pending_chunks} < low_watermark={cfg.replay_low_watermark}"
            )
        elif replay_pending_chunks > cfg.replay_high_watermark:
            step = max(1, current_rollout_workers // 4)
            desired_r = max(cfg.min_rollout_workers, current_rollout_workers - step)
            r_reason = (
                f"replay_chunks={replay_pending_chunks} > high_watermark={cfg.replay_high_watermark}"
            )
        else:
            desired_r = current_rollout_workers
            r_reason = "within_watermark_band"

        if sandbox_queue_wait_p95_ms >= cfg.sandbox_target_queue_wait_ms:
            ratio = max(1, int(sandbox_queue_wait_p95_ms // cfg.sandbox_target_queue_wait_ms))
            step = max(1, min(current_sandbox_workers, ratio))
            desired_s = min(cfg.max_sandbox_workers, current_sandbox_workers + step)
            s_reason = (
                f"sandbox_wait_p95={sandbox_queue_wait_p95_ms:.1f}ms >= "
                f"target={cfg.sandbox_target_queue_wait_ms:.1f}ms"
            )
        elif sandbox_queue_wait_p95_ms < cfg.sandbox_scale_down_wait_ms and current_sandbox_workers > cfg.min_sandbox_workers:
            desired_s = max(cfg.min_sandbox_workers, current_sandbox_workers - 1)
            s_reason = (
                f"sandbox_wait_p95={sandbox_queue_wait_p95_ms:.1f}ms < "
                f"scale_down={cfg.sandbox_scale_down_wait_ms:.1f}ms"
            )
        else:
            desired_s = current_sandbox_workers
            s_reason = "within_latency_slo"

        return ElasticScalingDecision(
            desired_rollout_workers=desired_r,
            desired_sandbox_workers=desired_s,
            rollout_reason=r_reason,
            sandbox_reason=s_reason,
        )
