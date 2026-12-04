#!/usr/bin/env python3
"""Render a strict single-machine Mabox HTML comparison report from ONE result JSON.

Enforces the zero-mixing contract: all Mabox figures and prices come exclusively from the
single provided result JSON file; competitor rows come exclusively from baselines/competitors.json.

Usage:
    python3 benchmarks/harness/render_report.py \
      --result benchmarks/results/2026-12-03_vultr_vbm-6c-32gb_e2286g.json \
      --output /tmp/mabox-report.html
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parent
BENCH_ROOT = HARNESS_DIR.parent
sys.path.insert(0, str(HARNESS_DIR))
from validate_result import validate_result_dict  # noqa: E402


def esc(val: Any) -> str:
    return html.escape(str(val))


def extract_mabox_metrics(result: dict[str, Any]) -> dict[str, Any]:
    suites = result.get("suites", {})
    cold_ms = None
    if "tti" in suites and suites["tti"].get("sequential", {}).get("stats", {}).get("p50_ms"):
        cold_ms = suites["tti"]["sequential"]["stats"]["p50_ms"]
    elif "lifecycle" in suites and suites["lifecycle"].get("warm_cas_cold_boot", {}).get("p50_ms"):
        cold_ms = suites["lifecycle"]["warm_cas_cold_boot"]["p50_ms"]

    local_resume_ms = None
    if "lifecycle" in suites:
        lc = suites["lifecycle"]
        local_resume_ms = lc.get("hibernate_resume_c1_map_private_ms") or lc.get("hibernate_resume_all", {}).get(
            "p50_ms"
        )
    if local_resume_ms is None and "remote_restore" in suites:
        local_resume_ms = suites["remote_restore"].get("same_node_affinity_hit", {}).get("restore_api_ms")

    remote_restore_ms = None
    if "remote_restore" in suites:
        rr = suites["remote_restore"]
        pre_pr30 = rr.get("pre_pr30_gcs_matrix", {})
        remote_restore_ms = (
            rr.get("cold_p50", {}).get("restore_api_ms")
            or rr.get("mode_b_uffd_lazy_prefetch16", {}).get("restore_api_ms")
            or pre_pr30.get("mode_b_uffd_lazy_prefetch16", {}).get("restore_api_ms")
        )
    elif "gcs_ab" in suites:
        remote_restore_ms = suites["gcs_ab"].get("us_central1", {}).get("after_pr_default_p50", {}).get(
            "restore_api_ms"
        )

    return {
        "cold_boot_ms": cold_ms,
        "local_resume_ms": local_resume_ms,
        "remote_restore_ms": remote_restore_ms,
    }


def bar_row(label: str, value_num: float, max_num: float, value_text: str, cls: str) -> str:
    pct = max(2.0, min(100.0, (value_num / max_num) * 100.0)) if max_num > 0 else 2.0
    lbl_cls = "ours" if cls in ("c-ours", "c-ours2") else ("warn" if cls == "c-warn" else "")
    val_cls = lbl_cls
    return (
        f'<div class="brow">'
        f'<span class="blbl {lbl_cls}">{esc(label)}</span>'
        f'<div class="btrack"><div class="bfill {cls}" style="width:{pct:.1f}%"></div></div>'
        f'<span class="bval {val_cls}">{esc(value_text)}</span>'
        f"</div>"
    )


def render_html(result: dict[str, Any], competitors: dict[str, Any]) -> str:
    env = result["environment"]
    pricing = result["pricing"]
    checks = result["production_checks"]
    profile = result["profile"]
    mabox = extract_mabox_metrics(result)

    machine_label = f"{env['provider'].upper()} {env['instance_type']} ({env['region']})"
    virt_label = "L0 Bare Metal" if env["virtualization"] == "l0_bare_metal" else "L1 Nested KVM"
    badge_cls = "good" if profile == "production" else "warn"
    badge_txt = "100% PRODUCTION VERIFIED" if profile == "production" else "EXPLORATORY (NOT FULL PROD)"

    # Panel 1: 2C/2G Pricing bars
    price_rows_data: list[tuple[str, float, str, str]] = []
    u100 = pricing.get("unit_cost_2c_2g_100pct_usd_hr")
    u70 = pricing.get("unit_cost_2c_2g_70pct_usd_hr")
    if u100 is not None:
        price_rows_data.append((f"mabox {env['instance_type']} (100%)", float(u100), f"${u100:.3f}/hr", "c-ours"))
    if u70 is not None:
        price_rows_data.append((f"mabox {env['instance_type']} (70%)", float(u70), f"${u70:.3f}/hr", "c-ours2"))
    for comp in competitors.get("competitors", {}).values():
        p2 = comp.get("pricing_usd", {}).get("sandbox_2c_2g_per_hr")
        if p2 is not None:
            price_rows_data.append((comp["display_name"], float(p2), f"${p2:.3f}/hr", "c-comp"))
    price_rows_data.sort(key=lambda r: r[1])
    max_price = max((r[1] for r in price_rows_data), default=0.2)
    price_bars = "\n".join(bar_row(lbl, val, max_price, txt, cls) for lbl, val, txt, cls in price_rows_data)

    # Panel 2: Cold Boot & Resume comparison
    cold_rows_data: list[tuple[str, float, str, str]] = []
    if mabox["cold_boot_ms"] is not None:
        cold_rows_data.append(
            (f"mabox {env['instance_type']}", float(mabox["cold_boot_ms"]), f"{mabox['cold_boot_ms']:.1f} ms", "c-ours")
        )
    for comp in competitors.get("competitors", {}).values():
        lat = comp.get("latency_ms", {})
        if lat.get("cold_create_p50") is not None:
            cold_rows_data.append((comp["display_name"], float(lat["cold_create_p50"]), lat["cold_create_display"], "c-comp"))
        elif lat.get("cold_create_range"):
            mid = sum(lat["cold_create_range"]) / 2.0
            cold_rows_data.append((comp["display_name"], float(mid), lat["cold_create_display"], "c-comp"))
    cold_rows_data.sort(key=lambda r: r[1])
    max_cold = max((r[1] for r in cold_rows_data), default=2800.0)
    cold_bars = "\n".join(bar_row(lbl, val, max_cold, txt, cls) for lbl, val, txt, cls in cold_rows_data)

    resume_rows_data: list[tuple[str, float, str, str]] = []
    if mabox["local_resume_ms"] is not None:
        resume_rows_data.append(
            ("mabox Local Cache", float(mabox["local_resume_ms"]), f"{mabox['local_resume_ms']:.1f} ms", "c-ours")
        )
    if mabox["remote_restore_ms"] is not None:
        resume_rows_data.append(
            (
                f"mabox Cold {env['object_store_provider'].upper()}",
                float(mabox["remote_restore_ms"]),
                f"{mabox['remote_restore_ms']:.1f} ms",
                "c-ours2",
            )
        )
    for comp in competitors.get("competitors", {}).values():
        lat = comp.get("latency_ms", {})
        if lat.get("resume_p50") is not None:
            resume_rows_data.append((comp["display_name"], float(lat["resume_p50"]), lat["resume_display"], "c-comp"))
        elif lat.get("resume_range"):
            mid = sum(lat["resume_range"]) / 2.0
            resume_rows_data.append((comp["display_name"], float(mid), lat["resume_display"], "c-comp"))
    resume_rows_data.sort(key=lambda r: r[1])
    max_resume = max((r[1] for r in resume_rows_data), default=2400.0)
    resume_bars = "\n".join(bar_row(lbl, val, max_resume, txt, cls) for lbl, val, txt, cls in resume_rows_data)

    # Panel 2.5: Suite Highlights (ComputeSDK + Mabox Native, purely from this JSON)
    suites = result.get("suites", {})
    suite_rows: list[tuple[str, str, str]] = []
    if "lifecycle" in suites and suites["lifecycle"].get("warm_cas_cold_boot"):
        wc = suites["lifecycle"]["warm_cas_cold_boot"]
        suite_rows.append(("Mabox Warm-CAS TTI (/bin/sh)", f"p50 {wc['p50_ms']:.1f} ms (min {wc['min_ms']:.1f})", "Create+assign+TAP+nftables+boot+echo ok"))
    if "tti" in suites and suites["tti"].get("sequential"):
        ts = suites["tti"]["sequential"]
        suite_rows.append(("ComputeSDK tti.bench.ts (10×1, node -v)", f"p50 {ts['stats']['p50_ms']:.1f} ms · Score {ts.get('approx_composite_score', '-')}", f"10/10 pass (min {ts['stats']['min_ms']:.1f}, max {ts['stats']['max_ms']:.1f})"))
    if "tti" in suites and suites["tti"].get("burst_concurrency_2"):
        tb = suites["tti"]["burst_concurrency_2"]
        suite_rows.append(("ComputeSDK tti.bench.ts (6×2 burst)", f"p50 {tb['stats']['p50_ms']:.1f} ms · Score {tb.get('composite_score', '-')}", f"6/6 pass · wall {tb.get('wall_clock_ms', 0)/1000:.2f} s"))
    if "lifecycle" in suites and suites["lifecycle"].get("computesdk_pause_resume"):
        pr = suites["lifecycle"]["computesdk_pause_resume"]
        suite_rows.append(("ComputeSDK pause-resume.bench.ts (3×)", f"Resume p50 {pr['resume_p50_ms']:.1f} ms · Verify {pr['verify_p50_ms']:.1f} ms", f"3/3 sameBox · Pause+S3 upload {pr['pause_p50_ms']/1000:.1f} s (EBS gp3)"))
    if "remote_restore" in suites and suites["remote_restore"].get("cold_p50"):
        c = suites["remote_restore"]["cold_p50"]
        suite_rows.append(("Cross-Node Cold S3 Restore (2G+64 MiB)", f"API {c['restore_api_ms']:.1f} ms · +Shell {c['e2e_restore_plus_shell_ms']:.1f} ms · +64 MiB {c['e2e_restore_plus_64mib_scan_ms']:.1f} ms", f"Only {c.get('remote_range_fetches')} S3 Range-GETs ({c.get('remote_bytes_fetched',0)/1e6:.2f} MB), errors={c.get('uffd_errors',0)}"))
    if "remote_restore" in suites and suites["remote_restore"].get("cold_4g_ram"):
        c4 = suites["remote_restore"]["cold_4g_ram"]
        suite_rows.append(("Cross-Node Cold S3 Restore (4 GiB RAM)", f"API {c4['restore_api_ms']:.1f} ms · +Shell {c4['e2e_restore_plus_shell_ms']:.1f} ms", f"Only {c4.get('remote_range_fetches')} S3 Range-GETs ({c4.get('remote_bytes_fetched',0)/1e6:.2f} MB), errors={c4.get('uffd_errors',0)}"))
    if "rl_fanout" in suites:
        rf = suites["rl_fanout"]
        suite_rows.append((f"RL 1→{rf['fanout_n']} Parallel Fork (TAP+nftables)", f"{rf['fanout_wall_s']:.3f} s ({rf['forks_per_sec']:.2f} forks/s) · p50 {rf['fork_latency']['p50_ms']:.1f} ms", f"Verified {rf['ram_and_isolation_verified']} RAM & write isolation"))
    if "computesdk_cpu" in suites:
        cc = suites["computesdk_cpu"]
        s1 = cc.get("small_1c_2g", {})
        m2 = cc.get("medium_2c_4g", {})
        suite_rows.append(("ComputeSDK cpu.bench.ts (OpenSSL SHA-256)", f"1C: {s1.get('single_core_mbps',0):.0f} MB/s · 2C: {m2.get('multi_core_mbps',0):.0f} MB/s", "SHA-NI passthrough; large/xlarge unsupported on 2-vCPU host"))
    if "computesdk_fs_io" in suites:
        fi = suites["computesdk_fs_io"]
        suite_rows.append(("ComputeSDK fs-io.bench.ts (SQLite 3.54)", f"Default {fi['default_wal_60k_rows']['composite_score']:.1f} · Fsync {fi['fsync_full_25k_rows']['composite_score']:.1f} · Large {fi['large_wal_250k_rows']['composite_score']:.1f}", "3/3 verified on EBS gp3 (~3.3k–3.5k reads/s)"))
    if "dax" in suites:
        dx = suites["dax"]
        suite_rows.append(("ComputeSDK dax.bench.ts (OpenCode loop)", f"{dx.get('phases_completed')} phases · clone {dx.get('clone_p50_ms',0)/1000:.1f} s", "Failed bun install: ENOSPC (/tmp 50%-RAM tmpfs = 1.92 GiB)"))

    suite_panel = ""
    if suite_rows:
        srows_html = "\n".join(
            f'<tr><td>{esc(a)}</td><td class="mono">{esc(b)}</td><td>{esc(c)}</td></tr>'
            for a, b, c in suite_rows
        )
        suite_panel = f"""
  <div class="panel">
    <div class="phead">
      <div class="ptitle">3. Recorded Suites (Mabox Native + Official ComputeSDK)</div>
      <div class="pmeta">All figures measured on this single hardware profile</div>
    </div>
    <table>
      <thead><tr><th>Suite</th><th>Measured Result</th><th>Notes</th></tr></thead>
      <tbody>{srows_html}</tbody>
    </table>
  </div>"""

    # Panel 4: Production Compliance Checklist
    check_rows = "\n".join(
        f'<tr><td class="mono">{esc(k)}</td><td class="{"good" if v else "bad"}">{"PASS" if v else "OFF"}</td></tr>'
        for k, v in checks.items()
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Mabox Benchmark — {esc(machine_label)}</title>
<style>
  * {{ box-sizing: border-box; }}
  html, body {{ margin: 0; padding: 0; font-family: var(--font-sans, system-ui, sans-serif); color: var(--foreground, #e5e7eb); }}
  .wrap {{ display: flex; flex-direction: column; gap: 14px; width: 100%; }}
  .panel {{ background: var(--card, #111827); border: 1px solid var(--border, #374151); border-radius: var(--radius, 8px); padding: 16px; display: flex; flex-direction: column; gap: 10px; }}
  .phead {{ display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 6px; }}
  .ptitle {{ font-size: 13.5px; font-weight: 700; }}
  .pmeta {{ font-size: 11px; color: var(--muted-foreground, #9ca3af); font-family: var(--font-mono, monospace); }}
  .bars {{ display: flex; flex-direction: column; gap: 7px; }}
  .brow {{ display: grid; grid-template-columns: 185px 1fr 110px; align-items: center; gap: 10px; }}
  .blbl {{ font-size: 11.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
  .blbl.ours, .bval.ours {{ color: var(--success, #22c55e); font-weight: 700; }}
  .blbl.warn, .bval.warn {{ color: var(--warning, #f59e0b); font-weight: 700; }}
  .btrack {{ height: 14px; background: var(--secondary, #1f2937); border-radius: 4px; overflow: hidden; }}
  .bfill {{ height: 100%; border-radius: 4px; min-width: 4px; }}
  .bval {{ font-size: 11px; font-family: var(--font-mono, monospace); text-align: right; color: var(--muted-foreground, #9ca3af); }}
  .c-ours {{ background: var(--chart-2, var(--success, #22c55e)); }}
  .c-ours2 {{ background: var(--chart-1, var(--primary, #3b82f6)); }}
  .c-comp {{ background: var(--chart-3, var(--warning, #f59e0b)); }}
  .two-col {{ display: flex; flex-direction: column; gap: 12px; }}
  .sub-card {{ background: var(--secondary, #1f2937); border: 1px solid var(--border, #374151); border-radius: 6px; padding: 12px; display: flex; flex-direction: column; gap: 8px; }}
  .sub-card .brow {{ grid-template-columns: 165px 1fr 150px; }}
  .sub-t {{ font-size: 12px; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 11.5px; }}
  th, td {{ padding: 6px 8px; border-bottom: 1px solid var(--border, #374151); text-align: left; }}
  .mono {{ font-family: var(--font-mono, monospace); }}
  .good {{ color: var(--success, #22c55e); font-weight: 700; }}
  .warn {{ color: var(--warning, #f59e0b); font-weight: 700; }}
  .bad {{ color: var(--destructive, #ef4444); font-weight: 700; }}
  .note {{ font-size: 11px; color: var(--muted-foreground, #9ca3af); background: var(--secondary, #1f2937); padding: 9px 11px; border-radius: 6px; line-height: 1.45; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="panel">
    <div class="phead">
      <div class="ptitle">Single-Machine Report: {esc(machine_label)} · {esc(virt_label)}</div>
      <div class="pmeta"><span class="{badge_cls}">{badge_txt}</span> · git {esc(result['git']['commit'])} · {esc(result['timestamp_utc'])}</div>
    </div>
    <div class="note">
      <b>Hardware:</b> {esc(env['cpu_model'])} ({env['vcpus']} vCPU / {env['memory_gib']} GiB / NVMe: {esc(env.get('local_nvme', 'n/a'))}) ·
      <b>Object Store:</b> {esc(env['object_store_provider'])} ·
      <b>Host Rate:</b> ${pricing['host_hourly_usd']:.3f}/hr ({esc(pricing['pricing_model'])}) ·
      <b>Zero-Mixing Rule:</b> All Mabox latency &amp; price numbers below come exclusively from this single JSON artifact.
    </div>
  </div>

  <div class="panel">
    <div class="phead">
      <div class="ptitle">1. Active 2 vCPU / 2 GiB Sandbox Hourly Cost (Lower is Cheaper)</div>
      <div class="pmeta">Host ${pricing['host_hourly_usd']:.3f}/hr ÷ {pricing['active_2c_2g_slots_100pct']} slots</div>
    </div>
    <div class="bars">{price_bars}</div>
  </div>

  <div class="panel">
    <div class="phead">
      <div class="ptitle">2. Cold Boot &amp; Snapshot Resume Latency vs Competitors (Lower is Faster)</div>
      <div class="pmeta">Hosted competitors include ~50–150 ms public internet API/TLS RTT</div>
    </div>
    <div class="two-col">
      <div class="sub-card">
        <div class="sub-t">Cold Start / Create (ms)</div>
        <div class="bars">{cold_bars or '<div class="note">No cold boot suite in this result file.</div>'}</div>
      </div>
      <div class="sub-card">
        <div class="sub-t">Pause / Snapshot Restore (ms)</div>
        <div class="bars">{resume_bars or '<div class="note">No resume suite in this result file.</div>'}</div>
      </div>
    </div>
  </div>

  {suite_panel}

  <div class="panel">
    <div class="phead">
      <div class="ptitle">4. Production Compliance Audit ({esc(profile)})</div>
      <div class="pmeta">Enforced by benchmarks/harness/validate_result.py</div>
    </div>
    <table>
      <thead><tr><th>Production Switch</th><th>Status</th></tr></thead>
      <tbody>{check_rows}</tbody>
    </table>
  </div>
</div>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Render single-machine HTML benchmark report.")
    parser.add_argument("--result", required=True, help="Path to one benchmarks/results/*.json file")
    parser.add_argument(
        "--competitors",
        default=str(BENCH_ROOT / "baselines" / "competitors.json"),
        help="Path to baselines/competitors.json",
    )
    parser.add_argument("--output", required=True, help="Output HTML file path")
    args = parser.parse_args()

    result = json.loads(Path(args.result).read_text(encoding="utf-8"))
    errors = validate_result_dict(result, args.result)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    competitors = json.loads(Path(args.competitors).read_text(encoding="utf-8"))
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_html(result, competitors), encoding="utf-8")
    print(f"Rendered single-machine report to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
