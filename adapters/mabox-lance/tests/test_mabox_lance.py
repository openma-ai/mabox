"""Tests for Serverless LanceDB shared lakehouse layout, optimistic commits & O(1) branching (#116)."""

from __future__ import annotations

import concurrent.futures
import sys
import tempfile
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parents[3]
_PKG = _REPO / "adapters" / "mabox-lance"
if str(_PKG) not in sys.path:
    sys.path.insert(0, str(_PKG))

from mabox_lance import (
    DEFAULT_DUCK_MOUNT_PATH,
    DEFAULT_LANCE_BRANCH_MOUNT_PATH,
    DEFAULT_LANCE_MOUNT_PATH,
    DualEngineLakehouseSession,
    OptimisticLanceBranchCommitter,
    OptimisticVersionConflictError,
    SharedLakehouseLayout,
)


class TestMaboxLance(unittest.TestCase):
    def test_shared_lakehouse_layout_and_worm_mount_specs(self) -> None:
        layout = SharedLakehouseLayout(
            tenant="acme",
            lake_id="rag-prod",
            endpoint="https://storage.googleapis.com",
            bucket="corp-lake",
            region="us-central1",
        )
        self.assertEqual(layout.ducklake_main_prefix, "lake/acme/rag-prod/ducklake/")
        self.assertEqual(layout.lance_main_prefix, "lake/acme/rag-prod/lance/")
        self.assertEqual(
            layout.lance_branch_prefix("pr-42"),
            "lake/acme/rag-prod/lance_branches/pr-42/",
        )

        # Dual-engine mounts on isolated branch keep main Lance strictly read-only!
        mounts = layout.build_dual_engine_mounts(branch="pr-42", read_only=False)
        self.assertEqual(len(mounts), 3)
        self.assertEqual(mounts[0]["mount_path"], DEFAULT_DUCK_MOUNT_PATH)
        self.assertEqual(mounts[1]["mount_path"], DEFAULT_LANCE_MOUNT_PATH)
        self.assertTrue(mounts[1]["read_only"])
        self.assertFalse(mounts[1]["object_store"]["permissions"]["allow_create"])
        self.assertEqual(mounts[2]["mount_path"], DEFAULT_LANCE_BRANCH_MOUNT_PATH)
        self.assertFalse(mounts[2]["read_only"])
        for m in mounts:
            perms = m["object_store"]["permissions"]
            self.assertFalse(perms["allow_overwrite"])
            self.assertFalse(perms["allow_delete"])
            self.assertEqual(perms["max_append_bytes"], 0)
            self.assertTrue(m["object_store"]["use_if_match"])
            self.assertEqual(m["object_store"]["shared_nvme_cache_pool"], "az_peer_cas")

        # Cross-tenant / path-traversal validation fails closed (INV-SEC14)
        for bad in ("", "../escape", "a/b", "-bad"):
            with self.assertRaises(ValueError):
                SharedLakehouseLayout(
                    tenant=bad,
                    lake_id="rag-prod",
                    endpoint="https://storage.googleapis.com",
                    bucket="corp-lake",
                )

    def test_optimistic_concurrent_commits_and_isolated_branch_safety(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mabox-lance-116-") as td:
            committer = OptimisticLanceBranchCommitter(Path(td), "docs_vectors")

            # 1. Commit main v1
            f1 = committer.stage_immutable_fragment(b"lance-frag-1-payload", row_count=100)
            m1 = committer.try_commit_manifest([f1], expected_base_version=0)
            self.assertEqual(m1.version, 1)
            self.assertEqual(len(m1.fragments), 1)

            # 2. Direct optimistic conflict check: stale writer targeting v1 after v2 commits MUST conflict!
            f2a = committer.stage_immutable_fragment(b"lance-frag-2a", row_count=50)
            f2b = committer.stage_immutable_fragment(b"lance-frag-2b", row_count=60)
            m2 = committer.try_commit_manifest([f2a], expected_base_version=1)
            self.assertEqual(m2.version, 2)
            with self.assertRaises(OptimisticVersionConflictError):
                committer.try_commit_manifest([f2b], expected_base_version=1)

            # Retry cleanly lands v3 without losing f2a!
            m3, conflicts = committer.commit_with_retry([f2b])
            self.assertEqual(m3.version, 3)
            self.assertEqual(conflicts, 0)
            self.assertEqual(len(m3.fragments), 3)

            # 3. Fork O(1) isolated branch from main v3 -> branch commits NEVER mutate main!
            bmeta = committer.create_branch("agent-eval-99", base_main_version=3)
            self.assertEqual(bmeta.base_main_version, 3)
            fb = committer.stage_immutable_fragment(
                b"branch-only-eval-embeddings", row_count=25, branch="agent-eval-99"
            )
            mb, _ = committer.commit_with_retry([fb], branch="agent-eval-99")
            self.assertEqual(mb.version, 2)
            self.assertEqual(len(mb.fragments), 4)
            # Parent main remains untouched at version 3 with exactly 3 fragments!
            self.assertEqual(committer.latest_version("main"), 3)
            main_frags = committer.read_verified_fragments(branch="main")
            self.assertEqual(len(main_frags), 3)
            branch_frags = committer.read_verified_fragments(branch="agent-eval-99")
            self.assertEqual(len(branch_frags), 4)

            # 4. Real multi-thread concurrent optimistic commits on main (8 writers racing!)
            def worker(idx: int) -> int:
                frag = committer.stage_immutable_fragment(
                    f"concurrent-worker-{idx}".encode("utf-8"), row_count=10
                )
                manifest, _ = committer.commit_with_retry([frag], max_retries=64)
                return manifest.version

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                committed_versions = sorted(pool.map(worker, range(8)))
            self.assertEqual(committed_versions, list(range(4, 12)))
            self.assertEqual(committer.latest_version("main"), 11)
            self.assertEqual(len(committer.read_verified_fragments(branch="main")), 11)
            # Branch remains completely isolated at version 2!
            self.assertEqual(committer.latest_version("agent-eval-99"), 2)

            # 5. If optional lancedb+duckdb+pyarrow are installed locally, also exercise real dual-engine Arrow zero-copy!
            if DualEngineLakehouseSession.has_native_engines():
                import pyarrow as pa  # type: ignore[import-not-found]

                with DualEngineLakehouseSession(
                    duck_dir=Path(td) / "ducklake",
                    lance_dir=Path(td) / "lance",
                ) as sess:
                    meta_tbl = pa.table({"id": [1, 2, 3], "category": ["ai", "db", "ai"], "score_weight": [2.0, 1.0, 3.0]})
                    pq_path = sess.write_parquet_table("docs_meta", meta_tbl)
                    vec_tbl = pa.table({
                        "id": [1, 2, 3],
                        "text": ["mabox sandbox", "postgres ha", "lancedb arrow"],
                        "vector": [[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0], [0.9, 0.1, 0.0, 0.0]],
                    })
                    sess.open_or_create_lance_table("docs_vec", vec_tbl)
                    res = sess.vector_search_joined_with_duckdb(
                        lance_table_name="docs_vec",
                        query_vector=[1.0, 0.0, 0.0, 0.0],
                        top_k=2,
                        parquet_path=pq_path,
                        duckdb_sql="SELECT l.id, m.category, m.score_weight FROM lance_hits l JOIN read_parquet('{parquet_path}') m ON l.id = m.id ORDER BY l.id",
                    )
                    self.assertTrue(res.arrow_zero_copy)
                    self.assertTrue(res.arrow_buffer_address_preserved)
                    self.assertEqual(len(res.rows), 2)

    def test_duckdb_2x_and_1x_arrow_conversion_compatibility(self) -> None:
        """Regression test for DuckDB 2.0+ removing DuckDBPyConnection.arrow()."""
        from mabox_lance.dual_engine import _duckdb_query_to_arrow_table

        class FakeTable:
            def __init__(self, rows: list[dict[str, object]]) -> None:
                self._rows = rows

            def to_pylist(self) -> list[dict[str, object]]:
                return self._rows

        # DuckDB 2.0+ relation exposes to_arrow_table() and no .arrow() on execute()
        class FakeDuck2Rel:
            def to_arrow_table(self) -> FakeTable:
                return FakeTable([{"id": 1, "engine": "duckdb2"}])

        class FakeDuck2Conn:
            def sql(self, _sql: str) -> FakeDuck2Rel:
                return FakeDuck2Rel()

        # DuckDB 1.x connection exposes execute().arrow() returning RecordBatchReader-like
        class FakeReader:
            def read_all(self) -> FakeTable:
                return FakeTable([{"id": 2, "engine": "duckdb1"}])

        class FakeDuck1Result:
            def arrow(self) -> FakeReader:
                return FakeReader()

        class FakeDuck1Conn:
            def execute(self, _sql: str) -> FakeDuck1Result:
                return FakeDuck1Result()

        self.assertEqual(
            _duckdb_query_to_arrow_table(FakeDuck2Conn(), "SELECT 1").to_pylist(),
            [{"id": 1, "engine": "duckdb2"}],
        )
        self.assertEqual(
            _duckdb_query_to_arrow_table(FakeDuck1Conn(), "SELECT 1").to_pylist(),
            [{"id": 2, "engine": "duckdb1"}],
        )

    def test_concurrent_readers_never_observe_partial_manifest_during_write_storm(self) -> None:
        """Regression test for real-hardware 8-core race where open(O_CREAT|O_EXCL) exposed 0-byte manifests."""
        import threading

        with tempfile.TemporaryDirectory(prefix="mabox-lance-storm-") as td:
            committer = OptimisticLanceBranchCommitter(Path(td), "storm_ds")
            base = committer.stage_immutable_fragment(b"seed", row_count=1, fragment_id="seed")
            committer.try_commit_manifest([base], expected_base_version=0)

            stop = threading.Event()
            read_errors: list[Exception] = []

            def reader_loop() -> None:
                while not stop.is_set():
                    try:
                        m = committer.load_manifest(branch="main")
                        if m is not None:
                            self.assertGreaterEqual(m.version, 1)
                    except Exception as exc:  # pragma: no cover - regression check
                        read_errors.append(exc)
                        return

            readers = [threading.Thread(target=reader_loop) for _ in range(4)]
            for t in readers:
                t.start()

            def writer_fn(wid: int) -> None:
                for step in range(4):
                    frag = committer.stage_immutable_fragment(
                        f"storm-w{wid}-s{step}".encode("utf-8"),
                        row_count=10,
                        fragment_id=f"w{wid}s{step}",
                    )
                    committer.commit_with_retry([frag], max_retries=256)

            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                    list(pool.map(writer_fn, range(12)))
            finally:
                stop.set()
                for t in readers:
                    t.join(timeout=5)

            self.assertEqual(read_errors, [])
            head = committer.load_manifest(branch="main")
            self.assertIsNotNone(head)
            assert head is not None
            self.assertEqual(head.version, 1 + 12 * 4)
            self.assertEqual(len(head.fragments), 1 + 12 * 4)
            # No stray temp files left behind
            vdir = Path(td) / "lance" / "storm_ds" / "_versions"
            self.assertEqual([p.name for p in vdir.glob("*.tmp-*")], [])


if __name__ == "__main__":
    unittest.main()
