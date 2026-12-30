"""Optimistic versioned Lance commits & O(1) isolated dataset branching (`INV-S48`, `INV-SEC14`).

Enforces WORM append-only fragment persistence strictly before conditional atomic
manifest creation (`O_CREAT | O_EXCL`, mirroring S3/R2 `If-None-Match: *`) so
concurrent multi-sandbox writers never overwrite or corrupt `main`, and PR/Agent
evaluation branches inherit parent fragments zero-copy while isolating new commits.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .layout import DEFAULT_BRANCH, validate_lake_identifier


class OptimisticVersionConflictError(RuntimeError):
    """Raised when conditional atomic manifest creation detects a concurrent commit."""

    def __init__(self, target_version: int, branch: str) -> None:
        super().__init__(
            f"optimistic version conflict on branch {branch!r}: version {target_version} already committed"
        )
        self.target_version = target_version
        self.branch = branch


@dataclass(frozen=True)
class FragmentEntry:
    fragment_id: str
    relative_path: str
    size_bytes: int
    sha256: str
    row_count: int
    origin_branch: str = DEFAULT_BRANCH

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fragment_id": self.fragment_id,
            "relative_path": self.relative_path,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "row_count": self.row_count,
            "origin_branch": self.origin_branch,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FragmentEntry":
        return cls(
            fragment_id=str(data["fragment_id"]),
            relative_path=str(data["relative_path"]),
            size_bytes=int(data["size_bytes"]),
            sha256=str(data["sha256"]),
            row_count=int(data["row_count"]),
            origin_branch=str(data.get("origin_branch", DEFAULT_BRANCH)),
        )


@dataclass(frozen=True)
class LanceVersionManifest:
    schema_version: int
    dataset: str
    branch: str
    version: int
    parent_version: int
    base_main_version: Optional[int]
    fragments: Tuple[FragmentEntry, ...]
    committed_at_ms: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "dataset": self.dataset,
            "branch": self.branch,
            "version": self.version,
            "parent_version": self.parent_version,
            "base_main_version": self.base_main_version,
            "fragments": [f.to_dict() for f in self.fragments],
            "committed_at_ms": self.committed_at_ms,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LanceVersionManifest":
        return cls(
            schema_version=int(data["schema_version"]),
            dataset=str(data["dataset"]),
            branch=str(data["branch"]),
            version=int(data["version"]),
            parent_version=int(data["parent_version"]),
            base_main_version=(
                int(data["base_main_version"]) if data.get("base_main_version") is not None else None
            ),
            fragments=tuple(FragmentEntry.from_dict(f) for f in data.get("fragments", [])),
            committed_at_ms=int(data["committed_at_ms"]),
        )


@dataclass(frozen=True)
class LanceBranchMetadata:
    branch: str
    base_main_version: int
    created_at_ms: int


def _write_worm_exclusive(path: Path, payload: bytes) -> None:
    """Create a WORM file atomically without exposing a 0-byte or partial file.

    Stages the complete payload + ``fsync()`` into a hidden sibling temp file,
    then publishes via ``os.link(tmp, path)`` so concurrent readers never observe
    a half-written manifest while preserving strict non-overwrite ``EEXIST``
    semantics (mirroring object-store ``If-None-Match: *``).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.tmp-{os.getpid()}-{uuid.uuid4().hex}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(str(tmp_path), flags, 0o644)
    try:
        try:
            view = memoryview(payload)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(str(tmp_path), str(path))
        except FileExistsError:
            raise
        except OSError as exc:
            if exc.errno == errno.EEXIST:
                raise FileExistsError(str(path)) from exc
            raise
    finally:
        try:
            os.unlink(str(tmp_path))
        except FileNotFoundError:
            pass


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class OptimisticLanceBranchCommitter:
    """Crash-safe WORM Lance dataset committer supporting concurrent optimistic CAS & O(1) branches.

    Directory layout (mirrors OSS/R2 `lake/<tenant>/<lake_id>/`):
    - `<root>/lance/<dataset>/data/<fragment_id>.lance` (immutable main fragments)
    - `<root>/lance/<dataset>/_versions/<version>.manifest.json` (WORM conditional manifests)
    - `<root>/lance_branches/<branch>/<dataset>/branch.meta.json` (base main version pin)
    - `<root>/lance_branches/<branch>/<dataset>/data/<fragment_id>.lance` (isolated branch fragments)
    - `<root>/lance_branches/<branch>/<dataset>/_versions/<version>.manifest.json` (isolated manifests)
    """

    def __init__(self, lake_root: Path, dataset: str) -> None:
        validate_lake_identifier("dataset", dataset)
        self.lake_root = Path(lake_root)
        self.dataset = dataset

    def _dataset_dir(self, branch: str = DEFAULT_BRANCH) -> Path:
        validate_lake_identifier("branch", branch)
        if branch == DEFAULT_BRANCH:
            return self.lake_root / "lance" / self.dataset
        return self.lake_root / "lance_branches" / branch / self.dataset

    def _versions_dir(self, branch: str = DEFAULT_BRANCH) -> Path:
        return self._dataset_dir(branch) / "_versions"

    def _data_dir(self, branch: str = DEFAULT_BRANCH) -> Path:
        return self._dataset_dir(branch) / "data"

    def latest_version(self, branch: str = DEFAULT_BRANCH) -> int:
        vdir = self._versions_dir(branch)
        if not vdir.is_dir():
            return 0
        versions = []
        for p in vdir.iterdir():
            if p.name.endswith(".manifest.json"):
                stem = p.name[: -len(".manifest.json")]
                if stem.isdigit():
                    versions.append(int(stem))
        return max(versions) if versions else 0

    def load_manifest(
        self, version: Optional[int] = None, *, branch: str = DEFAULT_BRANCH
    ) -> Optional[LanceVersionManifest]:
        target = self.latest_version(branch) if version is None else version
        if target <= 0:
            return None
        mpath = self._versions_dir(branch) / f"{target}.manifest.json"
        if not mpath.is_file():
            return None
        return LanceVersionManifest.from_dict(json.loads(mpath.read_text(encoding="utf-8")))

    def create_branch(
        self, branch: str, *, base_main_version: Optional[int] = None
    ) -> LanceBranchMetadata:
        """Create an O(1) isolated dataset branch referencing `main` at `base_main_version`."""
        validate_lake_identifier("branch", branch)
        if branch == DEFAULT_BRANCH:
            raise ValueError("cannot create branch named 'main'")
        pinned_main = self.latest_version(DEFAULT_BRANCH) if base_main_version is None else base_main_version
        if pinned_main <= 0:
            raise ValueError("cannot fork branch before main has at least version 1")
        parent_manifest = self.load_manifest(pinned_main, branch=DEFAULT_BRANCH)
        if parent_manifest is None:
            raise FileNotFoundError(f"main version {pinned_main} manifest not found")

        meta = LanceBranchMetadata(
            branch=branch,
            base_main_version=pinned_main,
            created_at_ms=int(time.time() * 1000),
        )
        bdir = self._dataset_dir(branch)
        meta_payload = json.dumps(
            {
                "branch": meta.branch,
                "base_main_version": meta.base_main_version,
                "created_at_ms": meta.created_at_ms,
            },
            sort_keys=True,
        ).encode("utf-8")
        _write_worm_exclusive(bdir / "branch.meta.json", meta_payload)

        # Seed branch version 1 referencing parent immutable fragments zero-copy!
        seed_manifest = LanceVersionManifest(
            schema_version=1,
            dataset=self.dataset,
            branch=branch,
            version=1,
            parent_version=0,
            base_main_version=pinned_main,
            fragments=parent_manifest.fragments,
            committed_at_ms=meta.created_at_ms,
        )
        _write_worm_exclusive(
            self._versions_dir(branch) / "1.manifest.json",
            json.dumps(seed_manifest.to_dict(), sort_keys=True, indent=2).encode("utf-8"),
        )
        return meta

    def stage_immutable_fragment(
        self,
        payload: bytes,
        *,
        row_count: int,
        branch: str = DEFAULT_BRANCH,
        fragment_id: Optional[str] = None,
    ) -> FragmentEntry:
        """Persist an immutable `.lance` fragment strictly before manifest publication (INV-S48)."""
        validate_lake_identifier("branch", branch)
        if row_count < 0:
            raise ValueError("row_count must be non-negative")
        fid = fragment_id or f"frag-{uuid.uuid4().hex[:16]}"
        validate_lake_identifier("fragment_id", fid)
        digest = _sha256_hex(payload)
        rel = (
            f"lance/{self.dataset}/data/{fid}.lance"
            if branch == DEFAULT_BRANCH
            else f"lance_branches/{branch}/{self.dataset}/data/{fid}.lance"
        )
        abs_path = self.lake_root / rel
        _write_worm_exclusive(abs_path, payload)
        return FragmentEntry(
            fragment_id=fid,
            relative_path=rel,
            size_bytes=len(payload),
            sha256=digest,
            row_count=row_count,
            origin_branch=branch,
        )

    def try_commit_manifest(
        self,
        new_fragments: Sequence[FragmentEntry],
        *,
        expected_base_version: int,
        branch: str = DEFAULT_BRANCH,
    ) -> LanceVersionManifest:
        """Atomically commit `expected_base_version + 1` via conditional WORM create (INV-S48)."""
        validate_lake_identifier("branch", branch)
        if expected_base_version < 0:
            raise ValueError("expected_base_version must be >= 0")

        # Verify every new fragment exists on disk & matches SHA-256 strictly BEFORE manifest!
        for frag in new_fragments:
            fpath = self.lake_root / frag.relative_path
            if not fpath.is_file():
                raise FileNotFoundError(f"staged fragment missing before manifest commit: {frag.relative_path}")
            raw = fpath.read_bytes()
            if _sha256_hex(raw) != frag.sha256 or len(raw) != frag.size_bytes:
                raise IOError(f"staged fragment integrity mismatch: {frag.relative_path}")

        prior_fragments: List[FragmentEntry] = []
        base_main: Optional[int] = None
        if expected_base_version > 0:
            prior = self.load_manifest(expected_base_version, branch=branch)
            if prior is None:
                raise FileNotFoundError(
                    f"expected base version {expected_base_version} missing on branch {branch!r}"
                )
            prior_fragments = list(prior.fragments)
            base_main = prior.base_main_version
        elif branch != DEFAULT_BRANCH:
            raise ValueError("isolated branches must be created via create_branch() first")

        target_ver = expected_base_version + 1
        manifest = LanceVersionManifest(
            schema_version=1,
            dataset=self.dataset,
            branch=branch,
            version=target_ver,
            parent_version=expected_base_version,
            base_main_version=base_main,
            fragments=tuple(prior_fragments + list(new_fragments)),
            committed_at_ms=int(time.time() * 1000),
        )
        mpath = self._versions_dir(branch) / f"{target_ver}.manifest.json"
        try:
            _write_worm_exclusive(
                mpath,
                json.dumps(manifest.to_dict(), sort_keys=True, indent=2).encode("utf-8"),
            )
        except FileExistsError as exc:
            raise OptimisticVersionConflictError(target_ver, branch) from exc
        return manifest

    def commit_with_retry(
        self,
        new_fragments: Sequence[FragmentEntry],
        *,
        branch: str = DEFAULT_BRANCH,
        max_retries: int = 16,
        on_conflict: Optional[Callable[[int], None]] = None,
    ) -> Tuple[LanceVersionManifest, int]:
        """Optimistically commit `new_fragments`, retrying cleanly on concurrent version conflicts."""
        conflicts = 0
        for _ in range(max_retries + 1):
            base = self.latest_version(branch)
            try:
                m = self.try_commit_manifest(
                    new_fragments, expected_base_version=base, branch=branch
                )
                return m, conflicts
            except OptimisticVersionConflictError as err:
                conflicts += 1
                if on_conflict is not None:
                    on_conflict(err.target_version)
        raise OptimisticVersionConflictError(self.latest_version(branch) + 1, branch)

    def read_verified_fragments(
        self, *, branch: str = DEFAULT_BRANCH, version: Optional[int] = None
    ) -> List[Tuple[FragmentEntry, bytes]]:
        """Read and SHA-256-verify all immutable fragments visible at `(branch, version)`."""
        manifest = self.load_manifest(version, branch=branch)
        if manifest is None:
            return []
        out: List[Tuple[FragmentEntry, bytes]] = []
        for frag in manifest.fragments:
            raw = (self.lake_root / frag.relative_path).read_bytes()
            if _sha256_hex(raw) != frag.sha256:
                raise IOError(f"fragment SHA-256 corruption detected: {frag.relative_path}")
            out.append((frag, raw))
        return out
