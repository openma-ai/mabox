# Object Store Bucket Lifecycle Policies

This directory provides ready-to-apply bucket lifecycle policies for the remote
mabox CAS and checkpoint object store (`storage.backend=object`).

## Bucket Layout

mabox writes three prefixes under the configured bucket:

- `staging/checkpoints/` — temporary checkpoint staging leases written before a
  checkpoint manifest commits. Orphaned leases from crashed or preempted
  workers are safe to expire after 1 day.
- `blobs/sha256/` — immutable content-addressed memory and disk layer blobs
  deduplicated across sandboxes and checkpoints.
- `manifests/` — committed checkpoint manifests referencing active blobs.

> **Important:** Never configure blind TTL deletion rules on `blobs/sha256/` or
> `manifests/`. Immutable CAS blobs are shared across active and paused
> sandboxes and must only be deleted by mabox garbage collection.

## Google Cloud Storage (GCS)

[gcs-lifecycle.json](gcs-lifecycle.json) performs the following actions:

1. Deletes orphaned staging leases under `staging/checkpoints/` after **1 day**.
2. Aborts incomplete multipart uploads after **1 day**.
3. Transitions `blobs/sha256/` from `STANDARD` to `NEARLINE` after **30 days**
   and from `NEARLINE` to `COLDLINE` after **90 days**.

Apply to an existing GCS bucket:

```bash
gcloud storage buckets update gs://YOUR_MABOX_BUCKET \
  --lifecycle-file=deploy/storage-lifecycle/gcs-lifecycle.json
```

Verify the active lifecycle configuration:

```bash
gcloud storage buckets describe gs://YOUR_MABOX_BUCKET \
  --format="json(lifecycle_config)"
```

### GCS Autoclass Alternative

If your bucket uses **GCS Autoclass** (which automatically promotes/demotes
objects based on access patterns without early-deletion charges), do not apply
the `SetStorageClass` rules—GCS rejects `SetStorageClass` lifecycle rules on
Autoclass buckets. Instead, enable Autoclass and keep only the two cleanup
rules (`Delete` on `staging/checkpoints/` and `AbortIncompleteMultipartUpload`):

```bash
gcloud storage buckets update gs://YOUR_MABOX_BUCKET \
  --enable-autoclass \
  --autoclass-terminal-storage-class=NEARLINE
```

## Amazon S3 and S3-Compatible Stores

[s3-lifecycle.json](s3-lifecycle.json) performs the following actions:

1. Expires orphaned staging leases under `staging/checkpoints/` after **1 day**.
2. Aborts incomplete multipart uploads across the bucket after **1 day**.
3. Transitions `blobs/sha256/` immediately (`Days: 0`) to
   `INTELLIGENT_TIERING`, automatically moving cold snapshot chunks to
   Infrequent Access tiers with no retrieval fees.

Apply to an existing S3 bucket:

```bash
aws s3api put-bucket-lifecycle-configuration \
  --bucket YOUR_MABOX_BUCKET \
  --lifecycle-configuration file://deploy/storage-lifecycle/s3-lifecycle.json
```

Verify the active lifecycle configuration:

```bash
aws s3api get-bucket-lifecycle-configuration \
  --bucket YOUR_MABOX_BUCKET
```

For non-AWS S3-compatible stores that do not support `INTELLIGENT_TIERING`,
omit the `transition-cas-blobs-to-intelligent-tiering` rule and retain the two
1-day cleanup rules.
