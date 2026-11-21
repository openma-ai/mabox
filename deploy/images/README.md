# mabox images

The chart uses three image contracts.

- `Dockerfile.control-server` builds the control-only HTTP server. It owns durable control metadata and does not require KVM.
- `Dockerfile.node-agent` builds the Firecracker worker. It requires `/dev/kvm` and can poll the native control server with `serve-control` or expose the framed protocol over TCP with `serve-tcp`.
- `Dockerfile.daemon` builds the embedded single-node daemon. It combines control metadata and a Firecracker runtime.

The kernel, Firecracker binary, and guest rootfs remain deployment artifacts. A
worker mounts or provisions them separately so image updates do not force guest
artifact rebuilds.

## Artifact image

`Dockerfile.artifacts` packages a Firecracker binary, guest kernel, and guest
rootfs into an immutable image. Build it from a directory with exactly these
files:

```bash
docker build \
  -f deploy/images/Dockerfile.artifacts \
  --build-arg ARTIFACT_DIR=. \
  -t us-central1-docker.pkg.dev/PROJECT/mabox/runtime-artifacts:VERSION \
  path/to/artifacts
docker push us-central1-docker.pkg.dev/PROJECT/mabox/runtime-artifacts:VERSION
```

Set `artifacts.mode=image` and pin `artifacts.image.digest` in the cloud Helm
values. The init container verifies that all three files are non-empty before
the node agent starts. The image is used only as a provisioning source and is
not mounted into the guest.

