# Myelin

**Myelin** (`github.com/axonwall/myelin`) is the pure-Go (`CGO_ENABLED=0`), manifest-driven disk provisioner, `StorageGraph` partitioner, and Day-2 lifecycle engine shared by **[Axonwall](https://github.com/axonwall/axonwall)** and **[EluvixOS](https://github.com/Eluvixos/eluvixos)**.

## Specifications

Immutable specifications live in [`axonwall/myelin-spec`](https://github.com/axonwall/myelin-spec) (mounted at `.spec-repo` and symlinked at `SPEC.md` and `specs/`):

- `SPEC.md` — Architecture, exit-code contract (`0..5`), and invariants
- `specs/001-myelin-manifest/spec.md` — `ImageManifest`, `InstallPlan` & Cloud-Init adapter
- `specs/002-myelin-partitioner/spec.md` — `StorageGraph` IR, snapshot-first `64 GiB` + `swap` + remainder `ZFS tank` defaults & custom partitioner
- `specs/003-myelin-lifecycle-updates-kexec/spec.md` — Atomic updates & `live-reload` / `kexec` / `warm-boot` / `cold-boot` classifier

## Build & Verify

```bash
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go build -trimpath -o bin/myelin ./cmd/myelin
./bin/myelin version
repospec verify
```
