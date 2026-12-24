# Myelin Agent Engineering Guide

**Myelin** (`github.com/axonwall/myelin`) is a pure-Go (`CGO_ENABLED=0`) manifest-driven disk provisioner, partitioner, and Day-2 lifecycle engine.

## Verification Commands

```bash
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go build -trimpath -o bin/myelin ./cmd/myelin
repospec verify
```

<!-- repospec:start -->
## RepoSpec Immutable Specification Rules (myelin)

1. `SPEC.md`, `specs/`, `.specify/memory/constitution.md`, and `.spec-repo` are governed in `axonwall/myelin-spec`. Do NOT edit them in Code Mode.
2. Verify `./bin/myelin` directly against every worked example in `SPEC.md` and `specs/*/spec.md`.
3. Keep functions cohesive (`<= 80` lines), zero shell interpolation, and fail-closed safety/crypto guards.
<!-- repospec:end -->
