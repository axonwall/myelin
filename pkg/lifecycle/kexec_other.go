//go:build !linux || (!amd64 && !arm64)

package lifecycle

const sysKexecFileLoad uintptr = 0
