package lifecycle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/verify"
)

const (
	StageIdle          = "IDLE"
	StageStaged        = "STAGED"
	StageTransitioning = "TRANSITIONING"
	StagePendingCommit = "PENDING_COMMIT"
	StageCommitted     = "COMMITTED"
	StageRolledBack    = "ROLLED_BACK"

	KexecFileUnload      uintptr = 0x00000001
	KexecFileNoInitramfs uintptr = 0x00000004
	LinuxRebootCmdKexec  int     = 0x45584543
)

// StateRecord persists the atomic update state machine atomically at mode 0600.
type StateRecord struct {
	Stage                 string `json:"stage"`
	Layout                string `json:"layout"`
	ActiveTarget          string `json:"activeTarget"`
	StagedTarget          string `json:"stagedTarget,omitempty"`
	StagedSHA256          string `json:"stagedSha256,omitempty"`
	LastMode              string `json:"lastMode,omitempty"`
	ConsecutiveKexecCount int    `json:"consecutiveKexecCount"`
	UpdatedAt             string `json:"updatedAt"`
}

// Manager coordinates staging, transition, commit-confirm, and rollback.
type Manager struct {
	KexecLoad     func(kernelFd, initrdFd int, cmdline string, flags uintptr) error
	Reboot        func(cmd int) error
	HealthCheck   func() error
	HealthTimeout time.Duration
}

func (m *Manager) healthTimeout() time.Duration {
	if m.HealthTimeout > 0 {
		return m.HealthTimeout
	}
	return time.Duration(HealthTimeoutSec) * time.Second
}

// DefaultManager returns a Manager backed by real Linux syscalls.
func DefaultManager() *Manager {
	return &Manager{
		KexecLoad:   DefaultKexecFileLoad,
		Reboot:      syscall.Reboot,
		HealthCheck: func() error { return nil },
	}
}

// DefaultKexecFileLoad validates cmdline lockdown invariants and invokes kexec_file_load(2).
func DefaultKexecFileLoad(kernelFd, initrdFd int, cmdline string, flags uintptr) error {
	if sysKexecFileLoad == 0 {
		return manifest.NewExitError(manifest.ExitRuntimeError, "kexec_file_load is unsupported on this architecture/OS")
	}
	if flags&KexecFileUnload == 0 {
		if err := ValidateKexecCmdline(cmdline); err != nil {
			return err
		}
	}
	cbytes, err := syscall.BytePtrFromString(cmdline)
	if err != nil {
		return manifest.NewExitError(manifest.ExitValidation, "Validation error: invalid kexec cmdline: %v", err)
	}
	_, _, errno := syscall.Syscall6(
		sysKexecFileLoad,
		uintptr(kernelFd),
		uintptr(initrdFd),
		uintptr(len(cmdline)+1),
		bytePtrUintptr(cbytes),
		flags,
		0,
	)
	if errno != 0 {
		return manifest.NewExitError(manifest.ExitRuntimeError, "kexec_file_load failed: %v", errno)
	}
	return nil
}

// LoadStateRecord loads a persisted StateRecord JSON file (returning IDLE if absent).
func LoadStateRecord(path string) (*StateRecord, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &StateRecord{Stage: StageIdle}, nil
	}
	if err != nil {
		return nil, manifest.NewExitError(manifest.ExitRuntimeError, "read state record %s: %v", path, err)
	}
	var rec StateRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, manifest.NewExitError(manifest.ExitValidation, "parse state record %s: %v", path, err)
	}
	if rec.Stage == "" {
		rec.Stage = StageIdle
	}
	return &rec, nil
}

// SaveStateRecord writes rec atomically with mode 0600.
func SaveStateRecord(path string, rec *StateRecord) error {
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// StageUpdate verifies an artifact fail-closed before marking Stage=STAGED.
func (m *Manager) StageUpdate(rec *StateRecord, art manifest.Artifact, target, localPath, sigPath, pubKeyPath string) error {
	if rec.Stage != StageIdle && rec.Stage != StageCommitted && rec.Stage != StageRolledBack {
		return manifest.NewExitError(manifest.ExitRuntimeError, "cannot stage update while lifecycle stage is %s", rec.Stage)
	}
	if err := verify.VerifyArtifact(art, localPath, sigPath, pubKeyPath); err != nil {
		return err
	}
	rec.Stage = StageStaged
	rec.StagedTarget = target
	rec.StagedSHA256 = art.SHA256
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return nil
}

// Commit promotes StagedTarget -> ActiveTarget only when Stage == PENDING_COMMIT and health passes.
func (m *Manager) Commit(rec *StateRecord) error {
	if rec.Stage != StagePendingCommit {
		return manifest.NewExitError(manifest.ExitRuntimeError, "refusing commit: host stage is %s (must be PENDING_COMMIT)", rec.Stage)
	}
	if m.HealthCheck != nil {
		if err := m.runHealthCheck(); err != nil {
			return manifest.NewExitError(manifest.ExitRuntimeError, "commit health gate failed: %v", err)
		}
	}
	rec.ActiveTarget = rec.StagedTarget
	rec.StagedTarget = ""
	rec.StagedSHA256 = ""
	if rec.LastMode == "kexec" {
		rec.ConsecutiveKexecCount++
	} else {
		rec.ConsecutiveKexecCount = 0
	}
	rec.Stage = StageCommitted
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return nil
}

func (m *Manager) runHealthCheck() error {
	timeout := m.healthTimeout()
	done := make(chan error, 1)
	go func() {
		done <- m.HealthCheck()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return manifest.NewExitError(manifest.ExitRuntimeError, "health check timed out after %s", timeout)
	}
}

// Rollback restores previousTarget and clears any pending/staged target.
func (m *Manager) Rollback(rec *StateRecord, previousTarget string) error {
	if previousTarget == "" {
		return manifest.NewExitError(manifest.ExitValidation, "Validation error: rollback requires non-empty --previous target")
	}
	if rec.Stage != StagePendingCommit && rec.Stage != StageCommitted && rec.Stage != StageStaged {
		return manifest.NewExitError(manifest.ExitRuntimeError, "cannot rollback from lifecycle stage %s", rec.Stage)
	}
	rec.ActiveTarget = previousTarget
	rec.StagedTarget = ""
	rec.StagedSHA256 = ""
	rec.Stage = StageRolledBack
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return nil
}
