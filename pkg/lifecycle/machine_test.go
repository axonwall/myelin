package lifecycle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/axonwall/myelin/pkg/manifest"
)

func TestStateMachineHappyPathAndGuards(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("signed-axonwall-0283")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])
	artPath := filepath.Join(dir, "update.bin")
	_ = os.WriteFile(artPath, payload, 0o600)

	art := manifest.Artifact{ID: "u", URI: "file://" + artPath, SHA256: hexSum}
	mgr := &Manager{HealthCheck: func() error { return nil }}

	rec := &StateRecord{Stage: StageIdle, ActiveTarget: "slot-a", ConsecutiveKexecCount: 1}
	// Commit before PENDING_COMMIT must fail closed.
	if err := mgr.Commit(rec); manifest.ExitCode(err) != manifest.ExitRuntimeError {
		t.Fatalf("expected exit 1 committing from IDLE, got %v", err)
	}

	// Stage with bad sha256 must fail closed with exit 4.
	badArt := art
	badArt.SHA256 = hex.EncodeToString(make([]byte, 32))
	if err := mgr.StageUpdate(rec, badArt, "slot-b", artPath, "", ""); manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected exit 4 on bad sha256, got %v", err)
	}

	// Stage validly.
	if err := mgr.StageUpdate(rec, art, "slot-b", artPath, "", ""); err != nil {
		t.Fatalf("StageUpdate failed: %v", err)
	}
	if rec.Stage != StageStaged || rec.ActiveTarget != "slot-a" {
		t.Fatalf("permanent ActiveTarget must stay untouched during STAGED: %+v", rec)
	}

	// Transition -> PENDING_COMMIT -> Commit (kexec increments counter).
	rec.Stage = StagePendingCommit
	rec.LastMode = "kexec"
	if err := mgr.Commit(rec); err != nil {
		t.Fatalf("Commit failed: %v", err)
	}
	if rec.Stage != StageCommitted || rec.ActiveTarget != "slot-b" || rec.ConsecutiveKexecCount != 2 {
		t.Fatalf("unexpected committed record: %+v", rec)
	}

	// Warm-boot commit resets counter to 0.
	_ = mgr.StageUpdate(rec, art, "slot-a", artPath, "", "")
	rec.Stage = StagePendingCommit
	rec.LastMode = "warm-boot"
	if err := mgr.Commit(rec); err != nil || rec.ConsecutiveKexecCount != 0 {
		t.Fatalf("expected warm-boot commit to reset counter, got rec=%+v err=%v", rec, err)
	}

	// Rollback restores previous target.
	if err := mgr.Rollback(rec, "slot-b"); err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	if rec.Stage != StageRolledBack || rec.ActiveTarget != "slot-b" {
		t.Fatalf("unexpected rollback record: %+v", rec)
	}
}

func TestHardenedKexecDefaultsAndRollbackOnFailedHealthCheck(t *testing.T) {
	if HealthTimeoutSec != 180 {
		t.Fatalf("expected HealthTimeoutSec=180, got %d", HealthTimeoutSec)
	}
	if MaxConsecutiveKexec != 5 {
		t.Fatalf("expected MaxConsecutiveKexec=5, got %d", MaxConsecutiveKexec)
	}

	// Default MaxConsecutiveKexec=5 enforces warm-boot once count reaches 5.
	under := HostBootState{Version: "0.28.2", Layout: "ab", ConsecutiveKexecCount: MaxConsecutiveKexec - 1}
	if got := ClassifyTransition(under, UpdateSpec{Target: "slot-b"}); got.Mode != "kexec" {
		t.Fatalf("expected kexec below limit, got %+v", got)
	}
	atLimit := HostBootState{Version: "0.28.2", Layout: "ab", ConsecutiveKexecCount: MaxConsecutiveKexec}
	if got := ClassifyTransition(atLimit, UpdateSpec{Target: "slot-b"}); got.Mode != "warm-boot" || !slices.Contains(got.Reasons, "consecutiveKexecLimitReached") {
		t.Fatalf("expected warm-boot at consecutive kexec limit, got %+v", got)
	}

	// Simulated failed health check must fail closed, preserve ActiveTarget, and allow rollback.
	rec := &StateRecord{
		Stage:                 StagePendingCommit,
		Layout:                "ab",
		ActiveTarget:          "slot-a",
		StagedTarget:          "slot-b",
		StagedSHA256:          "deadbeef",
		LastMode:              "kexec",
		ConsecutiveKexecCount: 2,
	}
	mgr := &Manager{
		HealthCheck: func() error { return errors.New("gateway health probe 503") },
	}
	if mgr.healthTimeout() != 180*time.Second {
		t.Fatalf("expected default manager healthTimeout=180s, got %s", mgr.healthTimeout())
	}
	if err := mgr.Commit(rec); manifest.ExitCode(err) != manifest.ExitRuntimeError {
		t.Fatalf("expected exit 1 on failed health check, got %v", err)
	}
	if rec.Stage != StagePendingCommit || rec.ActiveTarget != "slot-a" || rec.ConsecutiveKexecCount != 2 {
		t.Fatalf("failed Commit must not mutate active target or counter: %+v", rec)
	}
	if err := mgr.Rollback(rec, "slot-a"); err != nil {
		t.Fatalf("Rollback after failed health check failed: %v", err)
	}
	if rec.Stage != StageRolledBack || rec.ActiveTarget != "slot-a" || rec.StagedTarget != "" || rec.StagedSHA256 != "" {
		t.Fatalf("unexpected record after rollback: %+v", rec)
	}

	// Simulated health check timeout must fail closed.
	slowDone := make(chan struct{})
	timeoutMgr := &Manager{
		HealthTimeout: 30 * time.Millisecond,
		HealthCheck: func() error {
			<-slowDone
			return nil
		},
	}
	rec.Stage = StagePendingCommit
	rec.StagedTarget = "slot-b"
	err := timeoutMgr.Commit(rec)
	close(slowDone)
	if manifest.ExitCode(err) != manifest.ExitRuntimeError {
		t.Fatalf("expected exit 1 on health check timeout, got %v", err)
	}
}
