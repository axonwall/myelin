package lifecycle

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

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
