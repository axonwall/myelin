package lifecycle

import (
	"slices"
	"testing"

	"github.com/axonwall/myelin/pkg/manifest"
)

func TestClassifyTransitionTiers(t *testing.T) {
	base := HostBootState{Version: "0.28.2", Layout: "zfs-zbm", ConsecutiveKexecCount: 1, MaxConsecutiveKexec: 5}
	if got := ClassifyTransition(base, UpdateSpec{ConfigOnly: true}); got.Mode != "live-reload" {
		t.Fatalf("expected live-reload, got %+v", got)
	}
	if got := ClassifyTransition(base, UpdateSpec{Target: "root=ZFS=zroot/ROOT/axonwall-0.28.3"}); got.Mode != "kexec" || got.ConsecutiveKexecAfter != 2 {
		t.Fatalf("expected kexec, got %+v", got)
	}
	tpm := base
	tpm.TPM2LUKSActive = true
	if got := ClassifyTransition(tpm, UpdateSpec{SigningCertChanged: true}); got.Mode != "warm-boot" || !slices.Contains(got.Reasons, "tpm2PcrPolicyChanged") {
		t.Fatalf("expected warm-boot tpm2PcrPolicyChanged, got %+v", got)
	}
	vfio := base
	vfio.LoadedDrivers = []string{"vfio-pci"}
	if got := ClassifyTransition(vfio, UpdateSpec{}); got.Mode != "warm-boot" || !slices.Contains(got.Reasons, "kexecUnsafeDriverActive:vfio-pci") {
		t.Fatalf("expected warm-boot vfio-pci, got %+v", got)
	}
	if got := ClassifyTransition(base, UpdateSpec{NICFirmwareReset: "power-cycle"}); got.Mode != "cold-boot" || !slices.Contains(got.Reasons, "peripheralAuxPowerResetRequired") {
		t.Fatalf("expected cold-boot, got %+v", got)
	}
}

func TestValidateKexecCmdline(t *testing.T) {
	for _, bad := range []string{"quiet lockdown=none", "quiet lockdown=integrity", "quiet lsm=yama,bpf", "axonwall.insecure_bootstrap=1", "init=/bin/sh", "quiet\nreboot"} {
		if err := ValidateKexecCmdline(bad); manifest.ExitCode(err) != manifest.ExitValidation {
			t.Fatalf("expected exit 2 for %q, got %v", bad, err)
		}
	}
}
