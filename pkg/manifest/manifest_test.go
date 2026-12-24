package manifest

import "testing"

func TestLoadManifestsAndAliases(t *testing.T) {
	for _, f := range []string{"../../testdata/axonwall-uki.yaml", "../../testdata/axonwall-appliance.yaml", "../../testdata/eluvixos-server.yaml"} {
		if _, err := LoadManifest(f); err != nil {
			t.Fatalf("LoadManifest(%s) failed: %v", f, err)
		}
	}
	if _, err := LoadManifest("../../testdata/invalid-missing-sha.yaml"); ExitCode(err) != ExitValidation {
		t.Fatalf("expected ExitValidation (2), got %v", err)
	}
	if NormalizeLayout("rolling") != "ext4-root" || NormalizeLayout("btrfs") != "btrfs-snapper" || NormalizeLayout("zbm") != "zfs-zbm" {
		t.Fatalf("unexpected layout alias normalization")
	}
}

func TestRejectInlineSecrets(t *testing.T) {
	raw := []byte("apiVersion: myelin.axonwall.io/v1alpha1\nkind: InstallPlan\nedition: axonwall\nlayout: zfs-zbm\nidentity:\n  adminPassword: secret\n")
	if _, err := ParseInstallPlan(raw); ExitCode(err) != ExitValidation {
		t.Fatalf("expected ExitValidation for inline secret, got %v", err)
	}
}
