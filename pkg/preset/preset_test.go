package preset

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAndWriteSeedTree(t *testing.T) {
	dir := t.TempDir()
	presetPath := filepath.Join(dir, "astro.yaml")
	secretPath := filepath.Join(dir, "ztp.token")
	caPath := filepath.Join(dir, "ca.crt")

	content := `apiVersion: myelin.axonwall.io/v1alpha1
kind: InstallPreset
metadata:
  id: astro-hoffman-primary
  title: "astro — Hoffman Primary Edge Router"
  default: true
plan:
  apiVersion: myelin.axonwall.io/v1alpha1
  kind: InstallPlan
  edition: edge-uki
  layout: uki-dual-esp
  wipePolicy: allow-wipe-existing
  identity:
    hostname: astro
  ukiHub:
    server: wss://10.46.49.2:2966/ws/satellite
    satelliteId: astro
    ztpTokenRef: /run/myelin/astro.ztp.token
    caCertFile: /run/myelin/ca.crt
  ukiNetwork:
    wanDevice: eth0
    wanAddress: dhcp
    wanCloneMac: "68:1d:ef:31:f4:21"
    lanDevice: eth1
    lanAddress: 10.46.49.1/24
    lanSecondary:
      - 10.46.49.3/24
    dhcpFallback:
      mode: hub-failover
      rangeStart: 10.46.49.150
      rangeEnd: 10.46.49.239
      gateway: 10.46.49.1
      dns: [10.46.49.2, 1.1.1.1]
      failoverAfterSec: 90
`
	if err := os.WriteFile(presetPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretPath, []byte("test-token-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "seed")
	err := WriteSeedTree(outDir, SeedOptions{
		PresetFiles: []string{presetPath},
		SecretFiles: map[string]string{"astro.ztp.token": secretPath},
		CACertFile:  caPath,
	})
	if err != nil {
		t.Fatalf("WriteSeedTree failed: %v", err)
	}
	loaded, err := LoadPresetsFromDir(filepath.Join(outDir, "presets"))
	if err != nil {
		t.Fatalf("LoadPresetsFromDir failed: %v", err)
	}
	if len(loaded) != 1 || loaded[0].Metadata.ID != "astro-hoffman-primary" || !loaded[0].Metadata.Default {
		t.Fatalf("unexpected loaded presets: %+v", loaded)
	}
	st, err := os.Stat(filepath.Join(outDir, "secrets", "astro.ztp.token"))
	if err != nil {
		t.Fatalf("missing staged secret: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 secret perm, got %o", st.Mode().Perm())
	}
}
