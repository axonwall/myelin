package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/axonwall/myelin/pkg/manifest"
)

const testPresetYAML = `apiVersion: myelin.axonwall.io/v1alpha1
kind: InstallPreset
metadata:
  id: lab-ztp-node
  title: "Lab ZTP Edge Node"
  default: true
plan:
  apiVersion: myelin.axonwall.io/v1alpha1
  kind: InstallPlan
  edition: edge-uki
  layout: uki-dual-esp
  wipePolicy: allow-wipe-existing
  identity:
    hostname: lab-node-01
  ukiHub:
    server: wss://10.46.49.2:2966/ws/satellite
    satelliteId: lab-node-01
    ztpTokenRef: /run/myelin/lab.ztp.token
    caCertFile: /run/myelin/ca.crt
`

func writeTestEd25519Keypair(t *testing.T, dir string) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pubPath := filepath.Join(dir, "preset-signing-pub.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(pubPath, pemBytes, 0o644); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	return priv, pubPath
}

func writeNVMePlanFixture(t *testing.T, dir, diskPath string) (string, string) {
	t.Helper()
	planPath := filepath.Join(dir, "plan.yaml")
	planYAML := "apiVersion: myelin.axonwall.io/v1alpha1\n" +
		"kind: InstallPlan\n" +
		"edition: edge-uki\n" +
		"layout: uki-dual-esp\n" +
		"wipePolicy: allow-wipe-existing\n" +
		"disks: { system: [" + diskPath + "] }\n"
	if err := os.WriteFile(planPath, []byte(planYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	probePath := filepath.Join(dir, "probe.json")
	probeJSON := `{"hostRAMMB": 2048, "uefi": true, "disks": [{"path": "` + diskPath + `", "sizeMB": 16384}]}`
	if err := os.WriteFile(probePath, []byte(probeJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	return planPath, probePath
}

func TestVersionIs040(t *testing.T) {
	if version != "0.4.0" {
		t.Fatalf("expected version 0.4.0, got %q", version)
	}
}

func TestResolveAllowedDisksPrecedence(t *testing.T) {
	got := resolveAllowedDisks(" /dev/nvme0n1 , , /dev/sda ", "/dev/sdb", "quiet myelin.allowed_disks=/dev/sdc")
	if len(got) != 2 || got[0] != "/dev/nvme0n1" || got[1] != "/dev/sda" {
		t.Fatalf("expected flag values, got %v", got)
	}
	got = resolveAllowedDisks("", " /dev/nvme0n1, /dev/nvme1n1 ", "myelin.allowed_disks=/dev/sdc")
	if len(got) != 2 || got[0] != "/dev/nvme0n1" || got[1] != "/dev/nvme1n1" {
		t.Fatalf("expected env values, got %v", got)
	}
	got = resolveAllowedDisks("", "", "console=ttyS0 myelin.allowed_disks=/dev/nvme0n1,/dev/vda quiet")
	if len(got) != 2 || got[0] != "/dev/nvme0n1" || got[1] != "/dev/vda" {
		t.Fatalf("expected cmdline values, got %v", got)
	}
	if got = resolveAllowedDisks("", "", ""); len(got) != 0 {
		t.Fatalf("expected empty slice, got %v", got)
	}
}

func TestRunPresetSignatureVerification(t *testing.T) {
	dir := t.TempDir()
	priv, pubPath := writeTestEd25519Keypair(t, dir)

	presetPath := filepath.Join(dir, "node.yaml")
	if err := os.WriteFile(presetPath, []byte(testPresetYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	// Unsigned preset rejected when --require-signed is passed without --allow-unsigned-lab.
	err := runPreset([]string{"validate", presetPath, "--preset-pubkey", pubPath, "--require-signed"})
	if manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected ExitVerifyError for unsigned preset with --require-signed, got %v", err)
	}

	// Unsigned preset rejected when --preset-pubkey is passed without --allow-unsigned-lab.
	err = runPreset([]string{"validate", presetPath, "--preset-pubkey", pubPath})
	if manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected ExitVerifyError for unsigned preset with --preset-pubkey, got %v", err)
	}

	// Unsigned preset accepted when --allow-unsigned-lab is explicitly set and .sig is absent.
	if err := runPreset([]string{"validate", presetPath, "--preset-pubkey", pubPath, "--allow-unsigned-lab"}); err != nil {
		t.Fatalf("expected unsigned preset allowed with --allow-unsigned-lab, got %v", err)
	}

	// Valid Ed25519-signed preset accepted by both validate and inspect.
	sig := ed25519.Sign(priv, []byte(testPresetYAML))
	sigPath := presetPath + ".sig"
	if err := os.WriteFile(sigPath, sig, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runPreset([]string{"validate", presetPath, "--preset-pubkey", pubPath, "--require-signed"}); err != nil {
		t.Fatalf("expected valid signed preset to pass validate, got %v", err)
	}
	if err := runPreset([]string{"inspect", "--preset-pubkey", pubPath, "--sig", sigPath, presetPath}); err != nil {
		t.Fatalf("expected valid signed preset to pass inspect, got %v", err)
	}

	// Tampered preset rejected even with --allow-unsigned-lab.
	if err := os.WriteFile(presetPath, []byte(testPresetYAML+"\n# tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = runPreset([]string{"validate", presetPath, "--preset-pubkey", pubPath, "--allow-unsigned-lab"})
	if manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected ExitVerifyError for tampered preset even with --allow-unsigned-lab, got %v", err)
	}
}

func TestRunWizardUnattendedRequiresSignedPreset(t *testing.T) {
	dir := t.TempDir()
	priv, pubPath := writeTestEd25519Keypair(t, dir)
	presetDir := filepath.Join(dir, "presets")
	if err := os.MkdirAll(presetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	presetPath := filepath.Join(presetDir, "node.yaml")
	if err := os.WriteFile(presetPath, []byte(testPresetYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	manifestPath := filepath.Join("..", "..", "testdata", "axonwall-uki.yaml")

	// Unattended ZTP wizard fails closed on unsigned preset without --allow-unsigned-lab.
	err := runWizard([]string{
		"--manifest", manifestPath,
		"--preset-dir", presetDir,
		"--preset-pubkey", pubPath,
		"--autoinstall-preset", "lab-ztp-node",
	})
	if manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected ExitVerifyError in unattended wizard for unsigned preset, got %v", err)
	}

	// Tampered signature also fails closed even with --allow-unsigned-lab.
	if err := os.WriteFile(presetPath+".sig", ed25519.Sign(priv, []byte("wrong")), 0o644); err != nil {
		t.Fatal(err)
	}
	err = runWizard([]string{
		"--manifest", manifestPath,
		"--preset-dir", presetDir,
		"--preset-pubkey", pubPath,
		"--autoinstall-preset", "lab-ztp-node",
		"--allow-unsigned-lab",
	})
	if manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected ExitVerifyError in unattended wizard for invalid signature, got %v", err)
	}
}

func TestRunApplyDiskAllowlistGates(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join("..", "..", "testdata", "axonwall-uki.yaml")
	planPath, probePath := writeNVMePlanFixture(t, dir, "/dev/nvme1n1")

	t.Setenv("MYELIN_ALLOWED_DISKS", "")

	// --require-allowed-disks fails closed when --allowed-disks and env are omitted.
	err := runApply([]string{
		"--manifest", manifestPath,
		"--config", planPath,
		"--probe-fixture", probePath,
		"--dry-run",
		"--require-allowed-disks",
	})
	if manifest.ExitCode(err) != manifest.ExitSafetyRefuse {
		t.Fatalf("expected ExitSafetyRefuse when --require-allowed-disks lacks allowlist, got %v", err)
	}

	// Plan targeting /dev/nvme1n1 refused when --allowed-disks only permits /dev/nvme0n1.
	err = runApply([]string{
		"--manifest", manifestPath,
		"--config", planPath,
		"--probe-fixture", probePath,
		"--dry-run",
		"--allowed-disks", "/dev/nvme0n1",
	})
	if manifest.ExitCode(err) != manifest.ExitSafetyRefuse {
		t.Fatalf("expected ExitSafetyRefuse when target disk is not in --allowed-disks, got %v", err)
	}

	// MYELIN_ALLOWED_DISKS honored when --allowed-disks is omitted.
	t.Setenv("MYELIN_ALLOWED_DISKS", "/dev/nvme0n1")
	err = runApply([]string{
		"--manifest", manifestPath,
		"--config", planPath,
		"--probe-fixture", probePath,
		"--dry-run",
		"--require-allowed-disks",
	})
	if manifest.ExitCode(err) != manifest.ExitSafetyRefuse {
		t.Fatalf("expected ExitSafetyRefuse when target disk is not in MYELIN_ALLOWED_DISKS, got %v", err)
	}

	// Matching allowlist passes dry-run.
	err = runApply([]string{
		"--manifest", manifestPath,
		"--config", planPath,
		"--probe-fixture", probePath,
		"--dry-run",
		"--allowed-disks", "/dev/nvme1n1",
		"--require-allowed-disks",
	})
	if err != nil {
		t.Fatalf("expected dry-run apply to succeed when target disk is allowlisted, got %v", err)
	}
}
