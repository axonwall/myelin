package preset

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/axonwall/myelin/pkg/manifest"
)

const samplePresetYAML = `apiVersion: myelin.axonwall.io/v1alpha1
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

func writeEd25519Keypair(t *testing.T, dir string, prefix string) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey failed: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	pubPath := filepath.Join(dir, prefix+".pub.pem")
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	return priv, pubPath
}

func TestVerifyPresetSignatureValidRawAndBase64(t *testing.T) {
	dir := t.TempDir()
	priv, pubPath := writeEd25519Keypair(t, dir, "signer")

	presetPath := filepath.Join(dir, "node.yaml")
	if err := os.WriteFile(presetPath, []byte(samplePresetYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, []byte(samplePresetYAML))

	// Default sidecar path (<preset>.sig) with raw signature bytes.
	defaultSigPath := presetPath + ".sig"
	if err := os.WriteFile(defaultSigPath, sig, 0o644); err != nil {
		t.Fatal(err)
	}
	pr, err := LoadPresetVerified(SignatureVerifyOptions{
		PresetPath:    presetPath,
		PubKeyPEMPath: pubPath,
	})
	if err != nil {
		t.Fatalf("expected valid raw signature to pass, got %v", err)
	}
	if pr.Metadata.ID != "lab-ztp-node" {
		t.Fatalf("unexpected preset metadata ID: %q", pr.Metadata.ID)
	}

	// Explicit SigPath with base64-encoded signature + newline.
	b64SigPath := filepath.Join(dir, "node.sig.b64")
	if err := os.WriteFile(b64SigPath, []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPresetSignature(SignatureVerifyOptions{
		PresetPath:    presetPath,
		SigPath:       b64SigPath,
		PubKeyPEMPath: pubPath,
	}); err != nil {
		t.Fatalf("expected valid base64 signature to pass, got %v", err)
	}
}

func TestVerifyPresetSignatureUnsignedFailClosedAndLabOverride(t *testing.T) {
	dir := t.TempDir()
	_, pubPath := writeEd25519Keypair(t, dir, "signer")

	presetPath := filepath.Join(dir, "unsigned.yaml")
	if err := os.WriteFile(presetPath, []byte(samplePresetYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	// Without lab override: must fail closed with ExitVerifyError.
	err := VerifyPresetSignature(SignatureVerifyOptions{
		PresetPath:    presetPath,
		PubKeyPEMPath: pubPath,
	})
	if manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected ExitVerifyError (%d) for unsigned preset, got %v", manifest.ExitVerifyError, err)
	}

	// With explicit lab override and no signature file: allowed.
	if err := VerifyPresetSignature(SignatureVerifyOptions{
		PresetPath:       presetPath,
		PubKeyPEMPath:    pubPath,
		AllowUnsignedLab: true,
	}); err != nil {
		t.Fatalf("expected AllowUnsignedLab=true to accept missing signature, got %v", err)
	}
}

func TestVerifyPresetSignatureTamperedAndWrongKey(t *testing.T) {
	dir := t.TempDir()
	priv, pubPath := writeEd25519Keypair(t, dir, "signer")
	_, otherPubPath := writeEd25519Keypair(t, dir, "other")

	presetPath := filepath.Join(dir, "node.yaml")
	sigPath := presetPath + ".sig"
	sig := ed25519.Sign(priv, []byte(samplePresetYAML))
	if err := os.WriteFile(sigPath, sig, 0o644); err != nil {
		t.Fatal(err)
	}

	// Tampered preset must fail even when AllowUnsignedLab is true.
	tampered := samplePresetYAML + "\n# tampered\n"
	if err := os.WriteFile(presetPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	err := VerifyPresetSignature(SignatureVerifyOptions{
		PresetPath:       presetPath,
		PubKeyPEMPath:    pubPath,
		AllowUnsignedLab: true,
	})
	if manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected ExitVerifyError for tampered preset even with lab override, got %v", err)
	}

	// Restore original preset and verify wrong public key fails closed.
	if err := os.WriteFile(presetPath, []byte(samplePresetYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	err = VerifyPresetSignature(SignatureVerifyOptions{
		PresetPath:    presetPath,
		PubKeyPEMPath: otherPubPath,
	})
	if manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected ExitVerifyError for wrong public key, got %v", err)
	}

	// Truncated/corrupted signature fails closed.
	if err := os.WriteFile(sigPath, []byte("not-a-valid-signature"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = VerifyPresetSignature(SignatureVerifyOptions{
		PresetPath:    presetPath,
		PubKeyPEMPath: pubPath,
	})
	if manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected ExitVerifyError for corrupted signature, got %v", err)
	}
}

func TestVerifyPresetSignatureRejectsMissingOrNonEd25519Key(t *testing.T) {
	dir := t.TempDir()
	priv, _ := writeEd25519Keypair(t, dir, "signer")

	presetPath := filepath.Join(dir, "node.yaml")
	if err := os.WriteFile(presetPath, []byte(samplePresetYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(presetPath+".sig", ed25519.Sign(priv, []byte(samplePresetYAML)), 0o644); err != nil {
		t.Fatal(err)
	}

	// Missing public key path.
	if err := VerifyPresetSignature(SignatureVerifyOptions{PresetPath: presetPath}); manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected ExitVerifyError for missing pubkey path, got %v", err)
	}

	// Non-Ed25519 (ECDSA) public key must be rejected.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPubPath := filepath.Join(dir, "ecdsa.pub.pem")
	if err := os.WriteFile(ecPubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPresetSignature(SignatureVerifyOptions{
		PresetPath:    presetPath,
		PubKeyPEMPath: ecPubPath,
	}); manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected ExitVerifyError for non-Ed25519 public key, got %v", err)
	}
}
