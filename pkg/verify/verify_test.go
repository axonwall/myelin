package verify

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/axonwall/myelin/pkg/manifest"
)

func TestVerifySHA256AndDetachedEd25519(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("myelin-verified-artifact-payload")
	p := filepath.Join(dir, "art.bin")
	if err := os.WriteFile(p, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	if err := VerifySHA256(p, hexSum); err != nil {
		t.Fatalf("expected valid sha256, got %v", err)
	}
	if err := VerifySHA256(p, hex.EncodeToString(make([]byte, 32))); manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected exit 4 on sha256 mismatch, got %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "pub.pem")
	_ = os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600)

	sig := ed25519.Sign(priv, payload)
	sigPath := filepath.Join(dir, "art.sig")
	_ = os.WriteFile(sigPath, []byte(base64.StdEncoding.EncodeToString(sig)), 0o600)

	if err := VerifyDetachedSig(p, sigPath, pubPath); err != nil {
		t.Fatalf("expected valid Ed25519 sig, got %v", err)
	}
	_ = os.WriteFile(p, append(payload, '!'), 0o600)
	if err := VerifyDetachedSig(p, sigPath, pubPath); manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected exit 4 on tampered payload, got %v", err)
	}
}

func TestVerifyPEAuthenticodeRejectsUnsignedFile(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "unsigned.efi")
	_ = os.WriteFile(bad, []byte("not-a-pe-file"), 0o600)
	if err := VerifyPEAuthenticodePresent(bad); manifest.ExitCode(err) != manifest.ExitVerifyError {
		t.Fatalf("expected exit 4 on non-PE file, got %v", err)
	}
}
