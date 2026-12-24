package verify

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"debug/pe"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"io"
	"os"
	"strings"

	"github.com/axonwall/myelin/pkg/manifest"
)

const peSecurityDirIndex = 4

// VerifySHA256 streams filePath through SHA-256 and compares against expectedHex fail-closed.
func VerifySHA256(filePath, expectedHex string) error {
	want := strings.ToLower(strings.TrimSpace(expectedHex))
	if len(want) != 64 {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: invalid expected sha256 digest length for %s", filePath)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: open %s: %v", filePath, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: hash %s: %v", filePath, err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: sha256 mismatch for %s (got=%s want=%s)", filePath, got, want)
	}
	return nil
}

// VerifyDetachedSig verifies a raw or base64 detached Ed25519 or RSA signature against pubKeyPEMPath.
func VerifyDetachedSig(filePath, sigPath, pubKeyPEMPath string) error {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: read artifact %s: %v", filePath, err)
	}
	sigRaw, err := os.ReadFile(sigPath)
	if err != nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: read signature %s: %v", sigPath, err)
	}
	pubPEM, err := os.ReadFile(pubKeyPEMPath)
	if err != nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: read public key %s: %v", pubKeyPEMPath, err)
	}
	block, _ := pem.Decode(pubPEM)
	if block == nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: invalid PEM public key %s", pubKeyPEMPath)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: parse public key %s: %v", pubKeyPEMPath, err)
	}
	sig := decodeMaybeBase64(sigRaw)
	digest := sha256.Sum256(data)
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(k, data, sig) {
			return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: Ed25519 signature verification failed for %s", filePath)
		}
		return nil
	case *rsa.PublicKey:
		if err := rsa.VerifyPSS(k, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err == nil {
			return nil
		}
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig); err == nil {
			return nil
		}
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: RSA signature verification failed for %s", filePath)
	default:
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: unsupported public key type %T", pub)
	}
}

// VerifyPEAuthenticodePresent confirms a PE/COFF EFI image carries an in-bounds security directory table.
func VerifyPEAuthenticodePresent(efiPath string) error {
	st, err := os.Stat(efiPath)
	if err != nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: stat EFI %s: %v", efiPath, err)
	}
	peFile, err := pe.Open(efiPath)
	if err != nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: invalid PE/COFF EFI image %s: %v", efiPath, err)
	}
	defer peFile.Close()
	var dd pe.DataDirectory
	switch oh := peFile.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		if len(oh.DataDirectory) > peSecurityDirIndex {
			dd = oh.DataDirectory[peSecurityDirIndex]
		}
	case *pe.OptionalHeader32:
		if len(oh.DataDirectory) > peSecurityDirIndex {
			dd = oh.DataDirectory[peSecurityDirIndex]
		}
	default:
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: missing PE optional header in %s", efiPath)
	}
	if dd.VirtualAddress == 0 || dd.Size == 0 {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: PE/COFF Authenticode signature table missing in %s", efiPath)
	}
	if int64(dd.VirtualAddress)+int64(dd.Size) > st.Size() {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: PE/COFF Authenticode table truncated in %s", efiPath)
	}
	return nil
}

// VerifyArtifact enforces SHA-256, optional detached signature, and optional PE Authenticode presence.
func VerifyArtifact(a manifest.Artifact, localPath, sigPath, pubKeyPath string) error {
	if err := VerifySHA256(localPath, a.SHA256); err != nil {
		return err
	}
	if a.SignatureURI != "" {
		if sigPath == "" || pubKeyPath == "" {
			return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: artifact %s requires detached signature and public key", a.ID)
		}
		if err := VerifyDetachedSig(localPath, sigPath, pubKeyPath); err != nil {
			return err
		}
	}
	if a.RequirePESignature {
		return VerifyPEAuthenticodePresent(localPath)
	}
	return nil
}

func decodeMaybeBase64(raw []byte) []byte {
	trimmed := strings.TrimSpace(string(raw))
	if dec, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(dec) > 0 {
		return dec
	}
	return raw
}
