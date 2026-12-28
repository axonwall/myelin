package preset

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/axonwall/myelin/pkg/manifest"
)

// DefaultPresetPubKeyPath is the default location for the Ed25519 preset signing public key.
const DefaultPresetPubKeyPath = "/etc/myelin/preset-signing-pub.pem"

// SignatureVerifyOptions configures fail-closed detached Ed25519 preset verification.
type SignatureVerifyOptions struct {
	// PresetPath is the path to the InstallPreset YAML file.
	PresetPath string
	// SigPath is the path to the detached Ed25519 signature (raw or base64).
	// When empty, it defaults to PresetPath + ".sig".
	SigPath string
	// PubKeyPEMPath is the path to a PEM-encoded PKIX Ed25519 public key.
	PubKeyPEMPath string
	// AllowUnsignedLab permits an unsigned preset ONLY when the detached signature
	// sidecar does not exist. A present-but-invalid or tampered signature still fails closed.
	AllowUnsignedLab bool
}

// VerifyPresetSignature enforces detached Ed25519 verification on a preset file.
// It fails closed on unsigned, unreadable, wrong-key-type, or tampered presets unless
// AllowUnsignedLab is explicitly set AND the signature file is absent.
func VerifyPresetSignature(opts SignatureVerifyOptions) error {
	if strings.TrimSpace(opts.PresetPath) == "" {
		return manifest.NewExitError(manifest.ExitValidation, "Validation error: preset path is required for signature verification")
	}
	data, err := os.ReadFile(opts.PresetPath)
	if err != nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: read preset %s: %v", opts.PresetPath, err)
	}

	sigPath := opts.SigPath
	if sigPath == "" {
		sigPath = opts.PresetPath + ".sig"
	}

	sigRaw, err := os.ReadFile(sigPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && opts.AllowUnsignedLab {
			return nil
		}
		if errors.Is(err, os.ErrNotExist) {
			return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: unsigned preset %s (missing signature %s)", opts.PresetPath, sigPath)
		}
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: read preset signature %s: %v", sigPath, err)
	}

	if strings.TrimSpace(opts.PubKeyPEMPath) == "" {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: Ed25519 public key path is required to verify %s", opts.PresetPath)
	}
	pubPEM, err := os.ReadFile(opts.PubKeyPEMPath)
	if err != nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: read Ed25519 public key %s: %v", opts.PubKeyPEMPath, err)
	}
	block, _ := pem.Decode(pubPEM)
	if block == nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: invalid PEM public key %s", opts.PubKeyPEMPath)
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: parse public key %s: %v", opts.PubKeyPEMPath, err)
	}
	pub, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: preset verification requires Ed25519 public key, got %T", pubAny)
	}

	sig := decodeMaybeBase64(sigRaw)
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, data, sig) {
		return manifest.NewExitError(manifest.ExitVerifyError, "Verify error: Ed25519 signature verification failed for preset %s", opts.PresetPath)
	}
	return nil
}

// LoadPresetVerified verifies the detached Ed25519 signature before parsing and validating the preset.
func LoadPresetVerified(opts SignatureVerifyOptions) (*InstallPreset, error) {
	if err := VerifyPresetSignature(opts); err != nil {
		return nil, err
	}
	return LoadPreset(opts.PresetPath)
}

// LoadPresetsFromDirVerified discovers all *.yaml / *.yml presets under dir,
// verifying each with LoadPresetVerified before returning them sorted.
func LoadPresetsFromDirVerified(dir string, opts SignatureVerifyOptions) ([]*InstallPreset, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []*InstallPreset
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		itemOpts := opts
		itemOpts.PresetPath = filepath.Join(dir, e.Name())
		pr, err := LoadPresetVerified(itemOpts)
		if err != nil {
			return nil, err
		}
		out = append(out, pr)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Metadata.Default != out[j].Metadata.Default {
			return out[i].Metadata.Default
		}
		return out[i].Metadata.ID < out[j].Metadata.ID
	})
	return out, nil
}

func decodeMaybeBase64(raw []byte) []byte {
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) > 0 {
		if dec, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(dec) > 0 {
			return dec
		}
	}
	return raw
}
