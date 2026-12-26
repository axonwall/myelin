package preset

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/axonwall/myelin/pkg/manifest"
)

// InstallPreset defines a repeatable, zero-inline-secret hardware preset bundled onto a Myelin USB/ISO.
type InstallPreset struct {
	APIVersion           string               `yaml:"apiVersion" json:"apiVersion"`
	Kind                 string               `yaml:"kind" json:"kind"`
	Metadata             Metadata             `yaml:"metadata" json:"metadata"`
	Plan                 manifest.InstallPlan `yaml:"plan" json:"plan"`
	PromptConfirmDisk    bool                 `yaml:"promptConfirmDisk,omitempty" json:"promptConfirmDisk,omitempty"`
	PromptVerifyNICLinks bool                 `yaml:"promptVerifyNICLinks,omitempty" json:"promptVerifyNICLinks,omitempty"`
}

type Metadata struct {
	ID          string `yaml:"id" json:"id"`
	Title       string `yaml:"title" json:"title"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	Default     bool   `yaml:"default,omitempty" json:"default,omitempty"`
}

// LoadPreset reads and strictly validates an InstallPreset YAML file.
func LoadPreset(path string) (*InstallPreset, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, manifest.NewExitError(manifest.ExitValidation, "read preset %s: %v", path, err)
	}
	var pr InstallPreset
	if err := yaml.Unmarshal(data, &pr); err != nil {
		return nil, manifest.NewExitError(manifest.ExitValidation, "parse preset %s: %v", path, err)
	}
	if pr.APIVersion != manifest.APIVersion || pr.Kind != "InstallPreset" {
		return nil, manifest.NewExitError(manifest.ExitValidation, "preset %s: expected apiVersion=%s kind=InstallPreset", path, manifest.APIVersion)
	}
	if strings.TrimSpace(pr.Metadata.ID) == "" {
		return nil, manifest.NewExitError(manifest.ExitValidation, "preset %s: metadata.id is required", path)
	}
	if err := manifest.ValidateInstallPlan(&pr.Plan); err != nil {
		return nil, fmt.Errorf("preset %s: %w", pr.Metadata.ID, err)
	}
	return &pr, nil
}

// LoadPresetsFromDir discovers and validates all *.yaml / *.yml presets under dir.
func LoadPresetsFromDir(dir string) ([]*InstallPreset, error) {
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
		pr, err := LoadPreset(filepath.Join(dir, e.Name()))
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

// SeedOptions configures repeatable Myelin USB/ISO preset seeding.
type SeedOptions struct {
	BaseISO       string
	OutISO        string
	SeedDir       string
	PresetFiles   []string
	SecretFiles   map[string]string // name -> host file path (contents never logged)
	CACertFile    string
	DefaultPreset string
}

// WriteSeedTree stages validated presets, CA cert, and 0600 secrets into dstDir.
func WriteSeedTree(dstDir string, opts SeedOptions) error {
	if len(opts.PresetFiles) == 0 {
		return manifest.NewExitError(manifest.ExitValidation, "usb-seed requires at least one --preset file")
	}
	presetsDir := filepath.Join(dstDir, "presets")
	certsDir := filepath.Join(dstDir, "certs")
	secretsDir := filepath.Join(dstDir, "secrets")
	for _, d := range []string{presetsDir, certsDir, secretsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	for _, pf := range opts.PresetFiles {
		pr, err := LoadPreset(pf)
		if err != nil {
			return err
		}
		if opts.DefaultPreset != "" && pr.Metadata.ID == opts.DefaultPreset {
			pr.Metadata.Default = true
		}
		encoded, err := yaml.Marshal(pr)
		if err != nil {
			return err
		}
		dst := filepath.Join(presetsDir, sanitizeFileID(pr.Metadata.ID)+".yaml")
		if err := os.WriteFile(dst, encoded, 0o600); err != nil {
			return err
		}
	}
	if opts.CACertFile != "" {
		if err := copyFileMode(opts.CACertFile, filepath.Join(certsDir, "ca.crt"), 0o644); err != nil {
			return err
		}
	}
	for name, src := range opts.SecretFiles {
		dst := filepath.Join(secretsDir, sanitizeFileID(name))
		if err := copyFileMode(src, dst, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// SeedISO injects /myelin-seed/* into a copy of BaseISO using xorriso (preserving UEFI El-Torito boot).
func SeedISO(opts SeedOptions) error {
	if opts.SeedDir != "" {
		return WriteSeedTree(opts.SeedDir, opts)
	}
	if opts.BaseISO == "" || opts.OutISO == "" {
		return manifest.NewExitError(manifest.ExitValidation, "usb-seed requires either --seed-dir or both --base-iso and --out")
	}
	xorriso, err := exec.LookPath("xorriso")
	if err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "xorriso is required to seed an ISO image: %v", err)
	}
	tmpSeed, err := os.MkdirTemp("", "myelin-seed-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpSeed)
	if err := WriteSeedTree(tmpSeed, opts); err != nil {
		return err
	}
	_ = os.Remove(opts.OutISO)
	cmd := exec.Command(xorriso,
		"-indev", opts.BaseISO,
		"-outdev", opts.OutISO,
		"-boot_image", "any", "replay",
		"-map", tmpSeed, "/myelin-seed",
		"-commit",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "xorriso usb-seed failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func sanitizeFileID(id string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(id) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "preset"
	}
	return b.String()
}

func copyFileMode(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
