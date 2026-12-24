package manifest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	reLabelPrefix = regexp.MustCompile(`^[a-z][a-z0-9]{1,7}$`)
	reStateDir    = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
	reSHA256      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reDNSLabel    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	validEditions = []string{"edge-uki", "eluvixos", "axonwall", "minimal", "vault", "beaver", "k3s-storage"}
	validOS       = []string{"uki", "debian", "alpine"}
	validBoot     = []string{"direct-uki-esp", "grub-efi-bios", "grub-btrfs", "zfsbootmenu-uki"}
	validLayouts  = []string{"uki-dual-esp", "uki-compact", "ab", "ext4-root", "btrfs-snapper", "zfs-zbm"}
	shellBins     = []string{"sh", "/bin/sh", "bash", "/bin/bash", "dash", "/bin/dash", "ash", "/bin/ash", "zsh"}
)

type ImageManifest struct {
	APIVersion       string            `yaml:"apiVersion" json:"apiVersion"`
	Kind             string            `yaml:"kind" json:"kind"`
	Metadata         Metadata          `yaml:"metadata" json:"metadata"`
	Branding         Branding          `yaml:"branding" json:"branding"`
	Edition          string            `yaml:"edition" json:"edition"`
	OSFamily         string            `yaml:"osFamily" json:"osFamily"`
	Bootloader       string            `yaml:"bootloader" json:"bootloader"`
	InstalledSizeMB  int               `yaml:"installedSizeMB" json:"installedSizeMB"`
	MinHardware      MinHardware       `yaml:"minHardware" json:"minHardware"`
	SupportedLayouts []string          `yaml:"supportedLayouts" json:"supportedLayouts"`
	DefaultLayout    string            `yaml:"defaultLayout" json:"defaultLayout"`
	Lifecycle        LifecyclePolicy   `yaml:"lifecycle,omitempty" json:"lifecycle,omitempty"`
	Artifacts        []Artifact        `yaml:"artifacts" json:"artifacts"`
	StarterPacks     []StarterPack     `yaml:"starterPacks,omitempty" json:"starterPacks,omitempty"`
	Markers          map[string]string `yaml:"markers,omitempty" json:"markers,omitempty"`
	PostExtract      []ExecAction      `yaml:"postExtract,omitempty" json:"postExtract,omitempty"`
}

type Metadata struct {
	ID      string `yaml:"id" json:"id"`
	Version string `yaml:"version" json:"version"`
}

type Branding struct {
	Product      string `yaml:"product" json:"product"`
	LabelPrefix  string `yaml:"labelPrefix" json:"labelPrefix"`
	StateDirName string `yaml:"stateDirName" json:"stateDirName"`
	ESPSubdir    string `yaml:"espSubdir" json:"espSubdir"`
}

type MinHardware struct {
	DiskMB      int  `yaml:"diskMB" json:"diskMB"`
	RAMMB       int  `yaml:"ramMB" json:"ramMB"`
	RequireUEFI bool `yaml:"requireUEFI" json:"requireUEFI"`
}

type LifecyclePolicy struct {
	HealthTimeoutSec    int      `yaml:"healthTimeoutSec,omitempty" json:"healthTimeoutSec,omitempty"`
	MaxConsecutiveKexec int      `yaml:"maxConsecutiveKexec,omitempty" json:"maxConsecutiveKexec,omitempty"`
	KeepSnapshots       int      `yaml:"keepSnapshots,omitempty" json:"keepSnapshots,omitempty"`
	KexecUnsafeDrivers  []string `yaml:"kexecUnsafeDrivers,omitempty" json:"kexecUnsafeDrivers,omitempty"`
}

type Artifact struct {
	ID                 string `yaml:"id" json:"id"`
	Role               string `yaml:"role" json:"role"`
	Format             string `yaml:"format" json:"format"`
	URI                string `yaml:"uri" json:"uri"`
	SHA256             string `yaml:"sha256" json:"sha256"`
	SignatureURI       string `yaml:"signatureUri,omitempty" json:"signatureUri,omitempty"`
	RequirePESignature bool   `yaml:"requirePeSignature,omitempty" json:"requirePeSignature,omitempty"`
}

type StarterPack struct {
	ID          string `yaml:"id" json:"id"`
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description" json:"description"`
}

type ExecAction struct {
	Bin    string   `yaml:"bin" json:"bin"`
	Args   []string `yaml:"args,omitempty" json:"args,omitempty"`
	Chroot bool     `yaml:"chroot,omitempty" json:"chroot,omitempty"`
}

// NormalizeLayout maps legacy aliases to canonical Myelin layout names.
func NormalizeLayout(layout string) string {
	switch strings.ToLower(strings.TrimSpace(layout)) {
	case "rolling", "single":
		return "ext4-root"
	case "btrfs", "snapper":
		return "btrfs-snapper"
	case "zbm", "zfsbootmenu":
		return "zfs-zbm"
	case "dual-root":
		return "ab"
	case "dual-esp":
		return "uki-dual-esp"
	case "compact-esp":
		return "uki-compact"
	default:
		return strings.ToLower(strings.TrimSpace(layout))
	}
}

// LoadManifest reads, parses, and strictly validates an ImageManifest YAML/JSON file.
func LoadManifest(path string) (*ImageManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, NewExitError(ExitValidation, "Validation error: read manifest %s: %v", path, err)
	}
	return ParseManifest(data)
}

// ParseManifest parses and validates raw YAML/JSON bytes into an ImageManifest.
func ParseManifest(data []byte) (*ImageManifest, error) {
	var m ImageManifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, NewExitError(ExitValidation, "Validation error: parse manifest: %v", err)
	}
	for i, l := range m.SupportedLayouts {
		m.SupportedLayouts[i] = NormalizeLayout(l)
	}
	m.DefaultLayout = NormalizeLayout(m.DefaultLayout)
	if err := ValidateManifest(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

// ValidateManifest checks all Spec 001 ImageManifest invariants.
func ValidateManifest(m *ImageManifest) error {
	if m.APIVersion != APIVersion || m.Kind != "ImageManifest" {
		return NewExitError(ExitValidation, "Validation error: expected apiVersion=%q kind=ImageManifest, got %q/%q", APIVersion, m.APIVersion, m.Kind)
	}
	if !reDNSLabel.MatchString(m.Metadata.ID) || strings.TrimSpace(m.Metadata.Version) == "" {
		return NewExitError(ExitValidation, "Validation error: metadata.id must be a DNS label and metadata.version must be set")
	}
	if err := validateBranding(m.Branding); err != nil {
		return err
	}
	if !slices.Contains(validEditions, m.Edition) || !slices.Contains(validOS, m.OSFamily) || !slices.Contains(validBoot, m.Bootloader) {
		return NewExitError(ExitValidation, "Validation error: invalid edition=%q osFamily=%q or bootloader=%q", m.Edition, m.OSFamily, m.Bootloader)
	}
	if m.InstalledSizeMB < 64 {
		return NewExitError(ExitValidation, "Validation error: installedSizeMB (%d) must be >= 64", m.InstalledSizeMB)
	}
	if err := validateLayouts(m.SupportedLayouts, m.DefaultLayout); err != nil {
		return err
	}
	if err := validateArtifacts(m.Artifacts); err != nil {
		return err
	}
	return validateMarkersAndActions(m.Markers, m.PostExtract)
}

func validateBranding(b Branding) error {
	if strings.TrimSpace(b.Product) == "" {
		return NewExitError(ExitValidation, "Validation error: branding.product is required")
	}
	if !reLabelPrefix.MatchString(b.LabelPrefix) {
		return NewExitError(ExitValidation, "Validation error: branding.labelPrefix %q fails ^[a-z][a-z0-9]{1,7}$", b.LabelPrefix)
	}
	if !reStateDir.MatchString(b.StateDirName) {
		return NewExitError(ExitValidation, "Validation error: branding.stateDirName %q fails ^[a-z][a-z0-9_-]{1,31}$", b.StateDirName)
	}
	if b.ESPSubdir == "" || filepath.IsAbs(b.ESPSubdir) || strings.Contains(b.ESPSubdir, "..") {
		return NewExitError(ExitValidation, "Validation error: branding.espSubdir %q must be a safe relative path", b.ESPSubdir)
	}
	return nil
}

func validateLayouts(supported []string, def string) error {
	if len(supported) == 0 {
		return NewExitError(ExitValidation, "Validation error: supportedLayouts must not be empty")
	}
	for _, l := range supported {
		if !slices.Contains(validLayouts, l) {
			return NewExitError(ExitValidation, "Validation error: unsupported layout %q", l)
		}
	}
	if !slices.Contains(supported, def) {
		return NewExitError(ExitValidation, "Validation error: defaultLayout %q must be in supportedLayouts", def)
	}
	return nil
}

func validateArtifacts(artifacts []Artifact) error {
	if len(artifacts) == 0 {
		return NewExitError(ExitValidation, "Validation error: artifacts must not be empty")
	}
	for i, a := range artifacts {
		if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.URI) == "" {
			return NewExitError(ExitValidation, "Validation error: artifacts[%d] requires id and uri", i)
		}
		if !reSHA256.MatchString(a.SHA256) {
			return NewExitError(ExitValidation, "Validation error: artifacts[%d].sha256 must be a 64-character lowercase hexadecimal digest", i)
		}
	}
	return nil
}

func validateMarkersAndActions(markers map[string]string, actions []ExecAction) error {
	for k := range markers {
		if k == "" || filepath.IsAbs(k) || strings.Contains(k, "..") {
			return NewExitError(ExitValidation, "Validation error: marker path %q must be relative without '..'", k)
		}
	}
	for i, act := range actions {
		bin := strings.TrimSpace(act.Bin)
		if bin == "" || slices.Contains(shellBins, bin) || strings.Contains(bin, "..") {
			return NewExitError(ExitValidation, "Validation error: postExtract[%d].bin %q is forbidden (no shells or traversal)", i, act.Bin)
		}
		if slices.Contains(act.Args, "-c") && strings.HasSuffix(bin, "sh") {
			return NewExitError(ExitValidation, "Validation error: %s", fmt.Sprintf("postExtract[%d] must not invoke shell -c", i))
		}
	}
	return nil
}
