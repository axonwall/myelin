package manifest

import (
	"os"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	validWipePolicies = []string{"fail-closed", "allow-wipe-existing", "selective-partitions", "keep-partitions"}
	forbiddenInline   = []string{"passphrase", "adminPassword", "joinToken", "pairCode"}
)

type InstallPlan struct {
	APIVersion     string          `yaml:"apiVersion" json:"apiVersion"`
	Kind           string          `yaml:"kind" json:"kind"`
	Edition        string          `yaml:"edition" json:"edition"`
	Layout         string          `yaml:"layout" json:"layout"`
	WipePolicy     string          `yaml:"wipePolicy" json:"wipePolicy"`
	Disks          DiskRequest     `yaml:"disks" json:"disks"`
	TailReserve    *TailReserve    `yaml:"tailReserve,omitempty" json:"tailReserve,omitempty"`
	PartitionTable []CustomDisk    `yaml:"partitionTable,omitempty" json:"partitionTable,omitempty"`
	Selective      *SelectiveInput `yaml:"selective,omitempty" json:"selective,omitempty"`
	Encryption     *EncryptionCfg  `yaml:"encryption,omitempty" json:"encryption,omitempty"`
	Identity       *IdentityCfg    `yaml:"identity,omitempty" json:"identity,omitempty"`
	UkiHub         *UkiHubCfg      `yaml:"ukiHub,omitempty" json:"ukiHub,omitempty"`
	K3s            *K3sCfg         `yaml:"k3s,omitempty" json:"k3s,omitempty"`
	StarterPacks   []string        `yaml:"starterPacks,omitempty" json:"starterPacks,omitempty"`
	HostRAMMB      int             `yaml:"hostRAMMB,omitempty" json:"hostRAMMB,omitempty"`
}

type DiskRequest struct {
	System       []string `yaml:"system" json:"system"`
	ZfsExtra     []string `yaml:"zfsExtra,omitempty" json:"zfsExtra,omitempty"`
	ZfsSlog      []string `yaml:"zfsSlog,omitempty" json:"zfsSlog,omitempty"`
	ZfsL2arc     []string `yaml:"zfsL2arc,omitempty" json:"zfsL2arc,omitempty"`
	ZfsSpare     []string `yaml:"zfsSpare,omitempty" json:"zfsSpare,omitempty"`
	ZfsTopology  string   `yaml:"zfsTopology,omitempty" json:"zfsTopology,omitempty"`
	ZfsAllocMode string   `yaml:"zfsAllocMode,omitempty" json:"zfsAllocMode,omitempty"`
	CustomZfsGB  int      `yaml:"customZfsGB,omitempty" json:"customZfsGB,omitempty"`
	SlotMB       int      `yaml:"slotMB,omitempty" json:"slotMB,omitempty"`
	RootGB       int      `yaml:"rootGB,omitempty" json:"rootGB,omitempty"`
	SwapGB       int      `yaml:"swapGB,omitempty" json:"swapGB,omitempty"`
	LogsGB       int      `yaml:"logsGB,omitempty" json:"logsGB,omitempty"`
}

type TailReserve struct {
	Mode     string `yaml:"mode" json:"mode"`
	PoolName string `yaml:"poolName,omitempty" json:"poolName,omitempty"`
	SizeSpec string `yaml:"sizeSpec" json:"sizeSpec"`
	Topology string `yaml:"topology,omitempty" json:"topology,omitempty"`
}

type CustomDisk struct {
	Path       string            `yaml:"path" json:"path"`
	TableMode  string            `yaml:"tableMode" json:"tableMode"`
	BIOSBoot   bool              `yaml:"biosBoot,omitempty" json:"biosBoot,omitempty"`
	CloneTo    []string          `yaml:"cloneTo,omitempty" json:"cloneTo,omitempty"`
	Partitions []CustomPartition `yaml:"partitions" json:"partitions"`
}

type CustomPartition struct {
	Number     int    `yaml:"number" json:"number"`
	Label      string `yaml:"label,omitempty" json:"label,omitempty"`
	TypeGUID   string `yaml:"typeGUID,omitempty" json:"typeGUID,omitempty"`
	Action     string `yaml:"action" json:"action"`
	StartMiB   int64  `yaml:"startMiB,omitempty" json:"startMiB,omitempty"`
	SizeExpr   string `yaml:"sizeExpr,omitempty" json:"sizeExpr,omitempty"`
	FSType     string `yaml:"fsType,omitempty" json:"fsType,omitempty"`
	MountPoint string `yaml:"mountPoint,omitempty" json:"mountPoint,omitempty"`
	Role       string `yaml:"role,omitempty" json:"role,omitempty"`
}

type SelectiveInput struct {
	Disk               string            `yaml:"disk" json:"disk"`
	ESPMode            string            `yaml:"espMode" json:"espMode"`
	ESPPartition       string            `yaml:"espPartition" json:"espPartition"`
	Targets            []SelectiveTarget `yaml:"targets" json:"targets"`
	AllowUnlabeled     bool              `yaml:"allowUnlabeled,omitempty" json:"allowUnlabeled,omitempty"`
	ConfirmationPhrase string            `yaml:"confirmationPhrase" json:"confirmationPhrase"`
}

type SelectiveTarget struct {
	Role string `yaml:"role" json:"role"`
	Path string `yaml:"path" json:"path"`
}

type EncryptionCfg struct {
	LUKS2         bool   `yaml:"luks2" json:"luks2"`
	TPM2          bool   `yaml:"tpm2" json:"tpm2"`
	PassphraseRef string `yaml:"passphraseRef,omitempty" json:"passphraseRef,omitempty"`
}

type IdentityCfg struct {
	Hostname         string `yaml:"hostname,omitempty" json:"hostname,omitempty"`
	AdminUser        string `yaml:"adminUser,omitempty" json:"adminUser,omitempty"`
	AdminPasswordRef string `yaml:"adminPasswordRef,omitempty" json:"adminPasswordRef,omitempty"`
}

type UkiHubCfg struct {
	Server         string `yaml:"server,omitempty" json:"server,omitempty"`
	PairBundleRef  string `yaml:"pairBundleRef,omitempty" json:"pairBundleRef,omitempty"`
	ExpectedSHA256 string `yaml:"expectedSha256,omitempty" json:"expectedSha256,omitempty"`
}

type K3sCfg struct {
	Role          string `yaml:"role,omitempty" json:"role,omitempty"`
	ServerURL     string `yaml:"serverUrl,omitempty" json:"serverUrl,omitempty"`
	PairServer    string `yaml:"pairServer,omitempty" json:"pairServer,omitempty"`
	PairTLSSHA256 string `yaml:"pairTlsSha256,omitempty" json:"pairTlsSha256,omitempty"`
	PairCodeRef   string `yaml:"pairCodeRef,omitempty" json:"pairCodeRef,omitempty"`
	ZfsArcMaxMB   int    `yaml:"zfsArcMaxMB,omitempty" json:"zfsArcMaxMB,omitempty"`
}

// LoadInstallPlan reads, parses, and validates an InstallPlan YAML/JSON file.
func LoadInstallPlan(path string) (*InstallPlan, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, NewExitError(ExitValidation, "Validation error: read install plan %s: %v", path, err)
	}
	return ParseInstallPlan(data)
}

// ParseInstallPlan parses raw YAML/JSON bytes into a validated InstallPlan.
func ParseInstallPlan(data []byte) (*InstallPlan, error) {
	if err := rejectInlineSecrets(data); err != nil {
		return nil, err
	}
	var p InstallPlan
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, NewExitError(ExitValidation, "Validation error: parse install plan: %v", err)
	}
	if p.WipePolicy == "" {
		p.WipePolicy = "fail-closed"
	}
	p.Layout = NormalizeLayout(p.Layout)
	if err := ValidateInstallPlan(&p); err != nil {
		return nil, err
	}
	return &p, nil
}

// ValidateInstallPlan checks InstallPlan structural invariants.
func ValidateInstallPlan(p *InstallPlan) error {
	if p.APIVersion != APIVersion || p.Kind != "InstallPlan" {
		return NewExitError(ExitValidation, "Validation error: expected apiVersion=%q kind=InstallPlan", APIVersion)
	}
	if !slices.Contains(validWipePolicies, p.WipePolicy) {
		return NewExitError(ExitValidation, "Validation error: invalid wipePolicy %q", p.WipePolicy)
	}
	if p.Layout == "custom" && len(p.PartitionTable) == 0 {
		return NewExitError(ExitValidation, "Validation error: layout=custom requires partitionTable")
	}
	if p.WipePolicy == "selective-partitions" && p.Selective == nil && len(p.PartitionTable) == 0 {
		return NewExitError(ExitValidation, "Validation error: selective-partitions requires selective or partitionTable")
	}
	if err := validateSecretRef("encryption.passphraseRef", p.encryptionRef()); err != nil {
		return err
	}
	if err := validateSecretRef("identity.adminPasswordRef", p.adminRef()); err != nil {
		return err
	}
	return nil
}

func (p *InstallPlan) encryptionRef() string {
	if p.Encryption == nil {
		return ""
	}
	return p.Encryption.PassphraseRef
}

func (p *InstallPlan) adminRef() string {
	if p.Identity == nil {
		return ""
	}
	return p.Identity.AdminPasswordRef
}

func validateSecretRef(field, ref string) error {
	if ref == "" {
		return nil
	}
	if strings.HasPrefix(ref, "fd:") || strings.HasPrefix(ref, "/run/myelin/") {
		if !strings.Contains(ref, "..") {
			return nil
		}
	}
	return NewExitError(ExitValidation, "Validation error: %s must use fd:<n> or /run/myelin/* path", field)
}

func rejectInlineSecrets(data []byte) error {
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil
	}
	return walkRejectSecrets(raw)
}

func walkRejectSecrets(m map[string]any) error {
	for k, v := range m {
		if slices.Contains(forbiddenInline, k) {
			return NewExitError(ExitValidation, "Validation error: plaintext secret field %q is forbidden; use *Ref", k)
		}
		if sub, ok := v.(map[string]any); ok {
			if err := walkRejectSecrets(sub); err != nil {
				return err
			}
		}
	}
	return nil
}
