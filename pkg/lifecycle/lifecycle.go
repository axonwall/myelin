package lifecycle

import (
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/axonwall/myelin/pkg/manifest"
	"gopkg.in/yaml.v3"
)

const (
	// HealthTimeoutSec is the default commit health-gate timeout in seconds.
	HealthTimeoutSec = 180
	// MaxConsecutiveKexec is the default cap on consecutive kexec transitions before forcing a warm boot.
	MaxConsecutiveKexec = 5
)

// HostBootState captures the running host state used by ClassifyTransition.
type HostBootState struct {
	Version               string   `json:"version" yaml:"version"`
	Layout                string   `json:"layout" yaml:"layout"`
	ActiveTarget          string   `json:"activeTarget" yaml:"activeTarget"`
	ConsecutiveKexecCount int      `json:"consecutiveKexecCount" yaml:"consecutiveKexecCount"`
	MaxConsecutiveKexec   int      `json:"maxConsecutiveKexec,omitempty" yaml:"maxConsecutiveKexec,omitempty"`
	TPM2LUKSActive        bool     `json:"tpm2LuksActive,omitempty" yaml:"tpm2LuksActive,omitempty"`
	KexecDisabled         bool     `json:"kexecDisabled,omitempty" yaml:"kexecDisabled,omitempty"`
	LoadedDrivers         []string `json:"loadedDrivers,omitempty" yaml:"loadedDrivers,omitempty"`
	UnsafeDrivers         []string `json:"unsafeDrivers,omitempty" yaml:"unsafeDrivers,omitempty"`
	PCIeBusWedged         bool     `json:"pcieBusWedged,omitempty" yaml:"pcieBusWedged,omitempty"`
}

// UpdateSpec describes the candidate update payload evaluated by ClassifyTransition.
type UpdateSpec struct {
	Version                      string `json:"version" yaml:"version"`
	Target                       string `json:"target,omitempty" yaml:"target,omitempty"`
	ConfigOnly                   bool   `json:"configOnly,omitempty" yaml:"configOnly,omitempty"`
	SigningCertChanged           bool   `json:"signingCertChanged,omitempty" yaml:"signingCertChanged,omitempty"`
	PCRPolicyChanged             bool   `json:"pcrPolicyChanged,omitempty" yaml:"pcrPolicyChanged,omitempty"`
	BootloaderOrPartitionChanged bool   `json:"bootloaderOrPartitionChanged,omitempty" yaml:"bootloaderOrPartitionChanged,omitempty"`
	EarlyMicrocodeOrIOMMUChanged bool   `json:"earlyMicrocodeOrIommuChanged,omitempty" yaml:"earlyMicrocodeOrIommuChanged,omitempty"`
	SRIOVCountChanged            bool   `json:"sriovCountChanged,omitempty" yaml:"sriovCountChanged,omitempty"`
	SystemFirmwareCapsuleStaged  bool   `json:"systemFirmwareCapsuleStaged,omitempty" yaml:"systemFirmwareCapsuleStaged,omitempty"`
	NICFirmwareReset             string `json:"nicFirmwareReset,omitempty" yaml:"nicFirmwareReset,omitempty"`
	MemoryEncryptionOrTPMLatch   bool   `json:"memoryEncryptionOrTpmLatch,omitempty" yaml:"memoryEncryptionOrTpmLatch,omitempty"`
}

// BootTransitionPlan is the deterministic output of ClassifyTransition.
type BootTransitionPlan struct {
	APIVersion            string   `json:"apiVersion"`
	Kind                  string   `json:"kind"`
	Mode                  string   `json:"mode"`
	Target                string   `json:"target"`
	OneShotPointer        string   `json:"oneShotPointer,omitempty"`
	Reasons               []string `json:"reasons"`
	ConsecutiveKexecAfter int      `json:"consecutiveKexecAfter"`
}

// LoadState reads a HostBootState YAML/JSON file.
func LoadState(path string) (*HostBootState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, manifest.NewExitError(manifest.ExitValidation, "Validation error: read state %s: %v", path, err)
	}
	var s HostBootState
	if err := yaml.Unmarshal(data, &s); err != nil {
		return nil, manifest.NewExitError(manifest.ExitValidation, "Validation error: parse state: %v", err)
	}
	s.Layout = manifest.NormalizeLayout(s.Layout)
	return &s, nil
}

// LoadUpdate reads an UpdateSpec YAML/JSON file.
func LoadUpdate(path string) (*UpdateSpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, manifest.NewExitError(manifest.ExitValidation, "Validation error: read update %s: %v", path, err)
	}
	var u UpdateSpec
	if err := yaml.Unmarshal(data, &u); err != nil {
		return nil, manifest.NewExitError(manifest.ExitValidation, "Validation error: parse update: %v", err)
	}
	return &u, nil
}

// ClassifyTransition deterministically chooses live-reload, kexec, warm-boot, or cold-boot.
func ClassifyTransition(state HostBootState, upd UpdateSpec) BootTransitionPlan {
	cold := collectColdReasons(state, upd)
	warm := collectWarmReasons(state, upd)
	plan := BootTransitionPlan{
		APIVersion: manifest.APIVersion,
		Kind:       "BootTransitionPlan",
		Target:     upd.Target,
	}
	switch {
	case len(cold) > 0:
		sort.Strings(cold)
		plan.Mode = "cold-boot"
		plan.Reasons = cold
		plan.OneShotPointer = oneShotPointer(state.Layout)
		plan.ConsecutiveKexecAfter = 0
	case len(warm) > 0:
		sort.Strings(warm)
		plan.Mode = "warm-boot"
		plan.Reasons = warm
		plan.OneShotPointer = oneShotPointer(state.Layout)
		plan.ConsecutiveKexecAfter = 0
	case upd.ConfigOnly:
		plan.Mode = "live-reload"
		plan.Reasons = []string{"configOnlyMutation"}
		plan.ConsecutiveKexecAfter = state.ConsecutiveKexecCount
	default:
		plan.Mode = "kexec"
		plan.Reasons = []string{"defaultKexecEligible"}
		plan.ConsecutiveKexecAfter = state.ConsecutiveKexecCount + 1
	}
	return plan
}

func collectColdReasons(state HostBootState, upd UpdateSpec) []string {
	var r []string
	if upd.SystemFirmwareCapsuleStaged {
		r = append(r, "systemFirmwareCapsuleStaged")
	}
	if strings.EqualFold(upd.NICFirmwareReset, "power-cycle") {
		r = append(r, "peripheralAuxPowerResetRequired")
	}
	if upd.MemoryEncryptionOrTPMLatch {
		r = append(r, "memoryEncryptionOrTpmLatch")
	}
	if state.PCIeBusWedged {
		r = append(r, "pcieBusWedged")
	}
	return r
}

func collectWarmReasons(state HostBootState, upd UpdateSpec) []string {
	var r []string
	if state.TPM2LUKSActive && (upd.SigningCertChanged || upd.PCRPolicyChanged) {
		r = append(r, "tpm2PcrPolicyChanged")
	}
	if upd.BootloaderOrPartitionChanged {
		r = append(r, "bootloaderOrPartitionChanged")
	}
	if upd.EarlyMicrocodeOrIOMMUChanged {
		r = append(r, "earlyMicrocodeOrIommuChanged")
	}
	unsafe := append([]string{"vfio-pci"}, state.UnsafeDrivers...)
	for _, drv := range state.LoadedDrivers {
		if slices.Contains(unsafe, drv) {
			r = append(r, "kexecUnsafeDriverActive:"+drv)
		}
	}
	if upd.SRIOVCountChanged {
		r = append(r, "kexecUnsafeDriverActive:sriov")
	}
	if state.KexecDisabled {
		r = append(r, "kexecUnavailable")
	}
	maxK := state.MaxConsecutiveKexec
	if maxK <= 0 {
		maxK = MaxConsecutiveKexec
	}
	if state.ConsecutiveKexecCount >= maxK {
		r = append(r, "consecutiveKexecLimitReached")
	}
	return r
}

func oneShotPointer(layout string) string {
	switch layout {
	case "zfs-zbm":
		return "zbm-oneshot"
	case "ab", "ext4-root", "btrfs-snapper":
		return "grubenv-next-slot"
	default:
		return "uefi-bootnext"
	}
}

// ValidateKexecCmdline rejects cmdline overrides that weaken lockdown or bootstrap security.
func ValidateKexecCmdline(override string) error {
	if override == "" {
		return nil
	}
	if len(override) > 4096 {
		return manifest.NewExitError(manifest.ExitValidation, "Validation error: kexec cmdline exceeds 4096 bytes")
	}
	if strings.ContainsAny(override, "\r\n") {
		return manifest.NewExitError(manifest.ExitValidation, "Validation error: kexec cmdline must not contain newlines")
	}
	for _, tok := range strings.Fields(override) {
		switch {
		case tok == "lockdown=none" || tok == "lockdown=integrity":
			return manifest.NewExitError(manifest.ExitValidation, "Validation error: refusing to weaken kernel lockdown via kexec override")
		case strings.HasPrefix(tok, "lsm=") && !strings.Contains(tok, "lockdown"):
			return manifest.NewExitError(manifest.ExitValidation, "Validation error: refusing to omit lockdown from lsm= via kexec override")
		case strings.HasPrefix(tok, "axonwall.insecure_bootstrap=1"):
			return manifest.NewExitError(manifest.ExitValidation, "Validation error: refusing to enable insecure_bootstrap via kexec override")
		case strings.HasPrefix(tok, "init=") || tok == "single" || tok == "emergency" || tok == "rescue":
			return manifest.NewExitError(manifest.ExitValidation, "Validation error: refusing dangerous kernel parameter %q via kexec override", tok)
		}
	}
	return nil
}
