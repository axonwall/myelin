package selective

import (
	"fmt"
	"sort"
	"strings"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/probe"
)

var protectedPartTypes = map[string]string{
	"c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI System Partition",
	"e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft Reserved Partition",
	"de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows Recovery Environment",
	"0xef":                                 "EFI System Partition",
}

var protectedFSTypes = map[string]bool{
	"ntfs": true, "bitlocker": true, "crypto_luks": true,
	"lvm2_member": true, "linux_raid_member": true,
	"apfs": true, "hfsplus": true, "vmfs_volume_member": true,
}

var roleLabels = map[string][]string{
	"root_a": {"axon_root_a", "axon_root", "eluvix_root_a", "eluvix_root"},
	"root_b": {"axon_root_b", "eluvix_root_b"},
	"data":   {"axon_data", "eluvix_data"},
	"logs":   {"axon_logs", "eluvix_logs"},
	"zfs":    {"axon_zfs", "eluvix_zfs"},
	"esp":    {"axon_efi", "eluvix_efi", "axonwall_esp", "axon_esp"},
}

// Validate checks a selective-partition plan against probed existing partitions.
func Validate(sel *manifest.SelectiveInput, disk probe.DiskDevice) error {
	if sel == nil || sel.Disk == "" {
		return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (selective-partitions): missing selective disk specification")
	}
	byPath := make(map[string]probe.ExistingPartition, len(disk.Partitions))
	for _, p := range disk.Partitions {
		byPath[p.Path] = p
	}
	if err := validateESP(sel, byPath); err != nil {
		return err
	}
	var targetPaths []string
	for _, t := range sel.Targets {
		if err := validateTarget(sel, t, byPath); err != nil {
			return err
		}
		targetPaths = append(targetPaths, t.Path)
	}
	sort.Strings(targetPaths)
	want := "ERASE " + strings.Join(targetPaths, " ")
	if strings.TrimSpace(sel.ConfirmationPhrase) != want {
		return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (selective-partitions): confirmationPhrase must equal %q", want)
	}
	return nil
}

func validateESP(sel *manifest.SelectiveInput, byPath map[string]probe.ExistingPartition) error {
	if sel.ESPPartition == "" || sel.ESPPartition == sel.Disk {
		return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (selective-partitions): invalid ESP partition %q", sel.ESPPartition)
	}
	esp, ok := byPath[sel.ESPPartition]
	if !ok {
		return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (selective-partitions): ESP %s not found on %s", sel.ESPPartition, sel.Disk)
	}
	if sel.ESPMode == "reuse" && esp.SizeMB > 0 && esp.SizeMB < 100 {
		return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (selective-partitions): reuse ESP %s requires >= 100 MiB", esp.Path)
	}
	if sel.ESPMode == "create" && !labelMatches("esp", esp) {
		return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (selective-partitions): create ESP %s must carry matching EFI label", esp.Path)
	}
	return nil
}

func validateTarget(sel *manifest.SelectiveInput, t manifest.SelectiveTarget, byPath map[string]probe.ExistingPartition) error {
	if t.Path == "" || t.Path == sel.Disk {
		return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (selective-partitions): target %q cannot be the whole disk", t.Path)
	}
	part, ok := byPath[t.Path]
	if !ok {
		return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (selective-partitions): target %s not found on %s", t.Path, sel.Disk)
	}
	ptLower := strings.ToLower(part.PartType)
	if desc, bad := protectedPartTypes[ptLower]; bad && t.Role != "esp" {
		return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (selective-partitions): target %s is protected %s (%s)", part.Path, desc, part.PartType)
	}
	fsLower := strings.ToLower(part.FSType)
	if protectedFSTypes[fsLower] && !labelMatches(t.Role, part) {
		return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (selective-partitions): target %s has protected filesystem %q without matching label", part.Path, fsLower)
	}
	if !sel.AllowUnlabeled && !labelMatches(t.Role, part) {
		return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused (selective-partitions): target %s missing matching label for role %s", part.Path, t.Role)
	}
	return nil
}

func labelMatches(role string, p probe.ExistingPartition) bool {
	prefixes := roleLabels[role]
	for _, want := range prefixes {
		if strings.EqualFold(p.Label, want) || strings.EqualFold(p.PartLabel, want) {
			return true
		}
		if role == "zfs" && (strings.HasPrefix(strings.ToLower(p.Label), want) || strings.HasPrefix(strings.ToLower(p.PartLabel), want)) {
			return true
		}
	}
	_ = fmt.Sprintf("")
	return false
}
