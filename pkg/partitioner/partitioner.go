package partitioner

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/probe"
)

const (
	sectorsPerMiB   int64 = 2048
	gptBackupReserve int64 = 2048 // 1 MiB >= 34 sectors
	efiTypeGUID           = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
	biosBootGUID          = "21686148-6449-6e6f-744e-656564454649"
	linuxFSGUID           = "0fc63daf-8483-4772-8e79-3d69d8477de4"
	swapTypeGUID          = "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f"
	zfsTypeShort          = "bf01"
	luksOverheadMiB int64 = 32
)

type StorageGraph struct {
	Disks         []DiskSpec        `json:"disks"`
	Raids         []RaidSpec        `json:"raids,omitempty"`
	LUKS          []LuksSpec        `json:"luks,omitempty"`
	ZfsPools      []ZfsPoolSpec     `json:"zfsPools,omitempty"`
	BtrfsSubvols  []BtrfsSubvolSpec `json:"btrfsSubvols,omitempty"`
	Mounts        []MountSpec       `json:"mounts,omitempty"`
	SfdiskScripts map[string]string `json:"sfdiskScripts,omitempty"`
}

type DiskSpec struct {
	Path       string          `json:"path"`
	SizeMB     int64           `json:"sizeMB"`
	TableMode  string          `json:"tableMode"`
	BIOSBoot   bool            `json:"biosBoot,omitempty"`
	CloneTo    []string        `json:"cloneTo,omitempty"`
	Partitions []PartitionSpec `json:"partitions"`
}

type PartitionSpec struct {
	Number              int    `json:"number"`
	Label               string `json:"label,omitempty"`
	TypeGUID            string `json:"typeGUID,omitempty"`
	Action              string `json:"action"`
	StartMiB            int64  `json:"startMiB,omitempty"`
	SizeExpr            string `json:"sizeExpr,omitempty"`
	ResolvedStartSector int64  `json:"resolvedStartSector,omitempty"`
	ResolvedSectorCount int64  `json:"resolvedSectorCount,omitempty"`
	FSType              string `json:"fsType,omitempty"`
	MountPoint          string `json:"mountPoint,omitempty"`
	Role                string `json:"role,omitempty"`
}

type RaidSpec struct {
	Name       string   `json:"name"`
	Level      string   `json:"level"`
	Members    []string `json:"members"`
	FSType     string   `json:"fsType,omitempty"`
	MountPoint string   `json:"mountPoint,omitempty"`
}

type LuksSpec struct {
	Name               string `json:"name"`
	Source             string `json:"source"`
	TPM2               bool   `json:"tpm2"`
	HeaderOverheadMiB  int64  `json:"headerOverheadMiB"`
	EphemeralCryptSwap bool   `json:"ephemeralCryptSwap,omitempty"`
}

type ZfsPoolSpec struct {
	PoolName string   `json:"poolName"`
	Topology string   `json:"topology"`
	Vdevs    []string `json:"vdevs"`
	Slog     []string `json:"slog,omitempty"`
	L2arc    []string `json:"l2arc,omitempty"`
	Spares   []string `json:"spares,omitempty"`
	Ashift   int      `json:"ashift"`
}

type BtrfsSubvolSpec struct {
	Device     string `json:"device"`
	Name       string `json:"name"`
	MountPoint string `json:"mountPoint"`
	MountOpts  string `json:"mountOpts"`
}

type MountSpec struct {
	Device     string `json:"device"`
	MountPoint string `json:"mountPoint"`
	FSType     string `json:"fsType,omitempty"`
}

// Compile builds a validated StorageGraph IR for preset or custom layouts.
func Compile(m *manifest.ImageManifest, p *manifest.InstallPlan, fix *probe.Fixture) (*StorageGraph, error) {
	if p.Layout == "custom" {
		return compileCustom(m, p, fix)
	}
	return compilePreset(m, p, fix)
}

func compilePreset(m *manifest.ImageManifest, p *manifest.InstallPlan, fix *probe.Fixture) (*StorageGraph, error) {
	if len(p.Disks.System) == 0 {
		return nil, manifest.NewExitError(manifest.ExitValidation, "Validation error: disks.system must list at least one target disk")
	}
	primaryPath := p.Disks.System[0]
	primaryDisk, ok := fix.FindDisk(primaryPath)
	if !ok {
		return nil, manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused: target disk %s not found in probe results", primaryPath)
	}
	if m.MinHardware.DiskMB > 0 && primaryDisk.SizeMB < int64(m.MinHardware.DiskMB) {
		return nil, manifest.NewExitError(manifest.ExitSafetyRefuse, "Capacity refusal: disk %s (%d MiB) < minHardware.diskMB (%d MiB)", primaryPath, primaryDisk.SizeMB, m.MinHardware.DiskMB)
	}
	sg := &StorageGraph{SfdiskScripts: make(map[string]string)}
	primarySpec, err := buildPresetDisk(m, p, primaryDisk, fix.HostRAMMB)
	if err != nil {
		return nil, err
	}
	if err := resolveAndValidateDisk(m, p.Layout, &primarySpec); err != nil {
		return nil, err
	}
	sg.Disks = append(sg.Disks, primarySpec)
	sg.SfdiskScripts[primarySpec.Path] = renderSfdisk(primarySpec)
	clonePeers := p.Disks.System[1:]
	if len(clonePeers) > 0 {
		for _, peerPath := range clonePeers {
			peerDisk, ok := fix.FindDisk(peerPath)
			if !ok {
				return nil, manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused: peer disk %s not found", peerPath)
			}
			peerSpec, err := cloneDiskSpec(primarySpec, peerDisk)
			if err != nil {
				return nil, err
			}
			sg.Disks = append(sg.Disks, peerSpec)
			sg.SfdiskScripts[peerSpec.Path] = renderSfdisk(peerSpec)
		}
	}
	wireLogicalLayers(sg, m, p)
	return sg, validateTopology(sg)
}

func buildPresetDisk(m *manifest.ImageManifest, p *manifest.InstallPlan, d probe.DiskDevice, ramMB int) (DiskSpec, error) {
	spec := DiskSpec{Path: d.Path, SizeMB: d.SizeMB, TableMode: "gpt-new"}
	prefix := m.Branding.LabelPrefix
	switch p.Layout {
	case "uki-compact":
		espMB := int64(512)
		if d.SizeMB < 1024 {
			espMB = 320
		}
		if shouldCarveEdgeVault(d.SizeMB, p.TailReserve) {
			spec.Partitions = []PartitionSpec{
				{Number: 1, Label: strings.ToUpper(prefix) + "_ESP", TypeGUID: efiTypeGUID, Action: "create", StartMiB: 1, SizeExpr: fixedExpr(espMB), FSType: "vfat", Role: "esp"},
				{Number: 2, Label: "cidata", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: fixedExpr(128), FSType: "vfat", Role: "data"},
				{Number: 3, Label: strings.ToUpper(prefix) + "_VAULT", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: edgeVaultSizeExpr(p.TailReserve), Role: "edge-vault"},
			}
		} else {
			spec.Partitions = []PartitionSpec{
				{Number: 1, Label: strings.ToUpper(prefix) + "_ESP", TypeGUID: efiTypeGUID, Action: "create", StartMiB: 1, SizeExpr: fixedExpr(espMB), FSType: "vfat", Role: "esp"},
				{Number: 2, Label: "cidata", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: "remainder", FSType: "vfat", Role: "data"},
			}
		}
	case "uki-dual-esp":
		espMB := int64(512)
		if d.SizeMB < 1536 {
			espMB = 384
		}
		if shouldCarveEdgeVault(d.SizeMB, p.TailReserve) {
			spec.Partitions = []PartitionSpec{
				{Number: 1, Label: strings.ToUpper(prefix) + "_ESP_A", TypeGUID: efiTypeGUID, Action: "create", StartMiB: 1, SizeExpr: fixedExpr(espMB), FSType: "vfat", Role: "esp"},
				{Number: 2, Label: strings.ToUpper(prefix) + "_ESP_B", TypeGUID: efiTypeGUID, Action: "create", SizeExpr: fixedExpr(espMB), FSType: "vfat", Role: "esp-standby"},
				{Number: 3, Label: "cidata", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: fixedExpr(128), FSType: "vfat", Role: "data"},
				{Number: 4, Label: strings.ToUpper(prefix) + "_VAULT", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: edgeVaultSizeExpr(p.TailReserve), Role: "edge-vault"},
			}
		} else {
			spec.Partitions = []PartitionSpec{
				{Number: 1, Label: strings.ToUpper(prefix) + "_ESP_A", TypeGUID: efiTypeGUID, Action: "create", StartMiB: 1, SizeExpr: fixedExpr(espMB), FSType: "vfat", Role: "esp"},
				{Number: 2, Label: strings.ToUpper(prefix) + "_ESP_B", TypeGUID: efiTypeGUID, Action: "create", SizeExpr: fixedExpr(espMB), FSType: "vfat", Role: "esp-standby"},
				{Number: 3, Label: "cidata", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: "remainder", FSType: "vfat", Role: "data"},
			}
		}
	case "zfs-zbm", "btrfs-snapper", "ext4-root":
		spec.Partitions = buildSnapshotOrRootPartitions(prefix, p, d.SizeMB, ramMB)
	case "ab":
		slotMB := int64(p.Disks.SlotMB)
		if slotMB < 2048 {
			slotMB = 4096
		}
		spec.Partitions = []PartitionSpec{
			{Number: 1, Label: strings.ToUpper(prefix) + "_EFI", TypeGUID: efiTypeGUID, Action: "create", StartMiB: 1, SizeExpr: fixedExpr(512), FSType: "vfat", MountPoint: "/boot/efi", Role: "esp"},
			{Number: 2, Label: prefix + "_root_a", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: fixedExpr(slotMB), FSType: "ext4", MountPoint: "/", Role: "root"},
			{Number: 3, Label: prefix + "_root_b", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: fixedExpr(slotMB), FSType: "ext4", Role: "root-standby"},
			{Number: 4, Label: prefix + "_data", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: "remainder", FSType: "ext4", MountPoint: "/var/lib/" + m.Branding.StateDirName, Role: "data"},
		}
		applyTailReserve(&spec, prefix, p.TailReserve, d.SizeMB)
	default:
		return DiskSpec{}, manifest.NewExitError(manifest.ExitValidation, "Validation error: unsupported layout %q", p.Layout)
	}
	return spec, nil
}

func buildSnapshotOrRootPartitions(prefix string, p *manifest.InstallPlan, diskMB int64, ramMB int) []PartitionSpec {
	useTail := diskMB >= 131072 || p.TailReserve != nil
	if p.TailReserve != nil && p.TailReserve.Mode == "unallocated" {
		useTail = false
	}
	rootMB := int64(p.Disks.RootGB) * 1024
	if rootMB <= 0 {
		rootMB = 65536
		if !useTail {
			rootMB = diskMB - 512 - 16
		}
	}
	swapMB := computeSwapMB(p, ramMB, diskMB, useTail)
	efiLabel := strings.ToUpper(prefix) + "_EFI"
	if p.Layout == "zfs-zbm" {
		efiLabel = "ZBM-EFI"
	}
	parts := []PartitionSpec{
		{Number: 1, Label: efiLabel, TypeGUID: efiTypeGUID, Action: "create", StartMiB: 1, SizeExpr: fixedExpr(512), FSType: "vfat", MountPoint: "/boot/efi", Role: "esp"},
	}
	switch p.Layout {
	case "zfs-zbm":
		parts = append(parts, PartitionSpec{Number: 2, Label: prefix + "_zroot_1", TypeGUID: zfsTypeShort, Action: "create", SizeExpr: fixedExpr(rootMB), Role: "zroot"})
	case "btrfs-snapper":
		parts = append(parts, PartitionSpec{Number: 2, Label: prefix + "_btrfs_1", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: fixedExpr(rootMB), FSType: "btrfs", MountPoint: "/", Role: "root"})
	default:
		parts = append(parts, PartitionSpec{Number: 2, Label: prefix + "_root", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: fixedExpr(rootMB), FSType: "ext4", MountPoint: "/", Role: "root"})
	}
	nextNum := 3
	if swapMB > 0 {
		parts = append(parts, PartitionSpec{Number: nextNum, Label: prefix + "_swap", TypeGUID: swapTypeGUID, Action: "create", SizeExpr: fixedExpr(swapMB), FSType: "swap", Role: "swap"})
		nextNum++
	}
	if useTail {
		mode := "zfs-pool"
		if p.TailReserve != nil && p.TailReserve.Mode != "" {
			mode = p.TailReserve.Mode
		}
		if tailPart, ok := buildTailPartition(prefix, nextNum, mode); ok {
			parts = append(parts, tailPart)
		}
	}
	return parts
}

func buildTailPartition(prefix string, num int, mode string) (PartitionSpec, bool) {
	switch mode {
	case "", "zfs-pool":
		return PartitionSpec{Number: num, Label: prefix + "_zfs_1", TypeGUID: zfsTypeShort, Action: "create", SizeExpr: "remainder", Role: "zfs"}, true
	case "btrfs-data":
		return PartitionSpec{Number: num, Label: prefix + "_tank_1", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: "remainder", FSType: "btrfs", MountPoint: "/mnt/tank", Role: "data"}, true
	case "ext4-data":
		return PartitionSpec{Number: num, Label: prefix + "_tank_1", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: "remainder", FSType: "ext4", MountPoint: "/mnt/tank", Role: "data"}, true
	case "xfs-data":
		return PartitionSpec{Number: num, Label: prefix + "_tank_1", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: "remainder", FSType: "xfs", MountPoint: "/mnt/tank", Role: "data"}, true
	case "raw-partition":
		return PartitionSpec{Number: num, Label: prefix + "_raw_1", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: "remainder", Role: "raw"}, true
	case "edge-vault":
		return PartitionSpec{Number: num, Label: strings.ToUpper(prefix) + "_VAULT", TypeGUID: linuxFSGUID, Action: "create", SizeExpr: "remainder", Role: "edge-vault"}, true
	default:
		return PartitionSpec{}, false
	}
}

func shouldCarveEdgeVault(diskMB int64, tr *manifest.TailReserve) bool {
	if tr != nil && tr.Mode == "unallocated" {
		return false
	}
	if tr != nil && tr.Mode == "edge-vault" {
		return true
	}
	return diskMB >= 65536
}

func edgeVaultSizeExpr(tr *manifest.TailReserve) string {
	if tr != nil && strings.TrimSpace(tr.SizeSpec) != "" {
		return strings.TrimSpace(tr.SizeSpec)
	}
	return "remainder"
}

func applyTailReserve(spec *DiskSpec, prefix string, tr *manifest.TailReserve, diskMB int64) {
	if tr == nil || tr.Mode == "unallocated" || diskMB < 131072 {
		return
	}
	last := &spec.Partitions[len(spec.Partitions)-1]
	if last.SizeExpr == "remainder" {
		last.SizeExpr = fixedExpr(8192)
	}
	if tailPart, ok := buildTailPartition(prefix, len(spec.Partitions)+1, tr.Mode); ok {
		spec.Partitions = append(spec.Partitions, tailPart)
	}
}

func computeSwapMB(p *manifest.InstallPlan, ramMB int, diskMB int64, useTail bool) int64 {
	if p.Disks.SwapGB < 0 {
		return 0
	}
	if p.Disks.SwapGB > 0 {
		return int64(p.Disks.SwapGB) * 1024
	}
	if !useTail && diskMB < 131072 {
		return 0
	}
	if ramMB <= 0 {
		ramMB = p.HostRAMMB
	}
	if ramMB <= 0 {
		return 16384
	}
	if ramMB < 4096 {
		return 4096
	}
	if ramMB > 16384 {
		return 16384
	}
	return int64(ramMB)
}

func compileCustom(m *manifest.ImageManifest, p *manifest.InstallPlan, fix *probe.Fixture) (*StorageGraph, error) {
	sg := &StorageGraph{SfdiskScripts: make(map[string]string)}
	for _, cd := range p.PartitionTable {
		disk, ok := fix.FindDisk(cd.Path)
		if !ok {
			return nil, manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused: custom disk %s not found in probe results", cd.Path)
		}
		ds := DiskSpec{Path: cd.Path, SizeMB: disk.SizeMB, TableMode: cd.TableMode, BIOSBoot: cd.BIOSBoot, CloneTo: cd.CloneTo}
		for _, cp := range cd.Partitions {
			ds.Partitions = append(ds.Partitions, PartitionSpec{
				Number: cp.Number, Label: cp.Label, TypeGUID: cp.TypeGUID, Action: cp.Action,
				StartMiB: cp.StartMiB, SizeExpr: cp.SizeExpr, FSType: cp.FSType, MountPoint: cp.MountPoint, Role: cp.Role,
			})
		}
		if err := resolveAndValidateDisk(m, "custom", &ds); err != nil {
			return nil, err
		}
		sg.Disks = append(sg.Disks, ds)
		sg.SfdiskScripts[ds.Path] = renderSfdisk(ds)
		for _, peerPath := range cd.CloneTo {
			peerDisk, ok := fix.FindDisk(peerPath)
			if !ok {
				return nil, manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused: custom clone target %s not found", peerPath)
			}
			peerSpec, err := cloneDiskSpec(ds, peerDisk)
			if err != nil {
				return nil, err
			}
			sg.Disks = append(sg.Disks, peerSpec)
			sg.SfdiskScripts[peerSpec.Path] = renderSfdisk(peerSpec)
		}
	}
	wireLogicalLayers(sg, m, p)
	return sg, validateTopology(sg)
}

func resolveAndValidateDisk(m *manifest.ImageManifest, layout string, d *DiskSpec) error {
	totalSectors := d.SizeMB * sectorsPerMiB
	usableEnd := totalSectors - gptBackupReserve
	remainderCount := 0
	var remIdx int
	for i := range d.Partitions {
		if d.Partitions[i].SizeExpr == "remainder" {
			remainderCount++
			remIdx = i
		}
	}
	if remainderCount > 1 {
		return manifest.NewExitError(manifest.ExitValidation, "Geometry error: disk %s declares more than one 'remainder' partition", d.Path)
	}
	cursor := sectorsPerMiB
	var usedSectors int64
	for i := range d.Partitions {
		pt := &d.Partitions[i]
		if pt.Action == "preserve" || pt.Action == "mount-keep" {
			continue
		}
		if pt.StartMiB > 0 {
			cursor = pt.StartMiB * sectorsPerMiB
		}
		if cursor%sectorsPerMiB != 0 {
			return manifest.NewExitError(manifest.ExitValidation, "Geometry error: partition p%d start on %s is not 1 MiB aligned", pt.Number, d.Path)
		}
		pt.ResolvedStartSector = cursor
		if pt.SizeExpr == "remainder" {
			continue
		}
		sz, err := parseSizeSectors(pt.SizeExpr, totalSectors, usableEnd-cursor)
		if err != nil {
			return err
		}
		pt.ResolvedSectorCount = sz
		cursor += sz
		usedSectors += sz
	}
	if remainderCount == 1 {
		pt := &d.Partitions[remIdx]
		if usableEnd <= pt.ResolvedStartSector {
			return manifest.NewExitError(manifest.ExitSafetyRefuse, "Capacity refusal: disk %s has no space left for remainder partition p%d", d.Path, pt.Number)
		}
		pt.ResolvedSectorCount = usableEnd - pt.ResolvedStartSector
	}
	return validateDiskGeometry(m, layout, d, usableEnd)
}

func validateDiskGeometry(m *manifest.ImageManifest, layout string, d *DiskSpec, usableEnd int64) error {
	type span struct{ num int; start, end int64 }
	var spans []span
	mounts := map[string]bool{}
	for _, pt := range d.Partitions {
		if pt.MountPoint != "" {
			if mounts[pt.MountPoint] {
				return manifest.NewExitError(manifest.ExitValidation, "Geometry error: duplicate mountPoint %q on %s", pt.MountPoint, d.Path)
			}
			mounts[pt.MountPoint] = true
		}
		if pt.Action == "preserve" || pt.Action == "mount-keep" {
			continue
		}
		end := pt.ResolvedStartSector + pt.ResolvedSectorCount
		if end > usableEnd {
			return manifest.NewExitError(manifest.ExitValidation, "Geometry error: partition p%d on %s collides with backup GPT reserve", pt.Number, d.Path)
		}
		spans = append(spans, span{pt.Number, pt.ResolvedStartSector, end})
		sizeMB := pt.ResolvedSectorCount / sectorsPerMiB
		if (pt.MountPoint == "/" || pt.Role == "zroot") && layout != "uki-compact" && layout != "uki-dual-esp" {
			needMB := int64(m.InstalledSizeMB + 512)
			if sizeMB < needMB {
				return manifest.NewExitError(manifest.ExitSafetyRefuse, "Capacity refusal: root partition %s (%d MiB) is smaller than required installedSizeMB + 512 MiB (%d MiB)", partPath(d.Path, pt.Number), sizeMB, needMB)
			}
		}
		if (pt.Role == "esp" || strings.EqualFold(pt.TypeGUID, efiTypeGUID)) && sizeMB < 256 {
			return manifest.NewExitError(manifest.ExitSafetyRefuse, "Capacity refusal: EFI partition %s (%d MiB) is smaller than minimum 256 MiB", partPath(d.Path, pt.Number), sizeMB)
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	for i := 1; i < len(spans); i++ {
		if spans[i].start < spans[i-1].end {
			return manifest.NewExitError(manifest.ExitValidation, "Geometry error: partitions p%d and p%d overlap on %s", spans[i-1].num, spans[i].num, d.Path)
		}
	}
	return nil
}

func cloneDiskSpec(src DiskSpec, peer probe.DiskDevice) (DiskSpec, error) {
	var maxEnd int64
	for _, pt := range src.Partitions {
		if end := pt.ResolvedStartSector + pt.ResolvedSectorCount; end > maxEnd {
			maxEnd = end
		}
	}
	if peer.SizeMB*sectorsPerMiB < maxEnd+gptBackupReserve {
		return DiskSpec{}, manifest.NewExitError(manifest.ExitSafetyRefuse, "Capacity refusal: clone target %s (%d MiB) is smaller than primary disk", peer.Path, peer.SizeMB)
	}
	out := src
	out.Path = peer.Path
	out.SizeMB = peer.SizeMB
	out.Partitions = make([]PartitionSpec, len(src.Partitions))
	copy(out.Partitions, src.Partitions)
	return out, nil
}

func wireLogicalLayers(sg *StorageGraph, m *manifest.ImageManifest, p *manifest.InstallPlan) {
	var zrootVdevs, tankVdevs []string
	for idx, d := range sg.Disks {
		for _, pt := range d.Partitions {
			pp := partPath(d.Path, pt.Number)
			switch pt.Role {
			case "zroot":
				zrootVdevs = append(zrootVdevs, pp)
			case "zfs":
				tankVdevs = append(tankVdevs, pp)
			case "swap":
				if p.Encryption != nil && p.Encryption.LUKS2 {
					sg.LUKS = append(sg.LUKS, LuksSpec{Name: "cryptswap", Source: pp, TPM2: false, HeaderOverheadMiB: luksOverheadMiB, EphemeralCryptSwap: true})
				}
			}
			if idx == 0 && pt.MountPoint != "" && pt.Action != "preserve" {
				sg.Mounts = append(sg.Mounts, MountSpec{Device: pp, MountPoint: pt.MountPoint, FSType: pt.FSType})
			}
			if pt.FSType == "btrfs" && pt.MountPoint == "/" {
				stateSub := "@var_lib_" + m.Branding.StateDirName
				for _, sub := range [][2]string{
					{"@", "/"},
					{"@snapshots", "/.snapshots"},
					{"@home", "/home"},
					{"@var_log", "/var/log"},
					{"@var_lib_rancher", "/var/lib/rancher"},
					{stateSub, "/var/lib/" + m.Branding.StateDirName},
				} {
					sg.BtrfsSubvols = append(sg.BtrfsSubvols, BtrfsSubvolSpec{Device: pp, Name: sub[0], MountPoint: sub[1], MountOpts: "compress=zstd,noatime"})
				}
			}
		}
	}
	if len(zrootVdevs) > 0 {
		sg.ZfsPools = append(sg.ZfsPools, ZfsPoolSpec{PoolName: "zroot", Topology: pickTopology(zrootVdevs, p.Disks.ZfsTopology), Vdevs: zrootVdevs, Ashift: 12})
	}
	tankVdevs = append(tankVdevs, p.Disks.ZfsExtra...)
	if len(tankVdevs) > 0 {
		topo := p.Disks.ZfsTopology
		poolName := "tank"
		if p.TailReserve != nil {
			if p.TailReserve.PoolName != "" {
				poolName = p.TailReserve.PoolName
			}
			if p.TailReserve.Topology != "" {
				topo = p.TailReserve.Topology
			}
		}
		sg.ZfsPools = append(sg.ZfsPools, ZfsPoolSpec{
			PoolName: poolName, Topology: pickTopology(tankVdevs, topo),
			Vdevs: tankVdevs, Slog: p.Disks.ZfsSlog, L2arc: p.Disks.ZfsL2arc, Spares: p.Disks.ZfsSpare, Ashift: 12,
		})
	}
}

func validateTopology(sg *StorageGraph) error {
	seen := map[string]bool{}
	for _, zp := range sg.ZfsPools {
		if seen[zp.PoolName] {
			return manifest.NewExitError(manifest.ExitValidation, "Geometry error: duplicate ZFS poolName %q", zp.PoolName)
		}
		seen[zp.PoolName] = true
		n := len(zp.Vdevs)
		switch zp.Topology {
		case "mirror":
			if n < 2 {
				return manifest.NewExitError(manifest.ExitValidation, "Geometry error: mirror pool %q requires >= 2 vdevs, got %d", zp.PoolName, n)
			}
		case "raidz1":
			if n < 3 {
				return manifest.NewExitError(manifest.ExitValidation, "Geometry error: raidz1 pool %q requires >= 3 vdevs, got %d", zp.PoolName, n)
			}
		case "raidz2":
			if n < 4 {
				return manifest.NewExitError(manifest.ExitValidation, "Geometry error: raidz2 pool %q requires >= 4 vdevs, got %d", zp.PoolName, n)
			}
		case "raidz3":
			if n < 5 {
				return manifest.NewExitError(manifest.ExitValidation, "Geometry error: raidz3 pool %q requires >= 5 vdevs, got %d", zp.PoolName, n)
			}
		}
	}
	return nil
}

func pickTopology(vdevs []string, requested string) string {
	if requested != "" && requested != "auto" {
		return requested
	}
	if len(vdevs) >= 2 {
		return "mirror"
	}
	return "single"
}

func parseSizeSectors(expr string, totalSectors, freeSectors int64) (int64, error) {
	switch {
	case strings.HasPrefix(expr, "fixed:") && strings.HasSuffix(expr, "MiB"):
		val, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(expr, "fixed:"), "MiB"), 10, 64)
		if err != nil || val <= 0 {
			return 0, manifest.NewExitError(manifest.ExitValidation, "Geometry error: invalid sizeExpr %q", expr)
		}
		return val * sectorsPerMiB, nil
	case strings.HasPrefix(expr, "percent-disk:") && strings.HasSuffix(expr, "%"):
		pct, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(expr, "percent-disk:"), "%"), 10, 64)
		if err != nil || pct <= 0 || pct > 100 {
			return 0, manifest.NewExitError(manifest.ExitValidation, "Geometry error: invalid sizeExpr %q", expr)
		}
		return ((totalSectors * pct / 100) / sectorsPerMiB) * sectorsPerMiB, nil
	case strings.HasPrefix(expr, "percent-free:") && strings.HasSuffix(expr, "%"):
		pct, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(expr, "percent-free:"), "%"), 10, 64)
		if err != nil || pct <= 0 || pct > 100 {
			return 0, manifest.NewExitError(manifest.ExitValidation, "Geometry error: invalid sizeExpr %q", expr)
		}
		return ((freeSectors * pct / 100) / sectorsPerMiB) * sectorsPerMiB, nil
	default:
		return 0, manifest.NewExitError(manifest.ExitValidation, "Geometry error: unsupported sizeExpr %q", expr)
	}
}

func renderSfdisk(d DiskSpec) string {
	var b strings.Builder
	b.WriteString("label: gpt\nunit: sectors\n")
	for _, pt := range d.Partitions {
		if pt.Action == "preserve" || pt.Action == "mount-keep" {
			continue
		}
		fmt.Fprintf(&b, "%s : start=%d, size=%d, type=%s, name=%q\n", partPath(d.Path, pt.Number), pt.ResolvedStartSector, pt.ResolvedSectorCount, pt.TypeGUID, pt.Label)
	}
	return b.String()
}

func fixedExpr(mb int64) string { return fmt.Sprintf("fixed:%dMiB", mb) }

func partPath(disk string, num int) string {
	if len(disk) > 0 && disk[len(disk)-1] >= '0' && disk[len(disk)-1] <= '9' {
		return fmt.Sprintf("%sp%d", disk, num)
	}
	return fmt.Sprintf("%s%d", disk, num)
}
