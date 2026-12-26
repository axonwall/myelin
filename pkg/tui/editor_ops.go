package tui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/partitioner"
)

const (
	guidEFI     = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
	guidLinuxFS = "0fc63daf-8483-4772-8e79-3d69d8477de4"
	guidSwap    = "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f"
	guidZFS     = "bf01"
)

// ParseSizeInput converts human size expressions (64G, 512M, 25%, free:50%, remainder)
// into canonical partitioner SizeExpr strings.
func ParseSizeInput(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	switch low {
	case "remainder", "rest", "max", "all", "100%":
		return "remainder", nil
	}
	if strings.HasPrefix(low, "fixed:") || strings.HasPrefix(low, "percent-disk:") || strings.HasPrefix(low, "percent-free:") {
		return s, nil
	}
	if strings.HasPrefix(low, "free:") && strings.HasSuffix(low, "%") {
		pct := strings.TrimSuffix(strings.TrimPrefix(low, "free:"), "%")
		n, err := strconv.ParseInt(pct, 10, 64)
		if err != nil || n <= 0 || n > 100 {
			return "", fmt.Errorf("invalid free percentage %q", raw)
		}
		return fmt.Sprintf("percent-free:%d%%", n), nil
	}
	if strings.HasSuffix(low, "%") {
		pct := strings.TrimSuffix(low, "%")
		n, err := strconv.ParseInt(pct, 10, 64)
		if err != nil || n <= 0 || n > 100 {
			return "", fmt.Errorf("invalid disk percentage %q", raw)
		}
		return fmt.Sprintf("percent-disk:%d%%", n), nil
	}
	mb, err := parseSizeMiB(low)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("fixed:%dMiB", mb), nil
}

func parseSizeMiB(low string) (int64, error) {
	mul := int64(1)
	numStr := low
	switch {
	case strings.HasSuffix(low, "tib"):
		mul, numStr = 1024*1024, strings.TrimSuffix(low, "tib")
	case strings.HasSuffix(low, "tb"):
		mul, numStr = 1024*1024, strings.TrimSuffix(low, "tb")
	case strings.HasSuffix(low, "t"):
		mul, numStr = 1024*1024, strings.TrimSuffix(low, "t")
	case strings.HasSuffix(low, "gib"):
		mul, numStr = 1024, strings.TrimSuffix(low, "gib")
	case strings.HasSuffix(low, "gb"):
		mul, numStr = 1024, strings.TrimSuffix(low, "gb")
	case strings.HasSuffix(low, "g"):
		mul, numStr = 1024, strings.TrimSuffix(low, "g")
	case strings.HasSuffix(low, "mib"):
		numStr = strings.TrimSuffix(low, "mib")
	case strings.HasSuffix(low, "mb"):
		numStr = strings.TrimSuffix(low, "mb")
	case strings.HasSuffix(low, "m"):
		numStr = strings.TrimSuffix(low, "m")
	}
	val, err := strconv.ParseFloat(strings.TrimSpace(numStr), 64)
	if err != nil || val <= 0 {
		return 0, fmt.Errorf("invalid size %q (examples: 64G, 512M, 25%%, remainder)", low)
	}
	mb := int64(val * float64(mul))
	if mb < 1 {
		return 0, fmt.Errorf("size %q must be at least 1 MiB", low)
	}
	return mb, nil
}

func (st *EditorState) commitParts(parts []partitioner.PartitionSpec, selectedRow int, okMsg string) error {
	d := st.StorageGraph.Disks[st.SelectedDisk]
	customParts := make([]manifest.CustomPartition, len(parts))
	for i, pt := range parts {
		startMiB := pt.StartMiB
		if i == 0 && startMiB == 0 && pt.Action != "preserve" && pt.Action != "mount-keep" {
			startMiB = 1
		}
		if i > 0 && pt.Action != "preserve" && pt.Action != "mount-keep" {
			startMiB = 0
		}
		sizeExpr := pt.SizeExpr
		if sizeExpr == "" && pt.ResolvedSectorCount > 0 {
			sizeExpr = fmt.Sprintf("fixed:%dMiB", pt.ResolvedSectorCount/sectorsPerMiB)
		}
		customParts[i] = manifest.CustomPartition{
			Number:     i + 1,
			Label:      pt.Label,
			TypeGUID:   pt.TypeGUID,
			Action:     pt.Action,
			StartMiB:   startMiB,
			SizeExpr:   sizeExpr,
			FSType:     pt.FSType,
			MountPoint: pt.MountPoint,
			Role:       pt.Role,
		}
	}
	clonePeers := clonePeersForDisk(st, d.Path)
	cand := *st.Plan
	cand.Layout = "custom"
	cand.PartitionTable = []manifest.CustomDisk{{
		Path:       d.Path,
		TableMode:  d.TableMode,
		BIOSBoot:   d.BIOSBoot,
		CloneTo:    clonePeers,
		Partitions: customParts,
	}}
	sg, err := partitioner.Compile(st.Manifest, &cand, st.Fixture)
	if err != nil {
		st.StatusMsg = "Rejected: " + err.Error()
		return err
	}
	// Preserve visual sector spans on preserve/mount-keep rows so UI stays informative.
	for i := range sg.Disks[0].Partitions {
		if sg.Disks[0].Partitions[i].ResolvedSectorCount == 0 && i < len(parts) {
			sg.Disks[0].Partitions[i].ResolvedStartSector = parts[i].ResolvedStartSector
			sg.Disks[0].Partitions[i].ResolvedSectorCount = parts[i].ResolvedSectorCount
		}
	}
	st.Plan = &cand
	st.StorageGraph = sg
	if selectedRow >= len(sg.Disks[0].Partitions) {
		selectedRow = len(sg.Disks[0].Partitions) - 1
	}
	if selectedRow < 0 {
		selectedRow = 0
	}
	st.SelectedRow = selectedRow
	st.StatusMsg = okMsg
	return nil
}

func clonePeersForDisk(st *EditorState, primary string) []string {
	var peers []string
	for _, sys := range st.Plan.Disks.System {
		if sys != primary {
			peers = append(peers, sys)
		}
	}
	return peers
}

func (st *EditorState) resizeSelected(sizeArg string) error {
	d := st.StorageGraph.Disks[st.SelectedDisk]
	if len(d.Partitions) == 0 || st.SelectedRow >= len(d.Partitions) {
		return nil
	}
	expr, err := ParseSizeInput(sizeArg)
	if err != nil {
		st.StatusMsg = err.Error()
		return err
	}
	parts := clonePartitions(d.Partitions)
	if expr == "remainder" {
		for i := range parts {
			if i != st.SelectedRow && parts[i].SizeExpr == "remainder" {
				mb := parts[i].ResolvedSectorCount / sectorsPerMiB
				if mb < 1 {
					mb = 1024
				}
				parts[i].SizeExpr = fmt.Sprintf("fixed:%dMiB", mb)
			}
		}
	}
	parts[st.SelectedRow].SizeExpr = expr
	return st.commitParts(parts, st.SelectedRow, fmt.Sprintf("Resized p%d -> %s", st.SelectedRow+1, expr))
}

func (st *EditorState) addPartitionArgs(args []string) error {
	d := st.StorageGraph.Disks[st.SelectedDisk]
	sizeExpr := "fixed:16384MiB"
	fsType, mountPoint, label := "ext4", "", ""
	if len(args) >= 1 && args[0] != "" {
		parsed, err := ParseSizeInput(args[0])
		if err != nil {
			st.StatusMsg = err.Error()
			return err
		}
		sizeExpr = parsed
	}
	if len(args) >= 2 && args[1] != "" {
		fsType = strings.ToLower(args[1])
	}
	if len(args) >= 3 && args[2] != "" && args[2] != "-" {
		mountPoint = args[2]
	}
	if len(args) >= 4 && args[3] != "" {
		label = args[3]
	}
	parts := clonePartitions(d.Partitions)
	nextNum := len(parts) + 1
	if label == "" {
		label = fmt.Sprintf("%s_part_%d", st.Manifest.Branding.LabelPrefix, nextNum)
	}
	newPart := partitioner.PartitionSpec{
		Number:     nextNum,
		Label:      label,
		Action:     "create",
		SizeExpr:   sizeExpr,
		MountPoint: mountPoint,
	}
	applyPartitionFS(&newPart, fsType)
	insertIdx := len(parts)
	if sizeExpr != "remainder" && len(parts) > 0 && parts[len(parts)-1].SizeExpr == "remainder" {
		insertIdx = len(parts) - 1
	}
	parts = append(parts[:insertIdx], append([]partitioner.PartitionSpec{newPart}, parts[insertIdx:]...)...)
	return st.commitParts(parts, insertIdx, fmt.Sprintf("Added partition p%d (%s %s)", insertIdx+1, sizeExpr, fsType))
}

func (st *EditorState) setSelectedFS(fsArg string) error {
	d := st.StorageGraph.Disks[st.SelectedDisk]
	if st.SelectedRow >= len(d.Partitions) {
		return nil
	}
	parts := clonePartitions(d.Partitions)
	if !applyPartitionFS(&parts[st.SelectedRow], strings.ToLower(strings.TrimSpace(fsArg))) {
		err := fmt.Errorf("unknown filesystem %q (use: ext4, xfs, btrfs, zfs, zroot, swap, vfat, raw)", fsArg)
		st.StatusMsg = err.Error()
		return err
	}
	pt := parts[st.SelectedRow]
	return st.commitParts(parts, st.SelectedRow, fmt.Sprintf("Updated p%d -> %s (%s)", st.SelectedRow+1, pt.FSType, pt.Role))
}

func applyPartitionFS(pt *partitioner.PartitionSpec, fs string) bool {
	switch fs {
	case "ext4", "xfs":
		pt.FSType, pt.TypeGUID, pt.Role = fs, guidLinuxFS, "data"
	case "btrfs":
		pt.FSType, pt.TypeGUID = "btrfs", guidLinuxFS
		if pt.MountPoint == "/" {
			pt.Role = "root"
		} else {
			pt.Role = "data"
		}
	case "zfs", "tank":
		pt.FSType, pt.TypeGUID, pt.Role, pt.MountPoint = "", guidZFS, "zfs", ""
	case "zroot":
		pt.FSType, pt.TypeGUID, pt.Role, pt.MountPoint = "", guidZFS, "zroot", ""
	case "swap":
		pt.FSType, pt.TypeGUID, pt.Role, pt.MountPoint = "swap", guidSwap, "swap", ""
	case "vfat", "fat32", "efi":
		pt.FSType, pt.TypeGUID, pt.Role = "vfat", guidEFI, "esp"
		if pt.MountPoint == "" {
			pt.MountPoint = "/boot/efi"
		}
	case "raw":
		pt.FSType, pt.TypeGUID, pt.Role, pt.MountPoint = "", guidLinuxFS, "raw", ""
	case "edge-vault", "vault":
		pt.FSType, pt.TypeGUID, pt.Role, pt.MountPoint = "", guidLinuxFS, "edge-vault", ""
	default:
		return false
	}
	return true
}

func (st *EditorState) setSelectedLabel(lbl string) error {
	d := st.StorageGraph.Disks[st.SelectedDisk]
	if st.SelectedRow >= len(d.Partitions) || strings.TrimSpace(lbl) == "" {
		return nil
	}
	parts := clonePartitions(d.Partitions)
	parts[st.SelectedRow].Label = strings.TrimSpace(lbl)
	return st.commitParts(parts, st.SelectedRow, fmt.Sprintf("Renamed p%d label -> %s", st.SelectedRow+1, parts[st.SelectedRow].Label))
}

func (st *EditorState) setSelectedMount(mp string) error {
	d := st.StorageGraph.Disks[st.SelectedDisk]
	if st.SelectedRow >= len(d.Partitions) {
		return nil
	}
	parts := clonePartitions(d.Partitions)
	cleaned := strings.TrimSpace(mp)
	if cleaned == "-" || strings.EqualFold(cleaned, "none") {
		cleaned = ""
	}
	parts[st.SelectedRow].MountPoint = cleaned
	if cleaned == "/" && parts[st.SelectedRow].Role == "data" {
		parts[st.SelectedRow].Role = "root"
	}
	return st.commitParts(parts, st.SelectedRow, fmt.Sprintf("Updated p%d mountPoint -> %q", st.SelectedRow+1, cleaned))
}

func (st *EditorState) moveSelected(delta int) error {
	d := st.StorageGraph.Disks[st.SelectedDisk]
	target := st.SelectedRow + delta
	if target < 0 || target >= len(d.Partitions) {
		return nil
	}
	parts := clonePartitions(d.Partitions)
	parts[st.SelectedRow], parts[target] = parts[target], parts[st.SelectedRow]
	return st.commitParts(parts, target, fmt.Sprintf("Moved partition to p%d", target+1))
}

func (st *EditorState) setTailMode(raw string) error {
	mode := normalizeTailMode(raw)
	if mode == "" {
		err := fmt.Errorf("unknown tail mode %q (use: zfs, btrfs, ext4, xfs, raw, none)", raw)
		st.StatusMsg = err.Error()
		return err
	}
	st.Plan.Layout = st.BaseLayout
	st.Plan.PartitionTable = nil
	st.Plan.TailReserve = &manifest.TailReserve{Mode: mode, PoolName: "tank", SizeSpec: "remainder"}
	sg, err := partitioner.Compile(st.Manifest, st.Plan, st.Fixture)
	if err != nil {
		st.StatusMsg = err.Error()
		return err
	}
	st.StorageGraph = sg
	st.StatusMsg = fmt.Sprintf("Tail remainder mode -> %s", mode)
	return nil
}

func normalizeTailMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "zfs", "zfs-pool", "tank":
		return "zfs-pool"
	case "btrfs", "btrfs-data":
		return "btrfs-data"
	case "ext4", "ext4-data":
		return "ext4-data"
	case "xfs", "xfs-data":
		return "xfs-data"
	case "raw", "raw-partition":
		return "raw-partition"
	case "edge-vault", "vault":
		return "edge-vault"
	case "none", "unallocated", "off":
		return "unallocated"
	default:
		return ""
	}
}

func (st *EditorState) setQuickSwapGB(raw string) error {
	gb, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), "gb"), "g"))
	if err != nil || gb < 0 {
		st.StatusMsg = "Invalid swap GB (use 0 to disable, or e.g. 8, 16)"
		return fmt.Errorf("invalid swap size %q", raw)
	}
	d := st.StorageGraph.Disks[st.SelectedDisk]
	parts := clonePartitions(d.Partitions)
	swapIdx := -1
	for i, pt := range parts {
		if pt.Role == "swap" || pt.FSType == "swap" {
			swapIdx = i
			break
		}
	}
	if gb == 0 {
		if swapIdx >= 0 {
			parts = append(parts[:swapIdx], parts[swapIdx+1:]...)
			return st.commitParts(parts, st.SelectedRow, "Removed swap partition")
		}
		st.StatusMsg = "No swap partition present"
		return nil
	}
	expr := fmt.Sprintf("fixed:%dMiB", int64(gb)*1024)
	if swapIdx >= 0 {
		parts[swapIdx].SizeExpr = expr
		return st.commitParts(parts, swapIdx, fmt.Sprintf("Resized swap -> %d GiB", gb))
	}
	swapPart := partitioner.PartitionSpec{
		Label: st.Manifest.Branding.LabelPrefix + "_swap", TypeGUID: guidSwap, Action: "create", SizeExpr: expr, FSType: "swap", Role: "swap",
	}
	insertIdx := len(parts)
	if len(parts) > 0 && parts[len(parts)-1].SizeExpr == "remainder" {
		insertIdx = len(parts) - 1
	}
	parts = append(parts[:insertIdx], append([]partitioner.PartitionSpec{swapPart}, parts[insertIdx:]...)...)
	return st.commitParts(parts, insertIdx, fmt.Sprintf("Added %d GiB swap partition", gb))
}

func (st *EditorState) setQuickRootGB(raw string) error {
	gb, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), "gb"), "g"))
	if err != nil || gb <= 0 {
		st.StatusMsg = "Invalid root GB (e.g. 64, 128)"
		return fmt.Errorf("invalid root size %q", raw)
	}
	d := st.StorageGraph.Disks[st.SelectedDisk]
	parts := clonePartitions(d.Partitions)
	for i, pt := range parts {
		if pt.Role == "zroot" || pt.Role == "root" || pt.MountPoint == "/" {
			parts[i].SizeExpr = fmt.Sprintf("fixed:%dMiB", int64(gb)*1024)
			return st.commitParts(parts, i, fmt.Sprintf("Resized system root p%d -> %d GiB", i+1, gb))
		}
	}
	st.StatusMsg = "No root/zroot partition found"
	return nil
}

func clonePartitions(src []partitioner.PartitionSpec) []partitioner.PartitionSpec {
	out := make([]partitioner.PartitionSpec, len(src))
	copy(out, src)
	return out
}
