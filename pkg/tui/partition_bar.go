package tui

import (
	"fmt"
	"strings"

	"github.com/axonwall/myelin/pkg/partitioner"
)

const sectorsPerMiB int64 = 2048

// RenderPartitionBar renders a proportional ASCII/Unicode partition bar for d.
func RenderPartitionBar(d partitioner.DiskSpec, width int) string {
	if width < 32 {
		width = 68
	}
	totalMB := d.SizeMB
	if totalMB <= 0 {
		totalMB = 1
	}
	var segs []string
	used := 0
	var allocMB int64
	for _, pt := range d.Partitions {
		mb := pt.ResolvedSectorCount / sectorsPerMiB
		allocMB += mb
		lbl := barSegmentLabel(pt)
		text := fmt.Sprintf("%s %s", lbl, formatSize(mb))
		cells := int((mb * int64(width)) / totalMB)
		if cells < len(text)+2 {
			cells = len(text) + 2
		}
		if used+cells > width && len(d.Partitions) > 1 {
			rem := width - used
			if rem >= 4 {
				cells = rem
			}
		}
		pad := cells - len(text)
		if pad < 0 {
			pad = 0
		}
		fill := strings.Repeat("█", pad/2)
		tail := strings.Repeat("█", pad-pad/2)
		if len(text)+2 > cells {
			short := text
			if len(short) > cells && cells > 0 {
				short = short[:cells]
			}
			segs = append(segs, "["+short+"]")
		} else {
			segs = append(segs, "["+fill+text+tail+"]")
		}
		used += cells
	}
	if freeMB := diskFreeMB(d); freeMB >= 16 {
		segs = append(segs, fmt.Sprintf("[..Free %s..]", formatSize(freeMB)))
	}
	return strings.Join(segs, "")
}

func diskFreeMB(d partitioner.DiskSpec) int64 {
	usableMB := d.SizeMB - 2
	if usableMB < 0 {
		return 0
	}
	var allocMB int64
	for _, pt := range d.Partitions {
		allocMB += pt.ResolvedSectorCount / sectorsPerMiB
	}
	if allocMB >= usableMB {
		return 0
	}
	return usableMB - allocMB
}

func renderExtentTable(d partitioner.DiskSpec, selectedRow int) string {
	var b strings.Builder
	b.WriteString("   #  Action      Start       Size        Type/FS     Label           Mount/Pool\n")
	for i, pt := range d.Partitions {
		cursor := " "
		if i == selectedRow {
			cursor = ">"
		}
		startMB := pt.ResolvedStartSector / sectorsPerMiB
		sizeMB := pt.ResolvedSectorCount / sectorsPerMiB
		typeFS := pt.FSType
		if pt.TypeGUID == "bf01" {
			typeFS = "bf01/zfs"
		} else if typeFS == "" {
			typeFS = shortType(pt.TypeGUID)
		}
		mount := pt.MountPoint
		if mount == "" {
			switch pt.Role {
			case "zroot":
				mount = "pool:zroot"
			case "zfs":
				mount = "pool:tank"
			case "swap":
				mount = "swap"
			case "esp-standby":
				mount = "standby-esp"
			case "root-standby":
				mount = "standby-root"
			case "edge-vault":
				mount = "raw:edge-vault"
			default:
				mount = "-"
			}
		}
		fmt.Fprintf(&b, "  %s%-2d %-11s %-11s %-11s %-11s %-15s %s\n",
			cursor, pt.Number, pt.Action, formatSize(startMB), formatSize(sizeMB), typeFS, pt.Label, mount)
	}
	if freeMB := diskFreeMB(d); freeMB >= 16 {
		fmt.Fprintf(&b, "   -  unallocated %-11s %-11s %-11s %-15s %s\n",
			"-", formatSize(freeMB), "free", "-", "unallocated")
	}
	return b.String()
}

func barSegmentLabel(pt partitioner.PartitionSpec) string {
	switch pt.Role {
	case "zroot":
		return "zroot"
	case "zfs":
		return "ZFS:tank"
	case "swap":
		return "swap"
	case "edge-vault":
		return "VAULT"
	}
	if pt.Label != "" {
		return pt.Label
	}
	if pt.MountPoint != "" {
		return pt.MountPoint
	}
	return fmt.Sprintf("p%d", pt.Number)
}

func formatSize(mb int64) string {
	if mb >= 1024 {
		return fmt.Sprintf("%.1fG", float64(mb)/1024.0)
	}
	return fmt.Sprintf("%dM", mb)
}

func shortType(guid string) string {
	switch strings.ToLower(guid) {
	case "c12a7328-f81f-11d2-ba4b-00a0c93ec93b":
		return "EFI"
	case "21686148-6449-6e6f-744e-656564454649":
		return "BIOS"
	case "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f":
		return "swap"
	case "0fc63daf-8483-4772-8e79-3d69d8477de4":
		return "linux"
	default:
		if len(guid) > 8 {
			return guid[:8]
		}
		return guid
	}
}
