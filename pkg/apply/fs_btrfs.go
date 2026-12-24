package apply

import (
	"context"
	"os"
	"path/filepath"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/partitioner"
)

func setupBtrfs(ctx context.Context, r Runner, sg *partitioner.StorageGraph, m *manifest.ImageManifest, targetOverride string) error {
	if len(sg.BtrfsSubvols) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, sv := range sg.BtrfsSubvols {
		dev := sv.Device
		if targetOverride != "" && len(sg.Disks) > 0 {
			for _, pt := range sg.Disks[0].Partitions {
				if partPath(sg.Disks[0].Path, pt.Number) == sv.Device {
					dev = partPath(targetOverride, pt.Number)
					break
				}
			}
		}
		if !seen[dev] {
			seen[dev] = true
			label := m.Branding.LabelPrefix + "_btrfs_1"
			if out, err := r.Run(ctx, "", "mkfs.btrfs", "-f", "-L", label, dev); err != nil {
				return manifest.NewExitError(manifest.ExitRuntimeError, "mkfs.btrfs %s failed: %v (%s)", dev, err, out)
			}
		}
	}
	primaryDev := sg.BtrfsSubvols[0].Device
	if targetOverride != "" && len(sg.Disks) > 0 {
		for _, pt := range sg.Disks[0].Partitions {
			if partPath(sg.Disks[0].Path, pt.Number) == primaryDev {
				primaryDev = partPath(targetOverride, pt.Number)
				break
			}
		}
	}
	mnt, err := os.MkdirTemp("", "myelin-btrfs-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(mnt)
	if out, err := r.Run(ctx, "", "mount", primaryDev, mnt); err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "mount btrfs %s failed: %v (%s)", primaryDev, err, out)
	}
	defer func() { _, _ = r.Run(ctx, "", "umount", mnt) }()

	for _, sv := range sg.BtrfsSubvols {
		subPath := filepath.Join(mnt, sv.Name)
		if out, err := r.Run(ctx, "", "btrfs", "subvolume", "create", subPath); err != nil {
			return manifest.NewExitError(manifest.ExitRuntimeError, "btrfs subvolume create %s failed: %v (%s)", sv.Name, err, out)
		}
	}
	snapPath := filepath.Join(mnt, "@snapshots", "1-baseline")
	if out, err := r.Run(ctx, "", "btrfs", "subvolume", "snapshot", "-r", filepath.Join(mnt, "@"), snapPath); err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "btrfs snapshot baseline failed: %v (%s)", err, out)
	}
	if out, err := r.Run(ctx, "", "btrfs", "subvolume", "set-default", filepath.Join(mnt, "@")); err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "btrfs set-default failed: %v (%s)", err, out)
	}
	return nil
}
