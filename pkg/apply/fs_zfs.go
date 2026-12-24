package apply

import (
	"context"
	"fmt"
	"strings"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/partitioner"
)

func setupZFS(ctx context.Context, r Runner, sg *partitioner.StorageGraph, m *manifest.ImageManifest) error {
	for _, zp := range sg.ZfsPools {
		ashift := zp.Ashift
		if ashift <= 0 {
			ashift = 12
		}
		args := []string{
			"create", "-f",
			"-o", fmt.Sprintf("ashift=%d", ashift),
			"-O", "compression=lz4",
			"-O", "acltype=posixacl",
			"-O", "xattr=sa",
			"-O", "relatime=on",
			"-O", "mountpoint=none",
			zp.PoolName,
		}
		if zp.Topology != "" && zp.Topology != "single" {
			args = append(args, zp.Topology)
		}
		args = append(args, zp.Vdevs...)
		if len(zp.Slog) > 0 {
			args = append(args, "log")
			args = append(args, zp.Slog...)
		}
		if len(zp.L2arc) > 0 {
			args = append(args, "cache")
			args = append(args, zp.L2arc...)
		}
		if len(zp.Spares) > 0 {
			args = append(args, "spare")
			args = append(args, zp.Spares...)
		}
		if out, err := r.Run(ctx, "", "zpool", args...); err != nil {
			return manifest.NewExitError(manifest.ExitRuntimeError, "zpool create %s failed: %v (%s)", zp.PoolName, err, out)
		}
		if zp.PoolName == "zroot" {
			be := fmt.Sprintf("zroot/ROOT/%s-%s", strings.ToLower(m.Branding.LabelPrefix), m.Metadata.Version)
			for _, cmd := range [][]string{
				{"zfs", "create", "-o", "mountpoint=none", "zroot/ROOT"},
				{"zfs", "create", "-o", "canmount=noauto", "-o", "mountpoint=/", be},
				{"zpool", "set", "bootfs=" + be, "zroot"},
				{"zfs", "snapshot", be + "@install"},
			} {
				if out, err := r.Run(ctx, "", cmd[0], cmd[1:]...); err != nil {
					return manifest.NewExitError(manifest.ExitRuntimeError, "%s failed: %v (%s)", strings.Join(cmd, " "), err, out)
				}
			}
		} else {
			if out, err := r.Run(ctx, "", "zfs", "create", "-o", "mountpoint=/"+zp.PoolName, zp.PoolName+"/data"); err != nil {
				return manifest.NewExitError(manifest.ExitRuntimeError, "zfs create %s/data failed: %v (%s)", zp.PoolName, err, out)
			}
		}
	}
	return nil
}
