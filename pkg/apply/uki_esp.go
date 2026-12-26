package apply

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/axonwall/myelin/pkg/edgevault"
	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/partitioner"
)

func efiBootFileName() string {
	if runtime.GOARCH == "arm64" {
		return "BOOTAA64.EFI"
	}
	return "BOOTX64.EFI"
}

// ExecuteUKINative partitions, wipes old ZFS/GPT labels, formats pure-Go FAT32
// on AXON_ESP_A / AXON_ESP_B / cidata, writes verified UKI payloads + NoCloud seed,
// and registers UEFI boot entries without requiring losetup, mkfs.vfat, or mount.
func ExecuteUKINative(ctx context.Context, opts Options) error {
	sg := opts.ExecutionPlan.StorageGraph
	ukiBytes, ukiSHA, err := loadVerifiedUKIArtifact(opts)
	if err != nil {
		return err
	}
	cidataFiles, err := BuildCidataFiles(opts.Manifest, opts.Plan)
	if err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "build cidata seed: %v", err)
	}

	for _, diskSpec := range sg.Disks {
		targetPath := diskSpec.Path
		if opts.TargetImage != "" {
			targetPath = opts.TargetImage
		}
		if err := writeOneUKIDiskNative(ctx, opts, diskSpec, targetPath, ukiBytes, ukiSHA, cidataFiles); err != nil {
			return err
		}
	}
	return nil
}

func writeOneUKIDiskNative(
	ctx context.Context,
	opts Options,
	diskSpec partitioner.DiskSpec,
	targetPath string,
	ukiBytes []byte,
	ukiSHA string,
	cidataFiles []FAT32File,
) error {
	emit(opts, 3, fmt.Sprintf("Wiping old signatures and writing GPT on %s", targetPath))
	f, err := os.OpenFile(targetPath, os.O_RDWR, 0)
	if err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "open target %s: %v", targetPath, err)
	}
	defer f.Close()

	totalBytes := diskSpec.SizeMB * 1024 * 1024
	if st, sErr := f.Stat(); sErr == nil && st.Mode().IsRegular() && st.Size() > 0 {
		totalBytes = st.Size()
	}
	if _, err := WriteGPTNative(f, diskSpec, totalBytes); err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "write GPT on %s: %v", targetPath, err)
	}

	emit(opts, 4, fmt.Sprintf("Formatting FAT32 ESP and cidata partitions on %s", targetPath))
	emit(opts, 5, "Installing verified UKI slots and NoCloud cidata seed")
	bootName := efiBootFileName()
	espSubdir := strings.Trim(strings.TrimSpace(opts.Manifest.Branding.ESPSubdir), "/")
	if espSubdir == "" {
		espSubdir = "EFI/axonwall"
	}

	for _, pt := range diskSpec.Partitions {
		offBytes := pt.ResolvedStartSector * gptSectorSize
		szBytes := pt.ResolvedSectorCount * gptSectorSize
		switch pt.Role {
		case "esp", "esp-standby":
			slot := "A"
			if pt.Role == "esp-standby" {
				slot = "B"
			}
			meta := fmt.Sprintf(`{"slot":%q,"layout":%q,"version":%q,"sha256":%q}`+"\n",
				slot, opts.ExecutionPlan.Layout, opts.Manifest.Metadata.Version, ukiSHA)
			files := []FAT32File{
				{Path: "EFI/BOOT/" + bootName, Data: ukiBytes},
				{Path: fmt.Sprintf("%s/slot-%s.efi", espSubdir, slot), Data: ukiBytes},
				{Path: espSubdir + "/active-slot.json", Data: []byte(meta)},
			}
			if err := FormatAndPopulateFAT32(f, offBytes, szBytes, pt.Label, files); err != nil {
				return manifest.NewExitError(manifest.ExitRuntimeError, "format/populate %s (%s): %v", pt.Label, slot, err)
			}
		case "data":
			if err := FormatAndPopulateFAT32(f, offBytes, szBytes, "CIDATA", cidataFiles); err != nil {
				return manifest.NewExitError(manifest.ExitRuntimeError, "format/populate cidata: %v", err)
			}
		case "edge-vault":
			if err := edgevault.FormatPartition(f, offBytes, szBytes); err != nil {
				return manifest.NewExitError(manifest.ExitRuntimeError, "format edge-vault %s: %v", pt.Label, err)
			}
		}
	}
	if err := f.Sync(); err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "sync %s: %v", targetPath, err)
	}

	emit(opts, 6, "Registering UEFI boot entries and syncing disks")
	if opts.TargetImage == "" {
		for _, note := range RegisterUEFIBootEntries(ctx, opts.Runner, diskSpec, opts.Manifest.Branding.Product) {
			fmt.Fprintf(opts.Out, "[NOTE] %s\n", note)
		}
	}
	return nil
}

func loadVerifiedUKIArtifact(opts Options) ([]byte, string, error) {
	if len(opts.Manifest.Artifacts) == 0 {
		return nil, "", manifest.NewExitError(manifest.ExitValidation, "manifest declares no artifacts")
	}
	art := opts.Manifest.Artifacts[0]
	for _, a := range opts.Manifest.Artifacts {
		if a.Role == "uki" {
			art = a
			break
		}
	}
	if opts.ArtifactDir == "" {
		return nil, art.SHA256, manifest.NewExitError(manifest.ExitRuntimeError, "native UKI install requires --artifact-dir containing %s", filepath.Base(art.URI))
	}
	localPath := filepath.Join(opts.ArtifactDir, filepath.Base(art.URI))
	data, err := os.ReadFile(localPath)
	if err != nil {
		return nil, "", manifest.NewExitError(manifest.ExitRuntimeError, "read UKI artifact %s: %v", localPath, err)
	}
	if len(data) < 64 || data[0] != 'M' || data[1] != 'Z' {
		return nil, "", manifest.NewExitError(manifest.ExitRuntimeError, "UKI artifact %s is not a valid PE/EFI image (missing MZ header)", localPath)
	}
	return data, art.SHA256, nil
}
