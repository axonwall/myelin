package tui

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/preset"
	"github.com/axonwall/myelin/pkg/probe"
)

func TestWizardAutoInstallAndSeededFAT32Image(t *testing.T) {
	dir := t.TempDir()
	imgPath := filepath.Join(dir, "target.raw")
	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1536 * 1024 * 1024); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	// Create minimal fake PE/EFI payload with MZ header.
	efi := make([]byte, 4096)
	efi[0], efi[1] = 'M', 'Z'
	artDir := filepath.Join(dir, "artifacts")
	if err := os.MkdirAll(artDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(artDir, "axonwall-edge-sku-vm-virtio.efi"), efi, 0o644); err != nil {
		t.Fatal(err)
	}

	m, err := manifest.LoadManifest("../../testdata/axonwall-uki.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(efi)
	m.Artifacts[0].SHA256 = hex.EncodeToString(sum[:])
	m.Artifacts[0].RequirePESignature = false

	pr := &preset.InstallPreset{
		APIVersion: manifest.APIVersion,
		Kind:       "InstallPreset",
		Metadata:   preset.Metadata{ID: "astro-test", Title: "astro test", Default: true},
		Plan: manifest.InstallPlan{
			APIVersion: manifest.APIVersion,
			Kind:       "InstallPlan",
			Edition:    "edge-uki",
			Layout:     "uki-dual-esp",
			WipePolicy: "allow-wipe-existing",
			Identity:   &manifest.IdentityCfg{Hostname: "astro"},
			UkiNetwork: &manifest.UkiNetworkCfg{
				WanDevice:   "eth0",
				WanAddress:  "dhcp",
				WanCloneMAC: "68:1d:ef:31:f4:21",
				LanDevice:   "eth1",
				LanAddress:  "10.46.49.1/24",
			},
		},
	}

	var out bytes.Buffer
	err = RunWizard(context.Background(), strings.NewReader(""), &out, WizardOptions{
		Manifest:          m,
		Presets:           []*preset.InstallPreset{pr},
		ArtifactDir:       artDir,
		TargetImage:       imgPath,
		AutoInstallPreset: "astro-test",
		TargetDisk:        "/dev/vda",
		ProbeFn: func() (*probe.Fixture, error) {
			return &probe.Fixture{
				HostRAMMB:   4096,
				UEFI:        true,
				CPUArch:     "amd64",
				CPUISALevel: "x86-64-v2",
				Disks:       []probe.DiskDevice{{Path: "/dev/vda", SizeMB: 1536}},
				NICs: []probe.NICDevice{
					{Name: "eth0", MAC: "52:54:00:00:00:01", Driver: "r8169", Carrier: true, SpeedMbps: 1000},
					{Name: "eth1", MAC: "52:54:00:00:00:02", Driver: "r8169", Carrier: false},
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("RunWizard autoinstall failed: %v\noutput:\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "[PHASE:6/6]") {
		t.Fatalf("expected phase 6 completion in output, got:\n%s", out.String())
	}
	// Verify GPT header written at LBA 1.
	rf, _ := os.Open(imgPath)
	defer rf.Close()
	hdr := make([]byte, 8)
	_, _ = rf.ReadAt(hdr, 512)
	if string(hdr) != "EFI PART" {
		t.Fatalf("expected EFI PART header at LBA 1, got %q", string(hdr))
	}
}

func TestWizardInteractiveStorageAndEditor(t *testing.T) {
	m, err := manifest.LoadManifest("../../testdata/eluvixos-server.yaml")
	if err != nil {
		t.Fatal(err)
	}
	fix, err := probe.LoadFixture("../../testdata/probe-empty-1t.json")
	if err != nil {
		t.Fatal(err)
	}
	p := &manifest.InstallPlan{
		APIVersion: manifest.APIVersion,
		Kind:       "InstallPlan",
		Edition:    m.Edition,
		Layout:     "zfs-zbm",
		WipePolicy: "allow-wipe-existing",
		Disks:      manifest.DiskRequest{System: []string{fix.Disks[0].Path}},
		HostRAMMB:  fix.HostRAMMB,
	}
	// Step 3a: keep zfs-zbm (enter), Step 3: choose [3] interactive editor,
	// select p2 (j), resize to 96G, add 16G ext4 /srv, then q to finish.
	in := "\n3\nj\nr 96G\na 16G ext4 /srv\nq\n"
	var out bytes.Buffer
	if err := configureStorageInteractive(bufio.NewScanner(strings.NewReader(in)), &out, m, p, fix); err != nil {
		t.Fatalf("configureStorageInteractive failed: %v\n%s", err, out.String())
	}
	if p.Layout != "custom" || len(p.PartitionTable) != 1 || len(p.PartitionTable[0].Partitions) != 5 {
		t.Fatalf("expected custom 5-partition plan after editor, got %+v", p)
	}
	if p.PartitionTable[0].Partitions[1].SizeExpr != "fixed:98304MiB" {
		t.Fatalf("expected resized zroot=98304MiB, got %+v", p.PartitionTable[0].Partitions[1])
	}
	if p.PartitionTable[0].Partitions[3].MountPoint != "/srv" {
		t.Fatalf("expected added /srv partition, got %+v", p.PartitionTable[0].Partitions[3])
	}
}
