package apply

import (
	"context"
	"strings"
	"testing"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/partitioner"
	"github.com/axonwall/myelin/pkg/plan"
	"github.com/axonwall/myelin/pkg/probe"
)

func TestStorageGraphLUKSAndZFSOptions(t *testing.T) {
	sg := &partitioner.StorageGraph{
		LUKS: []partitioner.LuksSpec{
			{Name: "myelin_crypt", Source: "/dev/nvme0n1p2", TPM2: true, HeaderOverheadMiB: 32},
			{Name: "cryptswap", Source: "/dev/nvme0n1p3", EphemeralCryptSwap: true, HeaderOverheadMiB: 32},
		},
		ZfsPools: []partitioner.ZfsPoolSpec{
			{PoolName: "zroot", Topology: "single", Vdevs: []string{"/dev/mapper/myelin_crypt"}, Ashift: 13},
		},
	}
	m := &manifest.ImageManifest{
		Branding: manifest.Branding{LabelPrefix: "axon"},
		Metadata: manifest.Metadata{Version: "0.28.2"},
	}

	// Refuse empty or unsafe passphraseRef outside /run/myelin/ and fd:*.
	for _, badRef := range []string{"", "/tmp/insecure.key", "/etc/shadow"} {
		_, err := setupLUKS(context.Background(), &fakeRunner{}, sg, &manifest.InstallPlan{
			Encryption: &manifest.EncryptionCfg{LUKS2: true, PassphraseRef: badRef},
		})
		if manifest.ExitCode(err) != manifest.ExitValidation {
			t.Fatalf("expected ExitValidation for passphraseRef=%q, got %v", badRef, err)
		}
	}

	fr := &fakeRunner{}
	ct, err := setupLUKS(context.Background(), fr, sg, &manifest.InstallPlan{
		Encryption: &manifest.EncryptionCfg{LUKS2: true, TPM2: true, PassphraseRef: "/run/myelin/luks.key"},
	})
	if err != nil {
		t.Fatalf("setupLUKS failed: %v", err)
	}
	if err := setupZFS(context.Background(), fr, sg, m); err != nil {
		t.Fatalf("setupZFS failed: %v", err)
	}

	joined := strings.Join(fr.calls, "\n")
	for _, want := range []string{
		"cryptsetup luksFormat --batch-mode --type luks2 --cipher aes-xts-plain64 --key-size 512 --hash sha512 /dev/nvme0n1p2 --key-file /run/myelin/luks.key",
		"systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=0+2+7 /dev/nvme0n1p2",
		"zpool create -f -o ashift=13 -O compression=lz4 -O acltype=posixacl -O xattr=sa -O relatime=on -O mountpoint=none zroot /dev/mapper/myelin_crypt",
		"zfs snapshot zroot/ROOT/axon-0.28.2@install",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in:\n%s", want, joined)
		}
	}
	if ctJoined := strings.Join(ct, "\n"); !strings.Contains(ctJoined, "cryptswap /dev/nvme0n1p3 /dev/urandom swap") {
		t.Fatalf("expected ephemeral cryptswap entry in crypttab, got:\n%s", ctJoined)
	}
}

func TestStorageGraphESPPreservationNoWipe(t *testing.T) {
	sg := &partitioner.StorageGraph{
		Disks: []partitioner.DiskSpec{
			{
				Path:      "/dev/sda",
				SizeMB:    512000,
				TableMode: "gpt-preserve",
				Partitions: []partitioner.PartitionSpec{
					{Number: 1, Label: "EFI", Action: "preserve", FSType: "vfat", Role: "esp", MountPoint: "/boot/efi"},
					{Number: 2, Label: "data", Action: "mount-keep", FSType: "ext4", MountPoint: "/data"},
					{Number: 3, Label: "root", Action: "create", FSType: "ext4", MountPoint: "/"},
				},
			},
		},
		SfdiskScripts: map[string]string{
			"/dev/sda": "label: gpt\n",
		},
	}
	fr := &fakeRunner{}
	opts := Options{
		ExecutionPlan: &plan.ExecutionPlan{StorageGraph: sg},
		AllowedDisks:  []string{"/dev/sda"},
		Runner:        fr,
	}
	if err := applyPartitions(context.Background(), opts, ""); err != nil {
		t.Fatalf("applyPartitions failed: %v", err)
	}
	if err := formatPartitions(context.Background(), opts, ""); err != nil {
		t.Fatalf("formatPartitions failed: %v", err)
	}
	joined := strings.Join(fr.calls, "\n")
	if strings.Contains(joined, "--wipe always") || strings.Contains(joined, "--wipe-partitions") {
		t.Fatalf("gpt-preserve must NOT wipe partition table, got:\n%s", joined)
	}
	if !strings.Contains(joined, "sfdisk --no-reread /dev/sda") {
		t.Fatalf("expected sfdisk --no-reread /dev/sda, got:\n%s", joined)
	}
	if strings.Contains(joined, "mkfs.vfat") || strings.Contains(joined, "/dev/sda1") || strings.Contains(joined, "/dev/sda2") {
		t.Fatalf("preserved ESP and mount-keep partition must NOT be formatted, got:\n%s", joined)
	}
	if !strings.Contains(joined, "mkfs.ext4 -F -L root /dev/sda3") {
		t.Fatalf("expected new root partition to be formatted, got:\n%s", joined)
	}
}

func TestStorageGraphRefusesUnallowlistedDiskWipe(t *testing.T) {
	sg := &partitioner.StorageGraph{
		Disks: []partitioner.DiskSpec{
			{Path: "/dev/sdb", SizeMB: 102400, TableMode: "gpt-new"},
		},
		SfdiskScripts: map[string]string{
			"/dev/sdb": "label: gpt\n",
		},
	}
	fr := &fakeRunner{}
	err := applyPartitions(context.Background(), Options{
		ExecutionPlan: &plan.ExecutionPlan{StorageGraph: sg},
		AllowedDisks:  []string{"/dev/sda"},
		Runner:        fr,
	}, "")
	if manifest.ExitCode(err) != manifest.ExitSafetyRefuse {
		t.Fatalf("expected ExitSafetyRefuse (%d) for unallowlisted disk, got %v", manifest.ExitSafetyRefuse, err)
	}
	if len(fr.calls) != 0 {
		t.Fatalf("expected zero disk commands on refused unallowlisted disk, got %v", fr.calls)
	}
}

func TestPlanBuildRefusesNonEmptyDiskUnderFailClosed(t *testing.T) {
	m, err := manifest.LoadManifest("../../testdata/axonwall-uki.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := manifest.LoadInstallPlan("../../testdata/uki-dual-esp.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p.WipePolicy = "fail-closed"
	fix := &probe.Fixture{
		HostRAMMB: 8192,
		Disks: []probe.DiskDevice{
			{
				Path:     "/dev/sda",
				SizeMB:   65536,
				HasTable: true,
				Mounted:  true,
				Summary:  "existing EFI + Linux root",
			},
		},
	}
	p.Disks.System = []string{"/dev/sda"}
	if _, err := plan.Build(m, p, fix); manifest.ExitCode(err) != manifest.ExitSafetyRefuse {
		t.Fatalf("expected ExitSafetyRefuse for mounted/non-empty disk under fail-closed, got %v", err)
	}
}
