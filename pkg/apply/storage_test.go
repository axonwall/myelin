package apply

import (
	"context"
	"strings"
	"testing"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/partitioner"
	"github.com/axonwall/myelin/pkg/probe"
)

func TestSetupZFSZrootAndTailTankMirror(t *testing.T) {
	m, _ := manifest.LoadManifest("../../testdata/axonwall-appliance.yaml")
	p, _ := manifest.LoadInstallPlan("../../testdata/axonwall-zfs-zbm-mirror.yaml")
	fix, _ := probe.LoadFixture("../../testdata/probe-empty-2x500g.json")
	sg, err := partitioner.Compile(m, p, fix)
	if err != nil {
		t.Fatal(err)
	}
	fr := &fakeRunner{}
	if err := setupZFS(context.Background(), fr, sg, m); err != nil {
		t.Fatalf("setupZFS failed: %v", err)
	}
	joined := strings.Join(fr.calls, "\n")
	for _, want := range []string{
		"zpool create -f -o ashift=12",
		"zroot mirror /dev/sda2 /dev/sdb2",
		"zpool set bootfs=zroot/ROOT/axon-0.28.2 zroot",
		"zfs snapshot zroot/ROOT/axon-0.28.2@install",
		"tank mirror /dev/sda4 /dev/sdb4",
		"zfs create -o mountpoint=/tank tank/data",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in:\n%s", want, joined)
		}
	}
}

func TestSetupBtrfsParamSubvolAndBaselineSnapshot(t *testing.T) {
	m, _ := manifest.LoadManifest("../../testdata/eluvixos-server.yaml")
	p, _ := manifest.LoadInstallPlan("../../testdata/btrfs-default-1t.yaml")
	fix, _ := probe.LoadFixture("../../testdata/probe-empty-1t.json")
	sg, err := partitioner.Compile(m, p, fix)
	if err != nil {
		t.Fatal(err)
	}
	fr := &fakeRunner{}
	if err := setupBtrfs(context.Background(), fr, sg, m, ""); err != nil {
		t.Fatalf("setupBtrfs failed: %v", err)
	}
	joined := strings.Join(fr.calls, "\n")
	for _, want := range []string{"mkfs.btrfs -f -L eluvix_btrfs_1", "@var_lib_eluvixos", "btrfs subvolume snapshot -r", "btrfs subvolume set-default"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in:\n%s", want, joined)
		}
	}
}

func TestSetupRaidsAndLUKSWithTPM2AndCryptSwap(t *testing.T) {
	sg := &partitioner.StorageGraph{
		Raids: []partitioner.RaidSpec{{Name: "md0", Level: "raid1", Members: []string{"/dev/sda2", "/dev/sdb2"}}},
		LUKS: []partitioner.LuksSpec{
			{Name: "axon_crypt_data", Source: "/dev/sda4", TPM2: true, HeaderOverheadMiB: 32},
			{Name: "cryptswap", Source: "/dev/sda3", EphemeralCryptSwap: true, HeaderOverheadMiB: 32},
		},
	}
	p := &manifest.InstallPlan{Encryption: &manifest.EncryptionCfg{LUKS2: true, TPM2: true, PassphraseRef: "/run/myelin/luks.key"}}
	fr := &fakeRunner{}
	if err := setupRaids(context.Background(), fr, sg); err != nil {
		t.Fatal(err)
	}
	ct, err := setupLUKS(context.Background(), fr, sg, p)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(fr.calls, "\n")
	for _, want := range []string{
		"mdadm --create --run --level=1 --metadata=1.2 --raid-devices=2 /dev/md0 /dev/sda2 /dev/sdb2",
		"cryptsetup luksFormat --batch-mode --type luks2",
		"systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=0+2+7 /dev/sda4",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in:\n%s", want, joined)
		}
	}
	if !strings.Contains(strings.Join(ct, "\n"), "/dev/urandom swap") {
		t.Fatalf("expected random-key cryptswap entry, got %v", ct)
	}
}
