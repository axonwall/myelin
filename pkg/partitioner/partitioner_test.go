package partitioner

import (
	"strings"
	"testing"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/probe"
)

func TestZfsZbmDefault1TAndBtrfsParamSubvol(t *testing.T) {
	mAx, _ := manifest.LoadManifest("../../testdata/axonwall-appliance.yaml")
	pAx, _ := manifest.LoadInstallPlan("../../testdata/zfs-zbm-default-1t.yaml")
	fix1t, _ := probe.LoadFixture("../../testdata/probe-empty-1t.json")
	sg, err := Compile(mAx, pAx, fix1t)
	if err != nil {
		t.Fatalf("Compile zfs-zbm default failed: %v", err)
	}
	if len(sg.ZfsPools) != 2 || sg.ZfsPools[0].PoolName != "zroot" || sg.ZfsPools[1].PoolName != "tank" {
		t.Fatalf("expected zroot + tail tank pools, got %+v", sg.ZfsPools)
	}
	if !strings.Contains(sg.SfdiskScripts["/dev/nvme0n1"], "bf01") {
		t.Fatalf("expected bf01 in sfdisk script")
	}

	mEl, _ := manifest.LoadManifest("../../testdata/eluvixos-server.yaml")
	pEl, _ := manifest.LoadInstallPlan("../../testdata/btrfs-default-1t.yaml")
	sgEl, err := Compile(mEl, pEl, fix1t)
	if err != nil {
		t.Fatalf("Compile btrfs default failed: %v", err)
	}
	found := false
	for _, s := range sgEl.BtrfsSubvols {
		if s.Name == "@var_lib_eluvixos" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected parameterized @var_lib_eluvixos subvolume")
	}
}

func TestCustomRejectsDualRemainderAndTinyRoot(t *testing.T) {
	mEl, _ := manifest.LoadManifest("../../testdata/eluvixos-server.yaml")
	fix1t, _ := probe.LoadFixture("../../testdata/probe-empty-1t.json")
	pDup, _ := manifest.LoadInstallPlan("../../testdata/custom-dual-remainder.yaml")
	if _, err := Compile(mEl, pDup, fix1t); manifest.ExitCode(err) != manifest.ExitValidation {
		t.Fatalf("expected exit 2 for dual remainder, got %v", err)
	}
	pTiny, _ := manifest.LoadInstallPlan("../../testdata/custom-tiny-root.yaml")
	if _, err := Compile(mEl, pTiny, fix1t); manifest.ExitCode(err) != manifest.ExitSafetyRefuse {
		t.Fatalf("expected exit 3 for undersized root, got %v", err)
	}
}

func TestBtrfsAndZbmTailModesAndSwapDisable(t *testing.T) {
	mEl, _ := manifest.LoadManifest("../../testdata/eluvixos-server.yaml")
	fix1t, _ := probe.LoadFixture("../../testdata/probe-empty-1t.json")

	// Btrfs default on 1T -> EFI + 64G Btrfs + 16G swap + remainder ZFS tank
	pDefault, _ := manifest.LoadInstallPlan("../../testdata/btrfs-default-1t.yaml")
	sgDef, err := Compile(mEl, pDefault, fix1t)
	if err != nil {
		t.Fatalf("btrfs default failed: %v", err)
	}
	if len(sgDef.Disks[0].Partitions) != 4 || sgDef.Disks[0].Partitions[3].Role != "zfs" {
		t.Fatalf("expected 4 partitions ending in zfs tank, got %+v", sgDef.Disks[0].Partitions)
	}

	// Btrfs with btrfs-data tail and disabled swap (-1)
	pBtrfsTail := *pDefault
	pBtrfsTail.Disks.SwapGB = -1
	pBtrfsTail.TailReserve = &manifest.TailReserve{Mode: "btrfs-data", SizeSpec: "remainder"}
	sgBT, err := Compile(mEl, &pBtrfsTail, fix1t)
	if err != nil {
		t.Fatalf("btrfs-data tail failed: %v", err)
	}
	if len(sgBT.Disks[0].Partitions) != 3 {
		t.Fatalf("expected 3 partitions (no swap), got %d", len(sgBT.Disks[0].Partitions))
	}
	tail := sgBT.Disks[0].Partitions[2]
	if tail.FSType != "btrfs" || tail.MountPoint != "/mnt/tank" {
		t.Fatalf("expected btrfs /mnt/tank tail, got %+v", tail)
	}
}

func TestUKIDualESPEdgeVaultCarving(t *testing.T) {
	mUki, _ := manifest.LoadManifest("../../testdata/axonwall-uki.yaml")
	pUki, _ := manifest.LoadInstallPlan("../../testdata/uki-dual-esp.yaml")

	// Small 16 GiB disk preserves legacy 3-partition layout (cidata = remainder).
	fix16g, _ := probe.LoadFixture("../../testdata/probe-empty-16g.json")
	sg16, err := Compile(mUki, pUki, fix16g)
	if err != nil {
		t.Fatalf("16G uki-dual-esp failed: %v", err)
	}
	if len(sg16.Disks[0].Partitions) != 3 {
		t.Fatalf("expected 3 partitions on 16G uki-dual-esp, got %+v", sg16.Disks[0].Partitions)
	}

	// Large 1 TiB disk caps cidata at 128 MiB and carves p4 AXON_VAULT (edge-vault).
	fix1t, _ := probe.LoadFixture("../../testdata/probe-empty-1t.json")
	p1t := *pUki
	p1t.Disks.System = []string{"/dev/nvme0n1"}
	sg1t, err := Compile(mUki, &p1t, fix1t)
	if err != nil {
		t.Fatalf("1T uki-dual-esp failed: %v", err)
	}
	parts := sg1t.Disks[0].Partitions
	if len(parts) != 4 || parts[2].SizeExpr != "fixed:128MiB" || parts[3].Label != "AXON_VAULT" || parts[3].Role != "edge-vault" {
		t.Fatalf("expected 4 partitions with 128MiB cidata and AXON_VAULT, got %+v", parts)
	}
}
