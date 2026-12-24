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
