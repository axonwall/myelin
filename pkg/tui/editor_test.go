package tui

import (
	"bytes"
	"strings"
	"testing"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/probe"
)

func TestEditorStateAndKeybindings(t *testing.T) {
	m, err := manifest.LoadManifest("../../testdata/axonwall-appliance.yaml")
	if err != nil {
		t.Fatal(err)
	}
	fix, err := probe.LoadFixture("../../testdata/probe-empty-1t.json")
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewEditorState(m, nil, fix)
	if err != nil {
		t.Fatalf("NewEditorState failed: %v", err)
	}
	rendered := st.Render()
	for _, want := range []string{"ZBM-EFI", "zroot", "swap", "ZFS:tank", "[t] Carve tail ZFS tank", "[v] Preview sfdisk/zpool"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected %q in rendered TUI:\n%s", want, rendered)
		}
	}
	if err := st.HandleKey("t"); err != nil {
		t.Fatalf("t (tail tank) failed: %v", err)
	}
	if err := st.HandleKey("v"); err != nil || !strings.Contains(st.PreviewText, "zpool tank") {
		t.Fatalf("v (preview) failed: err=%v preview=%s", err, st.PreviewText)
	}
	if err := st.HandleKey("a"); err != nil || len(st.StorageGraph.Disks[0].Partitions) != 5 {
		t.Fatalf("a (add) failed: err=%v", err)
	}
	if err := st.HandleKey("e"); err != nil {
		t.Fatalf("e (edit) failed: %v", err)
	}
	if err := st.HandleKey("k"); err != nil || st.StorageGraph.Disks[0].Partitions[st.SelectedRow].Action != "preserve" {
		t.Fatalf("k (keep/mount toggle) failed: err=%v", err)
	}
	if err := st.HandleKey("d"); err != nil || len(st.StorageGraph.Disks[0].Partitions) != 4 {
		t.Fatalf("d (delete) failed: err=%v", err)
	}
	var out bytes.Buffer
	if err := RunInteractive(strings.NewReader("v\nq\n"), &out, st); err != nil {
		t.Fatalf("RunInteractive failed: %v", err)
	}
}

func TestCloneToMirrorKeybinding(t *testing.T) {
	m, _ := manifest.LoadManifest("../../testdata/axonwall-appliance.yaml")
	fix, _ := probe.LoadFixture("../../testdata/probe-empty-2x500g.json")
	st, err := NewEditorState(m, nil, fix)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.HandleKey("m"); err != nil {
		t.Fatalf("m (clone) failed: %v", err)
	}
	if len(st.StorageGraph.Disks) != 2 {
		t.Fatalf("expected 2 cloned disks, got %d", len(st.StorageGraph.Disks))
	}
}

func TestEditorResizeAddTailAndPlanSync(t *testing.T) {
	m, _ := manifest.LoadManifest("../../testdata/eluvixos-server.yaml")
	fix, _ := probe.LoadFixture("../../testdata/probe-empty-1t.json")
	st, err := NewEditorState(m, nil, fix)
	if err != nil {
		t.Fatal(err)
	}
	// Default 1T btrfs-snapper: p1 EFI, p2 64G btrfs, p3 16G swap, p4 remainder ZFS tank.
	if len(st.StorageGraph.Disks[0].Partitions) != 4 {
		t.Fatalf("expected 4 default partitions, got %d", len(st.StorageGraph.Disks[0].Partitions))
	}
	// Select p2 (btrfs root) and resize to 128G
	_ = st.HandleKey("j")
	if err := st.HandleKey("r 128G"); err != nil {
		t.Fatalf("resize p2 to 128G failed: %v", err)
	}
	if st.Plan.Layout != "custom" || len(st.Plan.PartitionTable) != 1 {
		t.Fatalf("expected Plan synced to layout=custom, got %+v", st.Plan)
	}
	if got := st.StorageGraph.Disks[0].Partitions[1].ResolvedSectorCount / sectorsPerMiB; got != 128*1024 {
		t.Fatalf("expected p2=131072 MiB, got %d", got)
	}
	// Reject undersized root and preserve previous 128G state
	if err := st.HandleKey("r 512M"); err == nil {
		t.Fatalf("expected undersized root resize to be rejected")
	}
	if got := st.StorageGraph.Disks[0].Partitions[1].ResolvedSectorCount / sectorsPerMiB; got != 128*1024 {
		t.Fatalf("expected rollback to keep p2=131072 MiB after failed resize, got %d", got)
	}
	// Add a 32G xfs /var/log partition (auto-inserted before remainder tank)
	if err := st.HandleKey("a 32G xfs /var/log eluvix_logs"); err != nil {
		t.Fatalf("add partition failed: %v", err)
	}
	parts := st.StorageGraph.Disks[0].Partitions
	if len(parts) != 5 || parts[3].Label != "eluvix_logs" || parts[3].MountPoint != "/var/log" || parts[4].SizeExpr != "remainder" {
		t.Fatalf("unexpected partitions after add: %+v", parts)
	}
	// Quick swap resize to 8G, then remove with swap 0
	if err := st.HandleKey("swap 8"); err != nil {
		t.Fatalf("swap 8 failed: %v", err)
	}
	if err := st.HandleKey("swap 0"); err != nil {
		t.Fatalf("swap 0 failed: %v", err)
	}
	if len(st.StorageGraph.Disks[0].Partitions) != 4 {
		t.Fatalf("expected 4 partitions after swap removal, got %d", len(st.StorageGraph.Disks[0].Partitions))
	}
	// Switch tail remainder mode to btrfs-data
	if err := st.HandleKey("tail btrfs"); err != nil {
		t.Fatalf("tail btrfs failed: %v", err)
	}
	tail := st.StorageGraph.Disks[0].Partitions[len(st.StorageGraph.Disks[0].Partitions)-1]
	if tail.FSType != "btrfs" || tail.MountPoint != "/mnt/tank" {
		t.Fatalf("expected btrfs /mnt/tank tail, got %+v", tail)
	}
}
