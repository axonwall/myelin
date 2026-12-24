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
