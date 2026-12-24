package tui

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/partitioner"
	"github.com/axonwall/myelin/pkg/plan"
	"github.com/axonwall/myelin/pkg/probe"
)

// EditorState holds interactive partition editor state backed directly by pkg/partitioner.
type EditorState struct {
	Manifest      *manifest.ImageManifest
	Plan          *manifest.InstallPlan
	Fixture       *probe.Fixture
	StorageGraph  *partitioner.StorageGraph
	SelectedDisk  int
	SelectedRow   int
	StatusMsg     string
	PreviewText   string
	ConfirmPhrase string
}

// NewEditorState builds an EditorState from a manifest, optional plan, and probe fixture.
func NewEditorState(m *manifest.ImageManifest, p *manifest.InstallPlan, fix *probe.Fixture) (*EditorState, error) {
	if p == nil {
		var disks []string
		if len(fix.Disks) > 0 {
			disks = []string{fix.Disks[0].Path}
		}
		p = &manifest.InstallPlan{
			APIVersion: manifest.APIVersion,
			Kind:       "InstallPlan",
			Edition:    m.Edition,
			Layout:     m.DefaultLayout,
			WipePolicy: "allow-wipe-existing",
			Disks:      manifest.DiskRequest{System: disks},
			HostRAMMB:  fix.HostRAMMB,
		}
	}
	sg, err := partitioner.Compile(m, p, fix)
	if err != nil {
		return nil, err
	}
	return &EditorState{
		Manifest:     m,
		Plan:         p,
		Fixture:      fix,
		StorageGraph: sg,
		StatusMsg:    "Ready",
	}, nil
}

// HandleKey processes a single editor command key (j/k/down/up/a/e/t/k_toggle/d/m/v).
func (st *EditorState) HandleKey(key string) error {
	if st.StorageGraph == nil || len(st.StorageGraph.Disks) == 0 {
		return manifest.NewExitError(manifest.ExitValidation, "no disks loaded in editor")
	}
	d := &st.StorageGraph.Disks[st.SelectedDisk]
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "down", "j":
		if st.SelectedRow+1 < len(d.Partitions) {
			st.SelectedRow++
		}
		return nil
	case "up", "k_up":
		if st.SelectedRow > 0 {
			st.SelectedRow--
		}
		return nil
	case "t":
		return st.carveTailTank()
	case "a":
		return st.addPartition(d)
	case "e":
		return st.cycleSelectedType(d)
	case "k":
		return st.toggleSelectedAction(d)
	case "d":
		return st.deleteSelected(d)
	case "m":
		return st.cloneToPeers()
	case "v":
		return st.buildPreview()
	default:
		st.StatusMsg = fmt.Sprintf("Unknown key: %q", key)
		return nil
	}
}

func (st *EditorState) carveTailTank() error {
	st.Plan.TailReserve = &manifest.TailReserve{Mode: "zfs-pool", PoolName: "tank", SizeSpec: "remainder"}
	sg, err := partitioner.Compile(st.Manifest, st.Plan, st.Fixture)
	if err != nil {
		st.StatusMsg = err.Error()
		return err
	}
	st.StorageGraph = sg
	st.StatusMsg = "Tail ZFS tank carved at end of disk"
	return nil
}

func (st *EditorState) addPartition(d *partitioner.DiskSpec) error {
	nextNum := len(d.Partitions) + 1
	d.Partitions = append(d.Partitions, partitioner.PartitionSpec{
		Number:              nextNum,
		Label:               fmt.Sprintf("%s_part_%d", st.Manifest.Branding.LabelPrefix, nextNum),
		TypeGUID:            "0fc63daf-8483-4772-8e79-3d69d8477de4",
		Action:              "create",
		SizeExpr:            "fixed:16384MiB",
		ResolvedSectorCount: 16384 * sectorsPerMiB,
		FSType:              "ext4",
		Role:                "data",
	})
	st.SelectedRow = len(d.Partitions) - 1
	st.StatusMsg = fmt.Sprintf("Added partition p%d (16 GiB ext4)", nextNum)
	return nil
}

func (st *EditorState) cycleSelectedType(d *partitioner.DiskSpec) error {
	if st.SelectedRow >= len(d.Partitions) {
		return nil
	}
	pt := &d.Partitions[st.SelectedRow]
	switch pt.FSType {
	case "ext4":
		pt.FSType = "btrfs"
		pt.Role = "root"
	case "btrfs":
		pt.FSType = ""
		pt.TypeGUID = "bf01"
		pt.Role = "zfs"
	case "":
		pt.FSType = "swap"
		pt.TypeGUID = "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f"
		pt.Role = "swap"
	default:
		pt.FSType = "ext4"
		pt.TypeGUID = "0fc63daf-8483-4772-8e79-3d69d8477de4"
		pt.Role = "data"
	}
	st.StatusMsg = fmt.Sprintf("Updated p%d type -> %s/%s", pt.Number, pt.FSType, pt.Role)
	return nil
}

func (st *EditorState) toggleSelectedAction(d *partitioner.DiskSpec) error {
	if st.SelectedRow >= len(d.Partitions) {
		return nil
	}
	pt := &d.Partitions[st.SelectedRow]
	switch pt.Action {
	case "preserve":
		pt.Action = "mount-keep"
	case "mount-keep":
		pt.Action = "reformat"
	default:
		pt.Action = "preserve"
	}
	st.StatusMsg = fmt.Sprintf("Toggled p%d action -> %s", pt.Number, pt.Action)
	return nil
}

func (st *EditorState) deleteSelected(d *partitioner.DiskSpec) error {
	if len(d.Partitions) == 0 || st.SelectedRow >= len(d.Partitions) {
		return nil
	}
	removed := d.Partitions[st.SelectedRow].Number
	d.Partitions = append(d.Partitions[:st.SelectedRow], d.Partitions[st.SelectedRow+1:]...)
	for i := range d.Partitions {
		d.Partitions[i].Number = i + 1
	}
	if st.SelectedRow >= len(d.Partitions) && st.SelectedRow > 0 {
		st.SelectedRow--
	}
	st.StatusMsg = fmt.Sprintf("Deleted partition p%d", removed)
	return nil
}

func (st *EditorState) cloneToPeers() error {
	if len(st.Fixture.Disks) < 2 {
		st.StatusMsg = "No peer disks available to clone"
		return nil
	}
	var all []string
	for _, fd := range st.Fixture.Disks {
		all = append(all, fd.Path)
	}
	st.Plan.Disks.System = all
	sg, err := partitioner.Compile(st.Manifest, st.Plan, st.Fixture)
	if err != nil {
		st.StatusMsg = err.Error()
		return err
	}
	st.StorageGraph = sg
	st.StatusMsg = fmt.Sprintf("Cloned layout across %d disks", len(all))
	return nil
}

func (st *EditorState) buildPreview() error {
	ep, err := plan.Build(st.Manifest, st.Plan, st.Fixture)
	if err != nil {
		st.StatusMsg = err.Error()
		return err
	}
	var b strings.Builder
	for _, d := range ep.StorageGraph.Disks {
		fmt.Fprintf(&b, "--- sfdisk %s ---\n%s", d.Path, ep.StorageGraph.SfdiskScripts[d.Path])
	}
	for _, zp := range ep.StorageGraph.ZfsPools {
		fmt.Fprintf(&b, "zpool %s (%s): %s\n", zp.PoolName, zp.Topology, strings.Join(zp.Vdevs, ", "))
	}
	st.PreviewText = b.String()
	st.StatusMsg = "Preview updated"
	return nil
}

// Render returns the framed interactive partition editor view.
func (st *EditorState) Render() string {
	d := st.StorageGraph.Disks[st.SelectedDisk]
	var b strings.Builder
	fmt.Fprintf(&b, "╭─ Myelin Partition Editor ─── %s (%s GPT, 1 MiB aligned) ─╮\n", d.Path, formatSize(d.SizeMB))
	fmt.Fprintf(&b, "│ %s\n", RenderPartitionBar(d, 72))
	b.WriteString("│\n")
	b.WriteString(renderExtentTable(d, st.SelectedRow))
	b.WriteString("│\n")
	b.WriteString("│ [a] Add in gap  [e] Edit extent  [t] Carve tail ZFS tank  [k] Keep/Mount\n")
	b.WriteString("│ [d] Delete      [m] Clone to mirror disk  [v] Preview sfdisk/zpool  [q] Quit\n")
	fmt.Fprintf(&b, "╰─ Status: %s ─╯\n", st.StatusMsg)
	if st.PreviewText != "" {
		b.WriteString("\n" + st.PreviewText)
	}
	return b.String()
}

// RunInteractive runs a line-oriented interactive loop safe for serial/SSH consoles.
func RunInteractive(in io.Reader, out io.Writer, st *EditorState) error {
	sc := bufio.NewScanner(in)
	for {
		fmt.Fprint(out, st.Render())
		fmt.Fprint(out, "myelin> ")
		if !sc.Scan() {
			return nil
		}
		cmd := strings.TrimSpace(sc.Text())
		if cmd == "q" || cmd == "quit" {
			return nil
		}
		_ = st.HandleKey(cmd)
	}
}
