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
	BaseLayout    string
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
	baseLayout := p.Layout
	if baseLayout == "" || baseLayout == "custom" {
		baseLayout = m.DefaultLayout
	}
	sg, err := partitioner.Compile(m, p, fix)
	if err != nil {
		return nil, err
	}
	return &EditorState{
		Manifest:     m,
		Plan:         p,
		BaseLayout:   baseLayout,
		Fixture:      fix,
		StorageGraph: sg,
		StatusMsg:    "Ready",
	}, nil
}

// HandleKey processes a single editor command (navigation, resize, add, delete, edit, tail, mirror, preview).
func (st *EditorState) HandleKey(raw string) error {
	if st.StorageGraph == nil || len(st.StorageGraph.Disks) == 0 {
		return manifest.NewExitError(manifest.ExitValidation, "no disks loaded in editor")
	}
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return nil
	}
	cmd := strings.ToLower(fields[0])
	args := fields[1:]
	d := &st.StorageGraph.Disks[st.SelectedDisk]
	switch cmd {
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
	case "r", "resize":
		if len(args) == 0 {
			st.StatusMsg = "Usage: r <size> (e.g. r 128G, r 512M, r 25%, r remainder)"
			return nil
		}
		return st.resizeSelected(args[0])
	case "a", "add":
		return st.addPartitionArgs(args)
	case "e":
		return st.cycleSelectedType(d)
	case "fs":
		if len(args) == 0 {
			st.StatusMsg = "Usage: fs <ext4|xfs|btrfs|zfs|zroot|swap|vfat|raw>"
			return nil
		}
		return st.setSelectedFS(args[0])
	case "l", "label":
		if len(args) == 0 {
			st.StatusMsg = "Usage: l <label>"
			return nil
		}
		return st.setSelectedLabel(args[0])
	case "mp", "mount":
		if len(args) == 0 {
			st.StatusMsg = "Usage: mp </path|->"
			return nil
		}
		return st.setSelectedMount(args[0])
	case "u":
		return st.moveSelected(-1)
	case "w":
		return st.moveSelected(1)
	case "move":
		if len(args) > 0 && strings.EqualFold(args[0], "up") {
			return st.moveSelected(-1)
		}
		return st.moveSelected(1)
	case "t":
		if len(args) > 0 {
			return st.setTailMode(args[0])
		}
		return st.carveTailTank()
	case "tail":
		if len(args) == 0 {
			st.StatusMsg = "Usage: tail <zfs|btrfs|ext4|xfs|raw|none>"
			return nil
		}
		return st.setTailMode(args[0])
	case "swap":
		if len(args) == 0 {
			st.StatusMsg = "Usage: swap <GB> (0 to remove)"
			return nil
		}
		return st.setQuickSwapGB(args[0])
	case "root":
		if len(args) == 0 {
			st.StatusMsg = "Usage: root <GB>"
			return nil
		}
		return st.setQuickRootGB(args[0])
	case "k":
		return st.toggleSelectedAction(d)
	case "d", "delete":
		return st.deleteSelected(d)
	case "m", "mirror":
		return st.cloneToPeers()
	case "reset":
		return st.resetToPreset()
	case "v", "preview":
		return st.buildPreview()
	default:
		st.StatusMsg = fmt.Sprintf("Unknown command: %q", raw)
		return nil
	}
}

func (st *EditorState) carveTailTank() error {
	st.Plan.Layout = st.BaseLayout
	st.Plan.PartitionTable = nil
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

func (st *EditorState) resetToPreset() error {
	st.Plan.Layout = st.BaseLayout
	st.Plan.PartitionTable = nil
	sg, err := partitioner.Compile(st.Manifest, st.Plan, st.Fixture)
	if err != nil {
		st.StatusMsg = err.Error()
		return err
	}
	st.StorageGraph = sg
	st.SelectedRow = 0
	st.StatusMsg = fmt.Sprintf("Reset to %s guided preset", st.BaseLayout)
	return nil
}

func (st *EditorState) cycleSelectedType(d *partitioner.DiskSpec) error {
	if st.SelectedRow >= len(d.Partitions) {
		return nil
	}
	parts := clonePartitions(d.Partitions)
	pt := &parts[st.SelectedRow]
	switch pt.FSType {
	case "ext4":
		pt.FSType, pt.TypeGUID, pt.Role = "btrfs", guidLinuxFS, "data"
	case "btrfs":
		pt.FSType, pt.TypeGUID, pt.Role, pt.MountPoint = "", guidZFS, "zfs", ""
	case "":
		pt.FSType, pt.TypeGUID, pt.Role, pt.MountPoint = "swap", guidSwap, "swap", ""
	case "swap":
		pt.FSType, pt.TypeGUID, pt.Role = "xfs", guidLinuxFS, "data"
	default:
		pt.FSType, pt.TypeGUID, pt.Role = "ext4", guidLinuxFS, "data"
	}
	return st.commitParts(parts, st.SelectedRow, fmt.Sprintf("Updated p%d type -> %s/%s", st.SelectedRow+1, pt.FSType, pt.Role))
}

func (st *EditorState) toggleSelectedAction(d *partitioner.DiskSpec) error {
	if st.SelectedRow >= len(d.Partitions) {
		return nil
	}
	parts := clonePartitions(d.Partitions)
	pt := &parts[st.SelectedRow]
	switch pt.Action {
	case "preserve":
		pt.Action = "mount-keep"
	case "mount-keep":
		pt.Action = "reformat"
	default:
		pt.Action = "preserve"
	}
	return st.commitParts(parts, st.SelectedRow, fmt.Sprintf("Toggled p%d action -> %s", st.SelectedRow+1, pt.Action))
}

func (st *EditorState) deleteSelected(d *partitioner.DiskSpec) error {
	if len(d.Partitions) == 0 || st.SelectedRow >= len(d.Partitions) {
		return nil
	}
	parts := clonePartitions(d.Partitions)
	removed := parts[st.SelectedRow].Number
	parts = append(parts[:st.SelectedRow], parts[st.SelectedRow+1:]...)
	nextRow := st.SelectedRow
	if nextRow >= len(parts) && nextRow > 0 {
		nextRow--
	}
	return st.commitParts(parts, nextRow, fmt.Sprintf("Deleted partition p%d", removed))
}

func (st *EditorState) cloneToPeers() error {
	if len(st.Fixture.Disks) < 2 {
		st.StatusMsg = "No peer disks available to clone"
		return nil
	}
	var all []string
	for _, fd := range st.Fixture.Disks {
		if !fd.BootMedium {
			all = append(all, fd.Path)
		}
	}
	if len(all) < 2 {
		st.StatusMsg = "No non-boot peer disks available to clone"
		return nil
	}
	st.Plan.Disks.System = all
	if st.Plan.Layout == "custom" && len(st.Plan.PartitionTable) > 0 {
		st.Plan.PartitionTable[0].CloneTo = all[1:]
	}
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
	for _, sv := range ep.StorageGraph.BtrfsSubvols {
		fmt.Fprintf(&b, "btrfs subvol %s -> %s (%s)\n", sv.Name, sv.MountPoint, sv.Device)
	}
	st.PreviewText = b.String()
	st.StatusMsg = "Preview updated"
	return nil
}

// Render returns the framed interactive partition editor view.
func (st *EditorState) Render() string {
	d := st.StorageGraph.Disks[st.SelectedDisk]
	var b strings.Builder
	fmt.Fprintf(&b, "╭─ Myelin Partition Editor ─── %s (%s GPT, layout=%s, free=%s) ─╮\n",
		d.Path, formatSize(d.SizeMB), st.Plan.Layout, formatSize(diskFreeMB(d)))
	fmt.Fprintf(&b, "│ %s\n", RenderPartitionBar(d, 72))
	b.WriteString("│\n")
	b.WriteString(renderExtentTable(d, st.SelectedRow))
	b.WriteString("│\n")
	b.WriteString("│ [j/up] Select   [r <sz>] Resize     [a [sz fs mp]] Add    [d] Delete\n")
	b.WriteString("│ [e/fs] Type/FS  [l <lbl>] Label     [mp </path>] Mount    [u/w] Move up/dn\n")
	b.WriteString("│ [t] Carve tail ZFS tank  [tail <zfs|btrfs|ext4|xfs|raw|none>]  [swap/root <GB>]\n")
	b.WriteString("│ [k] Keep/Mount  [m] Clone to mirror disk  [v] Preview sfdisk/zpool  [reset] [q] Done\n")
	fmt.Fprintf(&b, "╰─ Status: %s ─╯\n", st.StatusMsg)
	if st.PreviewText != "" {
		b.WriteString("\n" + st.PreviewText)
	}
	return b.String()
}

// RunInteractive runs a line-oriented interactive loop safe for serial/SSH consoles.
func RunInteractive(in io.Reader, out io.Writer, st *EditorState) error {
	return runInteractiveScanner(bufio.NewScanner(in), out, st)
}

func runInteractiveScanner(sc *bufio.Scanner, out io.Writer, st *EditorState) error {
	for {
		fmt.Fprint(out, st.Render())
		fmt.Fprint(out, "myelin> ")
		if !sc.Scan() {
			return nil
		}
		cmd := strings.TrimSpace(sc.Text())
		low := strings.ToLower(cmd)
		if low == "q" || low == "quit" || low == "done" || low == "apply" {
			return nil
		}
		cmd = promptMissingArg(sc, out, cmd)
		_ = st.HandleKey(cmd)
	}
}

func promptMissingArg(sc *bufio.Scanner, out io.Writer, cmd string) string {
	switch strings.ToLower(cmd) {
	case "r", "resize":
		fmt.Fprint(out, "New size (e.g. 64G, 512M, 25%, remainder): ")
		if arg := readLine(sc); arg != "" {
			return "r " + arg
		}
	case "fs":
		fmt.Fprint(out, "Filesystem (ext4|xfs|btrfs|zfs|zroot|swap|vfat|raw): ")
		if arg := readLine(sc); arg != "" {
			return "fs " + arg
		}
	case "l", "label":
		fmt.Fprint(out, "Partition label: ")
		if arg := readLine(sc); arg != "" {
			return "l " + arg
		}
	case "mp", "mount":
		fmt.Fprint(out, "Mount point (e.g. /var/log, /srv, or - for none): ")
		if arg := readLine(sc); arg != "" {
			return "mp " + arg
		}
	case "tail":
		fmt.Fprint(out, "Tail remainder mode (zfs|btrfs|ext4|xfs|raw|none): ")
		if arg := readLine(sc); arg != "" {
			return "tail " + arg
		}
	case "swap":
		fmt.Fprint(out, "Swap size in GiB (0 to remove): ")
		if arg := readLine(sc); arg != "" {
			return "swap " + arg
		}
	case "root":
		fmt.Fprint(out, "System root size in GiB: ")
		if arg := readLine(sc); arg != "" {
			return "root " + arg
		}
	}
	return cmd
}
