package apply

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/partitioner"
	"github.com/axonwall/myelin/pkg/plan"
	"github.com/axonwall/myelin/pkg/verify"
)

const totalPhases = 6

// Runner executes external storage/bootloader commands strictly via argv (zero shell).
type Runner interface {
	Run(ctx context.Context, stdin string, bin string, args ...string) (string, error)
}

// ExecRunner invokes OS binaries directly using exec.CommandContext.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, stdin string, bin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}

// Event reports structured apply progress.
type Event struct {
	Phase     int    `json:"phase"`
	Total     int    `json:"total"`
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
}

// Options configures Execute.
type Options struct {
	Manifest      *manifest.ImageManifest
	Plan          *manifest.InstallPlan
	ExecutionPlan *plan.ExecutionPlan
	ArtifactDir   string
	PubKeyPath    string
	TargetImage   string
	DryRun        bool
	NativeMode    bool
	JSONEvents    bool
	AllowedDisks  []string
	Runner        Runner
	Out           io.Writer
}

// Execute runs the 6-phase argv-only installer against real disks or --target-image.
func Execute(ctx context.Context, opts Options) error {
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.Runner == nil {
		opts.Runner = ExecRunner{}
	}
	emit(opts, 1, "Checking privileges and target safety")
	if opts.ExecutionPlan != nil && opts.ExecutionPlan.StorageGraph != nil {
		if err := validateDiskAllowlist(opts.ExecutionPlan.StorageGraph, opts.AllowedDisks); err != nil {
			return err
		}
	}
	if !opts.DryRun && opts.TargetImage == "" && os.Geteuid() != 0 {
		return manifest.NewExitError(manifest.ExitRuntimeError, "Error: myelin apply requires root privileges unless --target-image or --dry-run is set")
	}

	emit(opts, 2, "Verifying artifact digests and signatures")
	if err := verifyAllArtifacts(opts); err != nil {
		return err
	}
	if opts.DryRun {
		emit(opts, totalPhases, "Dry-run complete (zero disk writes)")
		return nil
	}

	layout := opts.ExecutionPlan.Layout
	_, isRealExec := opts.Runner.(ExecRunner)
	if (opts.NativeMode || isRealExec) && (layout == "uki-compact" || layout == "uki-dual-esp") {
		return ExecuteUKINative(ctx, opts)
	}

	targetDev, cleanup, err := prepareTarget(ctx, opts)
	if err != nil {
		return err
	}
	defer cleanup()

	emit(opts, 3, "Writing GPT partition table(s)")
	if err := applyPartitions(ctx, opts, targetDev); err != nil {
		return err
	}

	emit(opts, 4, "Formatting filesystems and initializing storage engines")
	if err := setupRaids(ctx, opts.Runner, opts.ExecutionPlan.StorageGraph); err != nil {
		return err
	}
	if _, err := setupLUKS(ctx, opts.Runner, opts.ExecutionPlan.StorageGraph, opts.Plan); err != nil {
		return err
	}
	if err := formatPartitions(ctx, opts, targetDev); err != nil {
		return err
	}
	if err := setupBtrfs(ctx, opts.Runner, opts.ExecutionPlan.StorageGraph, opts.Manifest, targetDev); err != nil {
		return err
	}
	if err := setupZFS(ctx, opts.Runner, opts.ExecutionPlan.StorageGraph, opts.Manifest); err != nil {
		return err
	}

	emit(opts, 5, "Installing payload and bootloader metadata")
	if err := installPayload(ctx, opts, targetDev); err != nil {
		return err
	}

	emit(opts, 6, "Running post-extract actions and syncing")
	return runPostExtract(ctx, opts)
}

func emit(opts Options, phase int, msg string) {
	if opts.JSONEvents {
		_ = json.NewEncoder(opts.Out).Encode(Event{
			Phase:     phase,
			Total:     totalPhases,
			Message:   msg,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return
	}
	fmt.Fprintf(opts.Out, "[PHASE:%d/%d] %s\n", phase, totalPhases, msg)
}

func verifyAllArtifacts(opts Options) error {
	if opts.ArtifactDir == "" {
		return nil
	}
	for _, a := range opts.Manifest.Artifacts {
		localPath := filepath.Join(opts.ArtifactDir, filepath.Base(a.URI))
		sigPath := ""
		if a.SignatureURI != "" {
			sigPath = filepath.Join(opts.ArtifactDir, filepath.Base(a.SignatureURI))
		}
		if err := verify.VerifyArtifact(a, localPath, sigPath, opts.PubKeyPath); err != nil {
			return err
		}
	}
	return nil
}

func prepareTarget(ctx context.Context, opts Options) (string, func(), error) {
	if opts.TargetImage == "" {
		return "", func() {}, nil
	}
	loopDev, err := opts.Runner.Run(ctx, "", "losetup", "--find", "--show", "--partscan", opts.TargetImage)
	if err != nil {
		return "", func() {}, manifest.NewExitError(manifest.ExitRuntimeError, "losetup %s: %v (%s)", opts.TargetImage, err, loopDev)
	}
	cleanup := func() { _, _ = opts.Runner.Run(ctx, "", "losetup", "-d", loopDev) }
	return strings.TrimSpace(loopDev), cleanup, nil
}

func applyPartitions(ctx context.Context, opts Options, targetOverride string) error {
	sg := opts.ExecutionPlan.StorageGraph
	if err := validateDiskAllowlist(sg, opts.AllowedDisks); err != nil {
		return err
	}
	for _, d := range sg.Disks {
		dev := d.Path
		if targetOverride != "" {
			dev = targetOverride
		}
		script := sg.SfdiskScripts[d.Path]
		if targetOverride != "" {
			script = strings.ReplaceAll(script, d.Path, targetOverride)
		}
		args := []string{"--wipe", "always", "--wipe-partitions", "always", dev}
		if d.TableMode == "gpt-preserve" {
			args = []string{"--no-reread", dev}
		}
		if out, err := opts.Runner.Run(ctx, script, "sfdisk", args...); err != nil {
			return manifest.NewExitError(manifest.ExitRuntimeError, "sfdisk %s failed: %v (%s)", dev, err, out)
		}
		_, _ = opts.Runner.Run(ctx, "", "partprobe", dev)
		_, _ = opts.Runner.Run(ctx, "", "udevadm", "settle")
	}
	return nil
}

func validateDiskAllowlist(sg *partitioner.StorageGraph, allowed []string) error {
	if len(allowed) == 0 {
		return nil
	}
	allowSet := make(map[string]struct{}, len(allowed))
	for _, d := range allowed {
		allowSet[strings.TrimSpace(d)] = struct{}{}
	}
	for _, d := range sg.Disks {
		if _, ok := allowSet[d.Path]; !ok {
			return manifest.NewExitError(manifest.ExitSafetyRefuse, "Refused: target disk %s is not in allowed disks list", d.Path)
		}
	}
	return nil
}

func formatPartitions(ctx context.Context, opts Options, targetOverride string) error {
	for _, d := range opts.ExecutionPlan.StorageGraph.Disks {
		dev := d.Path
		if targetOverride != "" {
			dev = targetOverride
		}
		for _, pt := range d.Partitions {
			if pt.Action != "create" && pt.Action != "reformat" {
				continue
			}
			pp := partPath(dev, pt.Number)
			if err := formatOne(ctx, opts.Runner, pp, pt); err != nil {
				return err
			}
		}
	}
	return nil
}

func formatOne(ctx context.Context, r Runner, pp string, pt partitioner.PartitionSpec) error {
	var bin string
	var args []string
	switch pt.FSType {
	case "vfat":
		bin = "mkfs.vfat"
		args = []string{"-F", "32", pp}
		if pt.Label != "" {
			args = []string{"-F", "32", "-n", pt.Label, pp}
		}
	case "ext4":
		bin = "mkfs.ext4"
		args = []string{"-F", pp}
		if pt.Label != "" {
			args = []string{"-F", "-L", pt.Label, pp}
		}
	case "xfs":
		bin = "mkfs.xfs"
		args = []string{"-f", pp}
		if pt.Label != "" {
			args = []string{"-f", "-L", pt.Label, pp}
		}
	case "btrfs":
		if pt.MountPoint == "/" {
			return nil
		}
		bin = "mkfs.btrfs"
		args = []string{"-f", pp}
		if pt.Label != "" {
			args = []string{"-f", "-L", pt.Label, pp}
		}
	case "swap":
		bin = "mkswap"
		args = []string{pp}
		if pt.Label != "" {
			args = []string{"-L", pt.Label, pp}
		}
	default:
		return nil
	}
	if out, err := r.Run(ctx, "", bin, args...); err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "%s %s failed: %v (%s)", bin, pp, err, out)
	}
	return nil
}

func installPayload(ctx context.Context, opts Options, targetOverride string) error {
	layout := opts.ExecutionPlan.Layout
	if layout == "uki-compact" || layout == "uki-dual-esp" {
		return installUKIESP(ctx, opts, targetOverride)
	}
	return installRootFS(ctx, opts, targetOverride)
}

func installUKIESP(ctx context.Context, opts Options, targetOverride string) error {
	d := opts.ExecutionPlan.StorageGraph.Disks[0]
	dev := d.Path
	if targetOverride != "" {
		dev = targetOverride
	}
	espDev := partPath(dev, 1)
	mnt, err := os.MkdirTemp("", "myelin-esp-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(mnt)
	if out, err := opts.Runner.Run(ctx, "", "mount", espDev, mnt); err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "mount ESP %s failed: %v (%s)", espDev, err, out)
	}
	defer func() { _, _ = opts.Runner.Run(ctx, "", "umount", mnt) }()

	espDir := filepath.Join(mnt, opts.Manifest.Branding.ESPSubdir)
	bootDir := filepath.Join(mnt, "EFI", "BOOT")
	_ = os.MkdirAll(espDir, 0o755)
	_ = os.MkdirAll(bootDir, 0o755)

	meta := fmt.Sprintf(`{"slot":"A","layout":%q,"sha256":%q}`+"\n", opts.ExecutionPlan.Layout, opts.Manifest.Artifacts[0].SHA256)
	if err := os.WriteFile(filepath.Join(espDir, "active-slot.json"), []byte(meta), 0o644); err != nil {
		return err
	}
	return nil
}

func installRootFS(ctx context.Context, opts Options, targetOverride string) error {
	d := opts.ExecutionPlan.StorageGraph.Disks[0]
	dev := d.Path
	if targetOverride != "" {
		dev = targetOverride
	}
	rootDev := ""
	for _, pt := range d.Partitions {
		if pt.MountPoint == "/" {
			rootDev = partPath(dev, pt.Number)
			break
		}
	}
	if rootDev == "" {
		return nil
	}
	mnt, err := os.MkdirTemp("", "myelin-root-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(mnt)
	if out, err := opts.Runner.Run(ctx, "", "mount", rootDev, mnt); err != nil {
		return manifest.NewExitError(manifest.ExitRuntimeError, "mount root %s failed: %v (%s)", rootDev, err, out)
	}
	defer func() { _, _ = opts.Runner.Run(ctx, "", "umount", mnt) }()

	for rel, content := range opts.Manifest.Markers {
		dst := filepath.Join(mnt, "etc", rel)
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		if err := os.WriteFile(dst, []byte(content), 0o644); err != nil {
			return err
		}
	}
	if opts.ExecutionPlan.Layout == "ab" {
		if out, err := opts.Runner.Run(ctx, "", "grub-editenv", filepath.Join(mnt, "boot/grub/grubenv"), "set", "active_slot=A", "bootcount=0", "bootlimit=3"); err != nil {
			return manifest.NewExitError(manifest.ExitRuntimeError, "grub-editenv failed: %v (%s)", err, out)
		}
	}
	return nil
}

func runPostExtract(ctx context.Context, opts Options) error {
	for _, act := range opts.Manifest.PostExtract {
		if out, err := opts.Runner.Run(ctx, "", act.Bin, act.Args...); err != nil {
			return manifest.NewExitError(manifest.ExitRuntimeError, "postExtract %s failed: %v (%s)", act.Bin, err, out)
		}
	}
	_, _ = opts.Runner.Run(ctx, "", "sync")
	return nil
}

func partPath(disk string, num int) string {
	if len(disk) > 0 && disk[len(disk)-1] >= '0' && disk[len(disk)-1] <= '9' {
		return fmt.Sprintf("%sp%d", disk, num)
	}
	return fmt.Sprintf("%s%d", disk, num)
}
