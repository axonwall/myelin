package tui

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/axonwall/myelin/pkg/apply"
	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/plan"
	"github.com/axonwall/myelin/pkg/preset"
	"github.com/axonwall/myelin/pkg/probe"
)

// WizardOptions configures the bare-metal interactive installer wizard.
type WizardOptions struct {
	Manifest          *manifest.ImageManifest
	Presets           []*preset.InstallPreset
	ArtifactDir       string
	PubKeyPath        string
	TargetImage       string
	AutoInstallPreset string
	TargetDisk        string
	AssumeYes         bool
	ProbeFn           func() (*probe.Fixture, error)
}

// RunWizard guides an operator through Preset Selection -> Disk Picker -> Layout & Partitioning -> NIC Mapper -> Apply.
func RunWizard(ctx context.Context, in io.Reader, out io.Writer, opts WizardOptions) error {
	probeFn := opts.ProbeFn
	if probeFn == nil {
		probeFn = func() (*probe.Fixture, error) { return probe.ProbeHost(probe.ProbeOptions{}) }
	}
	fix, err := probeFn()
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(in)

	fmt.Fprintln(out, "================================================================================")
	fmt.Fprintln(out, "  Myelin Bare-Metal Installer")
	fmt.Fprintf(out, "  Host: arch=%s isa=%s RAM=%dMiB UEFI=%v Disks=%d NICs=%d\n",
		fix.CPUArch, fix.CPUISALevel, fix.HostRAMMB, fix.UEFI, len(fix.Disks), len(fix.NICs))
	fmt.Fprintln(out, "================================================================================")

	if opts.AutoInstallPreset != "" {
		return runAutoInstall(ctx, out, opts, fix)
	}

	p := selectPresetOrCustom(sc, out, opts.Presets, opts.Manifest)
	selectedDisks, err := selectTargetDisks(sc, out, fix)
	if err != nil {
		return err
	}
	p.Disks.System = selectedDisks
	p.HostRAMMB = fix.HostRAMMB

	if err := configureStorageInteractive(sc, out, opts.Manifest, p, fix); err != nil {
		return err
	}
	if err := mapNICRolesInteractive(sc, out, probeFn, p); err != nil {
		return err
	}
	ensureZTPTokenInteractive(sc, out, p)
	if !confirmDiskWipe(sc, out, fix, selectedDisks[0]) {
		fmt.Fprintln(out, "Install aborted by operator.")
		return nil
	}
	ep, err := plan.Build(opts.Manifest, p, fix)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\nInstalling %s (%s) -> %s ...\n", opts.Manifest.Metadata.ID, p.Layout, strings.Join(selectedDisks, ", "))
	return apply.Execute(ctx, apply.Options{
		Manifest:      opts.Manifest,
		Plan:          p,
		ExecutionPlan: ep,
		ArtifactDir:   opts.ArtifactDir,
		PubKeyPath:    opts.PubKeyPath,
		TargetImage:   opts.TargetImage,
		NativeMode:    true,
		Out:           out,
	})
}

func configureStorageInteractive(sc *bufio.Scanner, out io.Writer, m *manifest.ImageManifest, p *manifest.InstallPlan, fix *probe.Fixture) error {
	if len(m.SupportedLayouts) > 1 {
		selectLayoutInteractive(sc, out, m, p)
	}
	if p.Layout == "uki-compact" || p.Layout == "uki-dual-esp" {
		return nil
	}
	for {
		st, err := NewEditorState(m, p, fix)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "\n[Step 3] Storage & Partitioning Layout:")
		fmt.Fprint(out, st.Render())
		fmt.Fprintln(out, "  [1] Accept layout as shown")
		fmt.Fprintln(out, "  [2] Quick options (root size, swap size, remainder type, LUKS2)")
		fmt.Fprintln(out, "  [3] Open Interactive Partition Editor (resize, add, delete, edit FS/mount)")
		fmt.Fprint(out, "Choice [1]: ")
		choice := strings.TrimSpace(readLine(sc))
		switch choice {
		case "", "1":
			*p = *st.Plan
			return nil
		case "2":
			configureQuickStorageOptions(sc, out, p)
		case "3":
			if err := runInteractiveScanner(sc, out, st); err != nil {
				return err
			}
			*p = *st.Plan
			return nil
		default:
			fmt.Fprintln(out, "Invalid choice.")
		}
	}
}

func selectLayoutInteractive(sc *bufio.Scanner, out io.Writer, m *manifest.ImageManifest, p *manifest.InstallPlan) {
	fmt.Fprintln(out, "\n[Step 3a] Install Layout:")
	defIdx := 0
	for i, l := range m.SupportedLayouts {
		tag := ""
		if l == p.Layout {
			tag = " [CURRENT]"
			defIdx = i
		}
		fmt.Fprintf(out, "  [%d] %-14s — %s%s\n", i+1, l, describeLayout(l), tag)
	}
	fmt.Fprintf(out, "Select layout [%d]: ", defIdx+1)
	line := readLine(sc)
	if n, err := strconv.Atoi(line); err == nil && n >= 1 && n <= len(m.SupportedLayouts) {
		chosen := m.SupportedLayouts[n-1]
		if chosen != p.Layout {
			p.Layout = chosen
			p.PartitionTable = nil
		}
	}
}

func describeLayout(layout string) string {
	switch layout {
	case "zfs-zbm":
		return "ZFS + ZFSBootMenu (EFI + zroot + swap + remainder ZFS tank on >=128G)"
	case "btrfs-snapper":
		return "Btrfs + Snapper (EFI + Btrfs root + swap + remainder ZFS tank on >=128G)"
	case "ab":
		return "Dual-Root A/B (EFI + Slot A + Slot B + persistent data + optional tail)"
	case "ext4-root":
		return "Single ext4 Root (EFI + ext4 root + swap + optional tail)"
	case "uki-dual-esp":
		return "Dual-ESP A/B UKI (ESP-A + ESP-B + cidata)"
	case "uki-compact":
		return "Compact UKI (ESP + cidata)"
	default:
		return layout
	}
}

func configureQuickStorageOptions(sc *bufio.Scanner, out io.Writer, p *manifest.InstallPlan) {
	p.PartitionTable = nil
	fmt.Fprintf(out, "System root size in GiB (0=auto 64G) [%d]: ", p.Disks.RootGB)
	if line := readLine(sc); line != "" {
		if n, err := strconv.Atoi(line); err == nil && n >= 0 {
			p.Disks.RootGB = n
		}
	}
	fmt.Fprintf(out, "Swap size in GiB (0=auto, -1=disable) [%d]: ", p.Disks.SwapGB)
	if line := readLine(sc); line != "" {
		if n, err := strconv.Atoi(line); err == nil && n >= -1 {
			p.Disks.SwapGB = n
		}
	}
	curTail := "zfs-pool"
	if p.TailReserve != nil && p.TailReserve.Mode != "" {
		curTail = p.TailReserve.Mode
	}
	fmt.Fprintf(out, "Remainder/tail partition [zfs|btrfs|ext4|xfs|raw|none] (%s): ", curTail)
	if line := readLine(sc); line != "" {
		if mode := normalizeTailMode(line); mode != "" {
			p.TailReserve = &manifest.TailReserve{Mode: mode, PoolName: "tank", SizeSpec: "remainder"}
		}
	}
	luksCur := "n"
	if p.Encryption != nil && p.Encryption.LUKS2 {
		luksCur = "y"
	}
	fmt.Fprintf(out, "Enable LUKS2 encryption (wraps swap in ephemeral cryptswap)? [y/N] (%s): ", luksCur)
	if ans := strings.ToLower(readLine(sc)); ans == "y" || ans == "yes" {
		if p.Encryption == nil {
			p.Encryption = &manifest.EncryptionCfg{}
		}
		p.Encryption.LUKS2 = true
	} else if ans == "n" || ans == "no" {
		if p.Encryption != nil {
			p.Encryption.LUKS2 = false
		}
	}
}

func runAutoInstall(ctx context.Context, out io.Writer, opts WizardOptions, fix *probe.Fixture) error {
	var selected *preset.InstallPreset
	for _, pr := range opts.Presets {
		if pr.Metadata.ID == opts.AutoInstallPreset {
			selected = pr
			break
		}
	}
	if selected == nil {
		return manifest.NewExitError(manifest.ExitValidation, "autoinstall preset %q not found", opts.AutoInstallPreset)
	}
	target := opts.TargetDisk
	if target == "" {
		for _, d := range fix.Disks {
			if !d.BootMedium && !d.Mounted {
				target = d.Path
				break
			}
		}
	}
	if target == "" {
		return manifest.NewExitError(manifest.ExitSafetyRefuse, "no safe non-boot target disk found for autoinstall")
	}
	p := selected.Plan
	p.Disks.System = []string{target}
	p.HostRAMMB = fix.HostRAMMB
	p.WipePolicy = "allow-wipe-existing"
	if p.Layout == "" {
		p.Layout = opts.Manifest.DefaultLayout
	}
	if p.UkiNetwork != nil && len(fix.NICs) >= 2 && p.UkiNetwork.WanDevice == "" {
		p.UkiNetwork.WanDevice = fix.NICs[0].Name
		p.UkiNetwork.LanDevice = fix.NICs[1].Name
	}
	ep, err := plan.Build(opts.Manifest, &p, fix)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "[AUTOINSTALL] preset=%s target=%s layout=%s\n", selected.Metadata.ID, target, p.Layout)
	return apply.Execute(ctx, apply.Options{
		Manifest:      opts.Manifest,
		Plan:          &p,
		ExecutionPlan: ep,
		ArtifactDir:   opts.ArtifactDir,
		PubKeyPath:    opts.PubKeyPath,
		TargetImage:   opts.TargetImage,
		NativeMode:    true,
		Out:           out,
	})
}

func selectPresetOrCustom(sc *bufio.Scanner, out io.Writer, presets []*preset.InstallPreset, m *manifest.ImageManifest) *manifest.InstallPlan {
	if len(presets) > 0 {
		fmt.Fprintln(out, "\n[Step 1] Available Seeded Presets:")
		for i, pr := range presets {
			def := ""
			if pr.Metadata.Default {
				def = " [DEFAULT]"
			}
			fmt.Fprintf(out, "  [%d] %s — %s%s\n", i+1, pr.Metadata.ID, pr.Metadata.Title, def)
		}
		fmt.Fprintln(out, "  [C] Custom interactive setup")
		fmt.Fprint(out, "Select preset [1]: ")
		line := readLine(sc)
		if !strings.EqualFold(line, "c") {
			idx := 0
			if line != "" {
				if n, err := strconv.Atoi(line); err == nil && n >= 1 && n <= len(presets) {
					idx = n - 1
				}
			}
			p := presets[idx].Plan
			if p.APIVersion == "" {
				p.APIVersion = manifest.APIVersion
			}
			if p.Kind == "" {
				p.Kind = "InstallPlan"
			}
			if p.Layout == "" {
				p.Layout = m.DefaultLayout
			}
			return &p
		}
	}
	return &manifest.InstallPlan{
		APIVersion: manifest.APIVersion,
		Kind:       "InstallPlan",
		Edition:    m.Edition,
		Layout:     m.DefaultLayout,
		WipePolicy: "allow-wipe-existing",
		Identity:   &manifest.IdentityCfg{Hostname: "axonwall-edge"},
		UkiNetwork: &manifest.UkiNetworkCfg{
			WanAddress: "dhcp",
			LanAddress: "10.46.49.1/24",
		},
	}
}

func selectTargetDisks(sc *bufio.Scanner, out io.Writer, fix *probe.Fixture) ([]string, error) {
	if len(fix.Disks) == 0 {
		return nil, manifest.NewExitError(manifest.ExitSafetyRefuse, "no physical disks discovered")
	}
	for {
		fmt.Fprintln(out, "\n[Step 2] Target Disk(s) (comma-separated for mirror, e.g. 1 or 1,2):")
		for i, d := range fix.Disks {
			tag := ""
			if d.BootMedium {
				tag = " [PROTECTED LIVE USB]"
			} else if d.Summary != "" {
				tag = " [Existing: " + d.Summary + "]"
			}
			model := ""
			if d.Model != "" {
				model = " " + d.Model
			}
			fmt.Fprintf(out, "  [%d] %s (%d MiB%s)%s\n", i+1, d.Path, d.SizeMB, model, tag)
		}
		fmt.Fprint(out, "Select target disk number(s): ")
		line := readLine(sc)
		var chosen []string
		valid := true
		for _, tok := range strings.Split(line, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(tok))
			if err != nil || n < 1 || n > len(fix.Disks) {
				valid = false
				break
			}
			d := fix.Disks[n-1]
			if d.BootMedium {
				fmt.Fprintln(out, "REFUSED: Cannot install onto the live installer boot USB.")
				valid = false
				break
			}
			chosen = append(chosen, d.Path)
		}
		if !valid || len(chosen) == 0 {
			fmt.Fprintln(out, "Invalid selection.")
			continue
		}
		return chosen, nil
	}
}

func mapNICRolesInteractive(sc *bufio.Scanner, out io.Writer, probeFn func() (*probe.Fixture, error), p *manifest.InstallPlan) error {
	if p.UkiNetwork == nil {
		p.UkiNetwork = &manifest.UkiNetworkCfg{}
	}
	for {
		fix, err := probeFn()
		if err != nil {
			return err
		}
		if len(fix.NICs) == 0 {
			return nil
		}
		if p.UkiNetwork.WanDevice == "" {
			p.UkiNetwork.WanDevice = fix.NICs[0].Name
		}
		if p.UkiNetwork.LanDevice == "" && len(fix.NICs) > 1 {
			p.UkiNetwork.LanDevice = fix.NICs[1].Name
		}
		fmt.Fprintln(out, "\n[Step 4] Physical NIC Role Mapping (plug cable to verify link):")
		for _, nic := range fix.NICs {
			admin := "DOWN"
			if nic.AdminUp {
				admin = "UP"
			}
			link := "NO CARRIER"
			if nic.Carrier {
				link = fmt.Sprintf("LINK UP %dMb/s", nic.SpeedMbps)
			}
			role := "-"
			if nic.Name == p.UkiNetwork.WanDevice {
				role = "WAN"
			} else if nic.Name == p.UkiNetwork.LanDevice {
				role = "LAN"
			}
			fmt.Fprintf(out, "  %-6s  role=%-3s  admin=%-4s  mac=%s  drv=%-6s  pci=%-12s  [%s]\n",
				nic.Name, role, admin, nic.MAC, nic.Driver, nic.PCIAddr, link)
		}
		fmt.Fprintf(out, "  Current: WAN=%s  LAN=%s  CloneMAC=%s\n", p.UkiNetwork.WanDevice, p.UkiNetwork.LanDevice, p.UkiNetwork.WanCloneMAC)
		fmt.Fprint(out, "[Enter] accept, [s] swap WAN/LAN, [r] refresh link status: ")
		cmd := strings.ToLower(readLine(sc))
		switch cmd {
		case "r":
			probe.BringUpPhysicalNICs("/sys/class/net", "/proc/sys/net")
			fmt.Fprintln(out, "Polling PHY link state (1.5s)...")
			time.Sleep(1500 * time.Millisecond)
			continue
		case "s":
			p.UkiNetwork.WanDevice, p.UkiNetwork.LanDevice = p.UkiNetwork.LanDevice, p.UkiNetwork.WanDevice
			if p.UkiNetwork.Vrrp != nil && p.UkiNetwork.LanDevice != "" {
				p.UkiNetwork.Vrrp.Interface = p.UkiNetwork.LanDevice
			}
			continue
		default:
			return nil
		}
	}
}

func ensureZTPTokenInteractive(sc *bufio.Scanner, out io.Writer, p *manifest.InstallPlan) {
	if p.UkiHub == nil || strings.TrimSpace(p.UkiHub.ZtpTokenRef) == "" {
		return
	}
	ref := strings.TrimSpace(p.UkiHub.ZtpTokenRef)
	if !strings.HasPrefix(ref, "/run/myelin/") || strings.Contains(ref, "..") {
		return
	}
	if _, err := os.Stat(ref); err == nil {
		return
	}
	fmt.Fprint(out, "\nZTP token file not pre-seeded; paste ZTP token (or press Enter to skip): ")
	tok := readLine(sc)
	if tok == "" {
		fmt.Fprintln(out, "[NOTE] Skipping ZTP token (can be enrolled post-boot).")
		return
	}
	if err := os.MkdirAll(filepath.Dir(ref), 0o700); err == nil {
		_ = os.WriteFile(ref, []byte(tok+"\n"), 0o600)
	}
}

func confirmDiskWipe(sc *bufio.Scanner, out io.Writer, fix *probe.Fixture, diskPath string) bool {
	d, ok := fix.FindDisk(diskPath)
	if !ok || !d.IsNonEmpty() {
		fmt.Fprintf(out, "\nProceed with install to %s? [y/N]: ", diskPath)
		ans := strings.ToLower(readLine(sc))
		return ans == "y" || ans == "yes"
	}
	phrase := "ERASE " + diskPath
	fmt.Fprintf(out, "\nWARNING: %s contains existing data (%s).\nType %q to confirm wipe: ", diskPath, d.Summary, phrase)
	return readLine(sc) == phrase
}

func readLine(sc *bufio.Scanner) string {
	if !sc.Scan() {
		return ""
	}
	return strings.TrimSpace(sc.Text())
}
