package liveinit

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/axonwall/myelin/pkg/manifest"
	"github.com/axonwall/myelin/pkg/preset"
	"github.com/axonwall/myelin/pkg/probe"
	"github.com/axonwall/myelin/pkg/tui"
)

const (
	defaultManifestPath = "/myelin/axonwall-edge-uki.manifest.yaml"
	defaultArtifactDir  = "/myelin/artifacts"
	defaultSeedDir      = "/myelin-seed"
	runtimeSecretsDir   = "/run/myelin"
)

// RunLiveInit runs as PID 1 inside the bootable Myelin Live USB/ISO installer.
func RunLiveInit(ctx context.Context) error {
	mountVirtualFilesystems()
	fmt.Println("[MYELIN] Bare-Metal Live Installer initialized.")
	if brought := probe.BringUpPhysicalNICs("/sys/class/net", "/proc/sys/net"); len(brought) > 0 {
		fmt.Printf("[MYELIN] Powered up Ethernet PHYs: %v\n", brought)
	}

	seedDir := discoverSeedDir()
	if seedDir != "" {
		fmt.Printf("[MYELIN] Loaded seed directory: %s\n", seedDir)
		copySecretsToRun(filepath.Join(seedDir, "secrets"))
		copyCertIfPresent(filepath.Join(seedDir, "certs", "ca.crt"))
	}

	m, err := manifest.LoadManifest(defaultManifestPath)
	if err != nil {
		return fmt.Errorf("load bundled manifest: %w", err)
	}

	cmdline := readCmdline()
	autoPreset := extractArg(cmdline, "myelin.autoinstall")
	targetDisk := extractArg(cmdline, "myelin.disk")
	pubKey := resolvePresetPubKey(extractArg(cmdline, "myelin.preset_pubkey"))
	allowUnsignedLab := extractArg(cmdline, "myelin.allow_unsigned_lab") == "1"

	presets, err := loadLiveInitPresets(
		filepath.Join(seedDir, "presets"),
		autoPreset != "",
		pubKey,
		allowUnsignedLab,
	)
	if err != nil {
		if autoPreset != "" || pubKey != "" {
			fmt.Fprintf(os.Stderr, "[MYELIN] REFUSED: preset verification failed: %v\n", err)
			return err
		}
		fmt.Printf("[MYELIN] Warning: failed loading presets: %v\n", err)
	}

	in, out := openConsoleIO()
	err = tui.RunWizard(ctx, in, out, tui.WizardOptions{
		Manifest:          m,
		Presets:           presets,
		ArtifactDir:       defaultArtifactDir,
		AutoInstallPreset: autoPreset,
		TargetDisk:        targetDisk,
		AssumeYes:         autoPreset != "",
	})
	syscall.Sync()
	if err != nil {
		fmt.Fprintf(out, "\n[MYELIN] INSTALL ERROR: %v\n", err)
		haltForever()
		return err
	}
	if autoPreset != "" {
		fmt.Fprintln(out, "[MYELIN] Autoinstall complete. Powering off in 2s...")
		time.Sleep(2 * time.Second)
		_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
		return nil
	}
	fmt.Fprintln(out, "\n[MYELIN] Installation complete! Remove the USB installer and press Enter to reboot...")
	sc := bufio.NewScanner(in)
	sc.Scan()
	syscall.Sync()
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	return nil
}

func mountVirtualFilesystems() {
	_ = os.MkdirAll("/proc", 0o555)
	_ = os.MkdirAll("/sys", 0o555)
	_ = os.MkdirAll("/dev", 0o755)
	_ = os.MkdirAll("/run/myelin", 0o700)
	_ = os.MkdirAll("/tmp", 0o1777)
	_ = syscall.Mount("proc", "/proc", "proc", 0, "")
	_ = syscall.Mount("sysfs", "/sys", "sysfs", 0, "")
	_ = syscall.Mount("devtmpfs", "/dev", "devtmpfs", 0, "")
	_ = syscall.Mount("tmpfs", "/run", "tmpfs", 0, "mode=0755")
	_ = os.MkdirAll(runtimeSecretsDir, 0o700)
	_ = syscall.Mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777")
	_ = syscall.Mount("efivarfs", "/sys/firmware/efi/efivars", "efivarfs", 0, "")
}

func discoverSeedDir() string {
	if st, err := os.Stat(filepath.Join(defaultSeedDir, "presets")); err == nil && st.IsDir() {
		return defaultSeedDir
	}
	mnt := "/run/myelin-seed"
	_ = os.MkdirAll(mnt, 0o700)
	for attempt := 0; attempt < 16; attempt++ {
		if found := scanBlockForSeed(mnt); found != "" {
			return found
		}
		time.Sleep(250 * time.Millisecond)
	}
	return ""
}

func scanBlockForSeed(mnt string) string {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return ""
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") {
			continue
		}
		candidates := []string{filepath.Join("/dev", name)}
		if !strings.HasPrefix(name, "sr") {
			for p := 1; p <= 4; p++ {
				candidates = append(candidates, fmt.Sprintf("/dev/%s%d", name, p))
			}
		}
		for _, dev := range candidates {
			if _, err := os.Stat(dev); err != nil {
				continue
			}
			for _, fs := range []string{"iso9660", "vfat"} {
				if err := syscall.Mount(dev, mnt, fs, syscall.MS_RDONLY|syscall.MS_NOEXEC|syscall.MS_NOSUID, ""); err != nil {
					continue
				}
				if st, sErr := os.Stat(filepath.Join(mnt, "myelin-seed")); sErr == nil && st.IsDir() {
					return filepath.Join(mnt, "myelin-seed")
				}
				if st, sErr := os.Stat(filepath.Join(mnt, "presets")); sErr == nil && st.IsDir() {
					return mnt
				}
				_ = syscall.Unmount(mnt, 0)
			}
		}
	}
	return ""
}

func copySecretsToRun(srcDir string) {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(srcDir, e.Name()))
		if err != nil {
			continue
		}
		_ = os.WriteFile(filepath.Join(runtimeSecretsDir, e.Name()), raw, 0o600)
	}
}

func copyCertIfPresent(src string) {
	raw, err := os.ReadFile(src)
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(runtimeSecretsDir, "ca.crt"), raw, 0o644)
}

func openConsoleIO() (io.Reader, io.Writer) {
	var writers []io.Writer
	var readers []*os.File
	for _, dev := range []string{"/dev/tty0", "/dev/ttyS0"} {
		if f, err := os.OpenFile(dev, os.O_RDWR, 0); err == nil {
			writers = append(writers, f)
			readers = append(readers, f)
		}
	}
	if len(writers) == 0 {
		if f, err := os.OpenFile("/dev/console", os.O_RDWR, 0); err == nil {
			return f, f
		}
		return os.Stdin, os.Stdout
	}
	pr, pw := io.Pipe()
	for _, rf := range readers {
		go func(src *os.File) {
			sc := bufio.NewScanner(src)
			for sc.Scan() {
				_, _ = io.WriteString(pw, sc.Text()+"\n")
			}
		}(rf)
	}
	return pr, io.MultiWriter(writers...)
}

func readCmdline() string {
	b, _ := os.ReadFile("/proc/cmdline")
	return string(b)
}

func extractArg(cmdline, key string) string {
	pfx := key + "="
	for _, tok := range strings.Fields(cmdline) {
		if strings.HasPrefix(tok, pfx) {
			return strings.TrimPrefix(tok, pfx)
		}
	}
	return ""
}

func resolvePresetPubKey(cmdlineVal string) string {
	if v := strings.TrimSpace(cmdlineVal); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("MYELIN_PRESET_PUBKEY")); v != "" {
		return v
	}
	if _, err := os.Stat(preset.DefaultPresetPubKeyPath); err == nil {
		return preset.DefaultPresetPubKeyPath
	}
	return ""
}

func loadLiveInitPresets(dir string, unattended bool, pubKey string, allowUnsignedLab bool) ([]*preset.InstallPreset, error) {
	if unattended || strings.TrimSpace(pubKey) != "" {
		return preset.LoadPresetsFromDirVerified(dir, preset.SignatureVerifyOptions{
			PubKeyPEMPath:    pubKey,
			AllowUnsignedLab: allowUnsignedLab,
		})
	}
	return preset.LoadPresetsFromDir(dir)
}

func haltForever() {
	for {
		time.Sleep(time.Hour)
	}
}
