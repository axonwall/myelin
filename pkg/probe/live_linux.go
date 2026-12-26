package probe

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// ProbeOptions controls live hardware discovery roots (injectable for tests).
type ProbeOptions struct {
	RootDir        string
	ProcMountsPath string
	DevDir         string
}

// ProbeHost inspects live Linux sysfs/procfs and block devices in pure Go.
func ProbeHost(opts ProbeOptions) (*Fixture, error) {
	root := opts.RootDir
	if root == "" {
		root = "/"
	}
	devDir := opts.DevDir
	if devDir == "" {
		devDir = filepath.Join(root, "dev")
	}
	mountsPath := opts.ProcMountsPath
	if mountsPath == "" {
		mountsPath = filepath.Join(root, "proc", "mounts")
	}

	fix := &Fixture{
		HostRAMMB:   readMemTotalMB(filepath.Join(root, "proc", "meminfo")),
		UEFI:        dirExists(filepath.Join(root, "sys", "firmware", "efi")),
		CPUArch:     runtime.GOARCH,
		CPUISALevel: detectCPUISALevel(filepath.Join(root, "proc", "cpuinfo")),
		NICs:        probeNICs(filepath.Join(root, "sys", "class", "net")),
	}

	activeMounts := readActiveMounts(mountsPath, filepath.Join(root, "proc", "swaps"))
	raidMembers := readRaidMembers(filepath.Join(root, "proc", "mdstat"))
	fix.Disks = probeBlockDisks(filepath.Join(root, "sys", "block"), devDir, activeMounts, raidMembers)

	for _, d := range fix.Disks {
		if d.BootMedium && fix.BootMediaDisk == "" {
			fix.BootMediaDisk = d.Path
		}
	}
	return fix, nil
}

func probeBlockDisks(sysBlockDir, devDir string, mounts map[string][]string, raidMembers map[string]bool) []DiskDevice {
	entries, err := os.ReadDir(sysBlockDir)
	if err != nil {
		return nil
	}
	var disks []DiskDevice
	for _, e := range entries {
		name := e.Name()
		if shouldSkipBlock(name) {
			continue
		}
		bdir := filepath.Join(sysBlockDir, name)
		sectors := readInt64File(filepath.Join(bdir, "size"))
		if sectors <= 0 {
			continue
		}
		devPath := filepath.Join(devDir, name)
		disk := DiskDevice{
			Path:      devPath,
			SizeMB:    (sectors * 512) / (1024 * 1024),
			Removable: readTrimFile(filepath.Join(bdir, "removable")) == "1",
			ReadOnly:  readTrimFile(filepath.Join(bdir, "ro")) == "1",
			Model:     readTrimFile(filepath.Join(bdir, "device", "model")),
			Transport: detectDiskTransport(name, bdir),
		}
		if raidMembers[name] {
			disk.RaidMember = true
		}
		_ = InspectDiskSignatures(devPath, &disk)
		applyMountsToDisk(name, &disk, mounts)
		disks = append(disks, disk)
	}
	return disks
}

func applyMountsToDisk(diskName string, disk *DiskDevice, mounts map[string][]string) {
	if mps, ok := mounts[diskName]; ok && len(mps) > 0 {
		disk.Mounted = true
		if isLiveMountpoint(mps) {
			disk.BootMedium = true
		}
	}
	for i := range disk.Partitions {
		pName := filepath.Base(disk.Partitions[i].Path)
		if mps, ok := mounts[pName]; ok && len(mps) > 0 {
			disk.Partitions[i].Mountpoints = mps
			disk.Mounted = true
			if isLiveMountpoint(mps) {
				disk.BootMedium = true
			}
		}
	}
}

func isLiveMountpoint(mps []string) bool {
	for _, mp := range mps {
		if mp == "/" || mp == "/run/live/medium" || mp == "/run/myelin-seed" {
			return true
		}
	}
	return false
}

func probeNICs(sysNetDir string) []NICDevice {
	BringUpPhysicalNICs(sysNetDir, "/proc/sys/net")
	entries, err := os.ReadDir(sysNetDir)
	if err != nil {
		return nil
	}
	var out []NICDevice
	for _, e := range entries {
		name := e.Name()
		if shouldSkipNIC(name) {
			continue
		}
		ndir := filepath.Join(sysNetDir, name)
		nic := NICDevice{
			Name:    name,
			MAC:     readTrimFile(filepath.Join(ndir, "address")),
			AdminUp: (readHexOrInt(filepath.Join(ndir, "flags")) & 0x1) != 0,
			Carrier: readTrimFile(filepath.Join(ndir, "carrier")) == "1",
			MTU:     int(readInt64File(filepath.Join(ndir, "mtu"))),
		}
		if speed := int(readInt64File(filepath.Join(ndir, "speed"))); speed > 0 {
			nic.SpeedMbps = speed
		}
		if drvLink, err := os.Readlink(filepath.Join(ndir, "device", "driver")); err == nil {
			nic.Driver = filepath.Base(drvLink)
		}
		if devLink, err := os.Readlink(filepath.Join(ndir, "device")); err == nil {
			nic.PCIAddr = filepath.Base(devLink)
		}
		out = append(out, nic)
	}
	return out
}

func shouldSkipBlock(name string) bool {
	for _, pfx := range []string{"loop", "ram", "zram", "dm-", "sr", "md", "fd"} {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

func shouldSkipNIC(name string) bool {
	if name == "lo" {
		return true
	}
	for _, pfx := range []string{"veth", "br", "bond", "wg", "tailscale", "tun", "sit", "docker", "cni", "flannel", "cali"} {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

func detectDiskTransport(name, bdir string) string {
	if strings.HasPrefix(name, "nvme") {
		return "nvme"
	}
	if strings.HasPrefix(name, "mmcblk") {
		return "mmc"
	}
	if strings.HasPrefix(name, "vd") {
		return "virtio"
	}
	if realPath, err := filepath.EvalSymlinks(bdir); err == nil {
		if strings.Contains(realPath, "/usb") {
			return "usb"
		}
		if strings.Contains(realPath, "/ata") {
			return "sata"
		}
	}
	return "block"
}

func readMemTotalMB(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.Atoi(fields[1])
				if err == nil {
					return kb / 1024
				}
			}
		}
	}
	return 0
}

func detectCPUISALevel(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "flags") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		flags := strings.Fields(parts[1])
		has := func(f string) bool { return slices.Contains(flags, f) }
		if has("avx512f") && has("avx512bw") && has("avx512cd") && has("avx512dq") && has("avx512vl") {
			return "x86-64-v4"
		}
		if has("avx") && has("avx2") && has("bmi1") && has("bmi2") && has("fma") {
			return "x86-64-v3"
		}
		if has("sse4_2") && has("popcnt") && has("cx16") {
			return "x86-64-v2"
		}
		return "x86-64-v1"
	}
	return ""
}

func readActiveMounts(mountsPath, swapsPath string) map[string][]string {
	out := make(map[string][]string)
	if data, err := os.ReadFile(mountsPath); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.HasPrefix(fields[0], "/dev/") {
				dev := filepath.Base(fields[0])
				out[dev] = append(out[dev], fields[1])
			}
		}
	}
	if data, err := os.ReadFile(swapsPath); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 1 && strings.HasPrefix(fields[0], "/dev/") {
				dev := filepath.Base(fields[0])
				out[dev] = append(out[dev], "[SWAP]")
			}
		}
	}
	return out
}

func readRaidMembers(mdstatPath string) map[string]bool {
	out := make(map[string]bool)
	data, err := os.ReadFile(mdstatPath)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, " : ") {
			continue
		}
		for _, f := range strings.Fields(line) {
			if idx := strings.IndexByte(f, '['); idx > 0 {
				out[f[:idx]] = true
			}
		}
	}
	return out
}

func readTrimFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readInt64File(path string) int64 {
	s := readTrimFile(path)
	if s == "" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func readHexOrInt(path string) int64 {
	s := readTrimFile(path)
	if s == "" {
		return 0
	}
	v, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		return 0
	}
	return v
}

func dirExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}
