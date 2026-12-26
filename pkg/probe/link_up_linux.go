package probe

import (
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	siocGIFFlags = 0x8913
	siocSIFFlags = 0x8914
)

type ifreqFlags struct {
	name  [syscall.IFNAMSIZ]byte
	flags uint16
	pad   [22]byte
}

// BringUpPhysicalNICs sets IFF_UP on physical Ethernet interfaces (with IPv6 disabled
// first so zero unsolicited SLAAC/RS frames are sent) so PHYs power up, autonegotiate,
// light switch LEDs, and report carrier/speed during the bare-metal Myelin installer.
func BringUpPhysicalNICs(sysNetDir, procSysNetDir string) []string {
	if sysNetDir == "" {
		sysNetDir = "/sys/class/net"
	}
	if procSysNetDir == "" {
		procSysNetDir = "/proc/sys/net"
	}
	if sysNetDir != "/sys/class/net" || os.Geteuid() != 0 {
		return nil
	}
	entries, err := os.ReadDir(sysNetDir)
	if err != nil {
		return nil
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return nil
	}
	defer syscall.Close(fd)

	var brought []string
	for _, e := range entries {
		name := e.Name()
		if shouldSkipNIC(name) || len(name) >= syscall.IFNAMSIZ {
			continue
		}
		_ = os.WriteFile(filepath.Join(procSysNetDir, "ipv6", "conf", name, "disable_ipv6"), []byte("1\n"), 0o644)
		var ifr ifreqFlags
		copy(ifr.name[:], name)
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocGIFFlags, uintptr(unsafe.Pointer(&ifr))); errno != 0 {
			continue
		}
		if ifr.flags&syscall.IFF_UP != 0 {
			continue
		}
		ifr.flags |= syscall.IFF_UP
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocSIFFlags, uintptr(unsafe.Pointer(&ifr))); errno == 0 {
			brought = append(brought, name)
		}
	}
	return brought
}
