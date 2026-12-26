package probe

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestProbeHostSyntheticSysfsAndTrueNASDisk(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("proc/meminfo", "MemTotal:       8388608 kB\n")
	mustWrite("proc/cpuinfo", "flags\t\t: fpu sse4_2 popcnt cx16 aes sha_ni\n")
	mustWrite("proc/mounts", "/dev/sdb1 /run/live/medium vfat ro 0 0\n")
	mustWrite("proc/swaps", "")
	mustWrite("proc/mdstat", "")
	if err := os.MkdirAll(filepath.Join(root, "sys/firmware/efi"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Synthetic NICs (eth0 carrier up, lo skipped)
	mustWrite("sys/class/net/lo/address", "00:00:00:00:00:00\n")
	mustWrite("sys/class/net/eth0/address", "68:1d:ef:31:f4:21\n")
	mustWrite("sys/class/net/eth0/flags", "0x1003\n")
	mustWrite("sys/class/net/eth0/carrier", "1\n")
	mustWrite("sys/class/net/eth0/speed", "1000\n")
	mustWrite("sys/class/net/eth0/mtu", "1500\n")

	// Synthetic sda disk (TrueNAS FreeBSD-ZFS GPT)
	mustWrite("sys/block/sda/size", "16384\n")
	mustWrite("sys/block/sda/removable", "0\n")
	mustWrite("sys/block/sda/device/model", "KINGSTON SA400\n")
	// Synthetic sdb live USB
	mustWrite("sys/block/sdb/size", "8192\n")
	mustWrite("sys/block/sdb/removable", "1\n")
	// Ignored loop0
	mustWrite("sys/block/loop0/size", "4096\n")

	// Write minimal GPT with FreeBSD-ZFS type GUID on dev/sda
	devDir := filepath.Join(root, "dev")
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sdaImg := make([]byte, 8*1024*1024)
	copy(sdaImg[512:520], "EFI PART")
	binary.LittleEndian.PutUint64(sdaImg[512+72:512+80], 2)
	binary.LittleEndian.PutUint32(sdaImg[512+80:512+84], 4)
	binary.LittleEndian.PutUint32(sdaImg[512+84:512+88], 128)
	// FreeBSD ZFS GUID 516e7cba-6ecf-11d6-8ff8-00022d09712b mixed-endian
	ent := sdaImg[1024:1152]
	zfsGUID := []byte{0xba, 0x7c, 0x6e, 0x51, 0xcf, 0x6e, 0xd6, 0x11, 0x8f, 0xf8, 0x00, 0x02, 0x2d, 0x09, 0x71, 0x2b}
	copy(ent[0:16], zfsGUID)
	binary.LittleEndian.PutUint64(ent[32:40], 2048)
	binary.LittleEndian.PutUint64(ent[40:48], 8192)
	if err := os.WriteFile(filepath.Join(devDir, "sda"), sdaImg, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devDir, "sdb"), make([]byte, 64*1024), 0o644); err != nil {
		t.Fatal(err)
	}

	fix, err := ProbeHost(ProbeOptions{RootDir: root, DevDir: devDir})
	if err != nil {
		t.Fatalf("ProbeHost failed: %v", err)
	}
	if fix.HostRAMMB != 8192 || !fix.UEFI || fix.CPUISALevel != "x86-64-v2" {
		t.Fatalf("unexpected host metadata: %+v", fix)
	}
	if len(fix.NICs) != 1 || fix.NICs[0].Name != "eth0" || !fix.NICs[0].AdminUp || !fix.NICs[0].Carrier || fix.NICs[0].SpeedMbps != 1000 {
		t.Fatalf("unexpected NICs: %+v", fix.NICs)
	}
	if brought := BringUpPhysicalNICs(filepath.Join(root, "sys/class/net"), filepath.Join(root, "proc/sys/net")); len(brought) != 0 {
		t.Fatalf("synthetic BringUpPhysicalNICs must be a no-op, got %v", brought)
	}
	if len(fix.Disks) != 2 {
		t.Fatalf("expected 2 disks (sda, sdb), got %d: %+v", len(fix.Disks), fix.Disks)
	}
	sda, ok := fix.FindDisk(filepath.Join(devDir, "sda"))
	if !ok || sda.Summary != "TrueNAS/ZFS" || sda.ZfsPool != "detected" || sda.Model != "KINGSTON SA400" {
		t.Fatalf("expected TrueNAS/ZFS detection on sda, got %+v", sda)
	}
}
