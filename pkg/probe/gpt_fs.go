package probe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf16"
)

const (
	sectorSize          int64 = 512
	gptGUIDEFISystem          = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
	gptGUIDLinuxFS            = "0fc63daf-8483-4772-8e79-3d69d8477de4"
	gptGUIDSwap               = "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f"
	gptGUIDMSBasicData        = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
	gptGUIDFreeBSDZFS         = "516e7cba-6ecf-11d6-8ff8-00022d09712b"
	gptGUIDLinuxZFS           = "6a898cc3-1dd2-11b2-99a6-080020736631"
	gptGUIDBIOSBoot           = "21686148-6449-6e6f-744e-656564454649"
)

type parsedGPTPart struct {
	Number    int
	FirstLBA  uint64
	LastLBA   uint64
	TypeGUID  string
	PartLabel string
}

// InspectDiskSignatures inspects GPT/MBR tables and filesystem superblocks in pure Go.
func InspectDiskSignatures(devPath string, disk *DiskDevice) error {
	f, err := os.Open(devPath)
	if err != nil {
		return err
	}
	defer f.Close()

	parts, hasGPT, err := readGPTPartitions(f)
	if err == nil && hasGPT {
		disk.HasTable = true
		populateGPTPartitions(f, devPath, parts, disk)
		return nil
	}

	if hasLegacyMBR(f) {
		disk.HasTable = true
		if disk.Summary == "" {
			disk.Summary = "MBR partition table"
		}
		return nil
	}

	if fsType, label := detectFilesystemMagic(f, 0, disk.SizeMB*1024*1024); fsType != "" {
		disk.Summary = fsSummary(fsType, label)
		if fsType == "zfs_member" {
			disk.ZfsPool = "detected"
		}
		if label == "MYELIN_LIVE" || label == "MYELIN_SEED" {
			disk.BootMedium = true
			disk.Mounted = true
		}
	}
	return nil
}

func readGPTPartitions(r io.ReaderAt) ([]parsedGPTPart, bool, error) {
	hdr := make([]byte, 92)
	if _, err := r.ReadAt(hdr, sectorSize); err != nil {
		return nil, false, err
	}
	if string(hdr[0:8]) != "EFI PART" {
		return nil, false, nil
	}
	entryLBA := binary.LittleEndian.Uint64(hdr[72:80])
	numEntries := binary.LittleEndian.Uint32(hdr[80:84])
	entrySize := binary.LittleEndian.Uint32(hdr[84:88])
	if numEntries == 0 || entrySize < 128 || entrySize > 512 || numEntries > 512 {
		return nil, true, nil
	}
	buf := make([]byte, uint64(numEntries)*uint64(entrySize))
	if _, err := r.ReadAt(buf, int64(entryLBA)*sectorSize); err != nil {
		return nil, true, err
	}
	var out []parsedGPTPart
	for i := uint32(0); i < numEntries; i++ {
		ent := buf[i*entrySize : (i+1)*entrySize]
		typeGUID := decodeMixedEndianGUID(ent[0:16])
		if typeGUID == "00000000-0000-0000-0000-000000000000" {
			continue
		}
		firstLBA := binary.LittleEndian.Uint64(ent[32:40])
		lastLBA := binary.LittleEndian.Uint64(ent[40:48])
		name := decodeUTF16LE(ent[56:128])
		out = append(out, parsedGPTPart{
			Number:    int(i + 1),
			FirstLBA:  firstLBA,
			LastLBA:   lastLBA,
			TypeGUID:  typeGUID,
			PartLabel: name,
		})
	}
	return out, true, nil
}

func populateGPTPartitions(r io.ReaderAt, devPath string, parts []parsedGPTPart, disk *DiskDevice) {
	hasTrueNASZFS := false
	for _, gp := range parts {
		offsetBytes := int64(gp.FirstLBA) * sectorSize
		sizeBytes := int64(gp.LastLBA-gp.FirstLBA+1) * sectorSize
		fsType, fsLabel := detectFilesystemMagic(r, offsetBytes, sizeBytes)
		ep := ExistingPartition{
			Number:    gp.Number,
			Path:      partitionPath(devPath, gp.Number),
			SizeMB:    sizeBytes / (1024 * 1024),
			PartType:  gp.TypeGUID,
			FSType:    fsType,
			Label:     fsLabel,
			PartLabel: gp.PartLabel,
		}
		if gp.TypeGUID == gptGUIDFreeBSDZFS || gp.TypeGUID == gptGUIDLinuxZFS || fsType == "zfs_member" {
			hasTrueNASZFS = true
			if ep.FSType == "" {
				ep.FSType = "zfs_member"
			}
			disk.ZfsPool = "detected"
		}
		if fsLabel == "MYELIN_LIVE" || fsLabel == "MYELIN_SEED" || gp.PartLabel == "MYELIN_LIVE" || gp.PartLabel == "MYELIN_SEED" {
			disk.BootMedium = true
			disk.Mounted = true
		}
		disk.Partitions = append(disk.Partitions, ep)
	}
	if hasTrueNASZFS {
		disk.Summary = "TrueNAS/ZFS"
	} else if len(disk.Partitions) > 0 && disk.Summary == "" {
		disk.Summary = fmt.Sprintf("GPT (%d partitions)", len(disk.Partitions))
	}
}

func hasLegacyMBR(r io.ReaderAt) bool {
	mbr := make([]byte, sectorSize)
	if _, err := r.ReadAt(mbr, 0); err != nil {
		return false
	}
	if mbr[510] != 0x55 || mbr[511] != 0xAA {
		return false
	}
	for i := 0; i < 4; i++ {
		ent := mbr[446+i*16 : 462+i*16]
		if ent[4] != 0 && ent[4] != 0xEE {
			return true
		}
	}
	return false
}

func detectFilesystemMagic(r io.ReaderAt, offset, size int64) (string, string) {
	if size < 4096 {
		return "", ""
	}
	buf := make([]byte, 4096)
	if _, err := r.ReadAt(buf, offset); err == nil {
		if string(buf[3:11]) == "-FVE-FS-" {
			return "BitLocker", ""
		}
		if string(buf[3:11]) == "NTFS    " {
			return "ntfs", ""
		}
		if string(buf[0:4]) == "XFSB" {
			return "xfs", trimNullASCII(buf[108:120])
		}
		if string(buf[0:6]) == "LUKS\xba\xbe" {
			return "crypto_LUKS", ""
		}
		if string(buf[82:90]) == "FAT32   " {
			return "vfat", strings.TrimSpace(string(buf[71:82]))
		}
		if string(buf[54:62]) == "FAT16   " || string(buf[54:62]) == "FAT12   " {
			return "vfat", strings.TrimSpace(string(buf[43:54]))
		}
		if string(buf[4086:4096]) == "SWAPSPACE2" {
			return "swap", trimNullASCII(buf[1052:1068])
		}
	}
	if size >= 2048 {
		ext := make([]byte, 2048)
		if _, err := r.ReadAt(ext, offset+1024); err == nil {
			if ext[0x38] == 0x53 && ext[0x39] == 0xEF {
				return "ext4", trimNullASCII(ext[0x78:0x88])
			}
		}
	}
	if size >= 36864 {
		iso := make([]byte, 2048)
		if _, err := r.ReadAt(iso, offset+32768); err == nil {
			if string(iso[1:6]) == "CD001" {
				return "iso9660", strings.TrimSpace(string(iso[40:72]))
			}
		}
	}
	if size >= 70000 {
		btrfs := make([]byte, 512)
		if _, err := r.ReadAt(btrfs, offset+65536); err == nil {
			if string(btrfs[0x40:0x48]) == "_BHRfS_M" {
				return "btrfs", trimNullASCII(btrfs[0x12B:0x22B])
			}
		}
	}
	if hasZFSUberblock(r, offset, size) {
		return "zfs_member", ""
	}
	return "", ""
}

func hasZFSUberblock(r io.ReaderAt, offset, size int64) bool {
	if size < 256*1024 {
		return false
	}
	// ZFS uberblock array begins at +128 KiB inside vdev label L0 (and repeats every 1 KiB).
	magic := make([]byte, 8)
	for slot := int64(0); slot < 128; slot++ {
		if _, err := r.ReadAt(magic, offset+128*1024+slot*1024); err != nil {
			break
		}
		if binary.BigEndian.Uint64(magic) == 0x00bab10c || binary.LittleEndian.Uint64(magic) == 0x00bab10c {
			return true
		}
	}
	return false
}

func fsSummary(fsType, label string) string {
	if label != "" {
		return fmt.Sprintf("%s (%s)", fsType, label)
	}
	return fsType
}

func decodeMixedEndianGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		binary.LittleEndian.Uint32(b[0:4]),
		binary.LittleEndian.Uint16(b[4:6]),
		binary.LittleEndian.Uint16(b[6:8]),
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
	)
}

func decodeUTF16LE(b []byte) string {
	var u16 []uint16
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i : i+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return strings.TrimSpace(string(utf16.Decode(u16)))
}

func trimNullASCII(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return strings.TrimSpace(string(b))
}

func partitionPath(disk string, num int) string {
	if len(disk) > 0 && disk[len(disk)-1] >= '0' && disk[len(disk)-1] <= '9' {
		return fmt.Sprintf("%sp%d", disk, num)
	}
	return fmt.Sprintf("%s%d", disk, num)
}
