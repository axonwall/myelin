package apply

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"strings"
	"syscall"
	"unicode/utf16"

	"github.com/axonwall/myelin/pkg/partitioner"
)

const (
	gptSectorSize      int64 = 512
	gptNumEntries            = 128
	gptEntrySize             = 128
	gptHeaderSize            = 92
	blkRRPartIoctl           = 0x125f
	gptEFISystemGUID         = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
	gptLinuxFSGUID           = "0fc63daf-8483-4772-8e79-3d69d8477de4"
	gptBIOSBootGUID          = "21686148-6449-6e6f-744e-656564454649"
	gptSwapGUID              = "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f"
	gptZFSGUID               = "6a898cc3-1dd2-11b2-99a6-080020736631"
)

// GPTResult records the written disk/partition GUIDs for UEFI NVRAM registration.
type GPTResult struct {
	DiskGUID  string
	PartGUIDs map[int]string
}

// WipeDiskSignatures clears MBR/GPT headers and pre-existing ZFS vdev labels (L0..L3)
// so ghost TrueNAS/ZFS pools cannot reappear after repartitioning.
func WipeDiskSignatures(f *os.File, sizeBytes int64) error {
	zeroBuf := make([]byte, 2*1024*1024)
	if err := writeZeroRegion(f, 0, zeroBuf); err != nil {
		return err
	}
	if sizeBytes > int64(len(zeroBuf)) {
		if err := writeZeroRegion(f, sizeBytes-int64(len(zeroBuf)), zeroBuf); err != nil {
			return err
		}
	}
	// Also clear existing GPT partition boundaries if a prior GPT header was present.
	hdr := make([]byte, gptHeaderSize)
	if _, err := f.ReadAt(hdr, gptSectorSize); err == nil && string(hdr[0:8]) == "EFI PART" {
		smallZero := make([]byte, 512*1024)
		entryLBA := binary.LittleEndian.Uint64(hdr[72:80])
		numEnt := binary.LittleEndian.Uint32(hdr[80:84])
		entSz := binary.LittleEndian.Uint32(hdr[84:88])
		if numEnt > 0 && numEnt <= 256 && entSz >= 128 && entSz <= 512 {
			ents := make([]byte, uint64(numEnt)*uint64(entSz))
			if _, err := f.ReadAt(ents, int64(entryLBA)*gptSectorSize); err == nil {
				for i := uint32(0); i < numEnt; i++ {
					e := ents[i*entSz : (i+1)*entSz]
					first := int64(binary.LittleEndian.Uint64(e[32:40])) * gptSectorSize
					last := int64(binary.LittleEndian.Uint64(e[40:48])+1) * gptSectorSize
					if first > 0 && last > first {
						_ = writeZeroRegion(f, first, smallZero)
						if last-int64(len(smallZero)) > first {
							_ = writeZeroRegion(f, last-int64(len(smallZero)), smallZero)
						}
					}
				}
			}
		}
	}
	return nil
}

func writeZeroRegion(f *os.File, offset int64, zero []byte) error {
	for written := 0; written < len(zero); {
		n, err := f.WriteAt(zero[written:], offset+int64(written))
		if err != nil {
			return err
		}
		written += n
	}
	return nil
}

// WriteGPTNative writes a Protective MBR, Primary GPT, and Backup GPT in pure Go.
func WriteGPTNative(f *os.File, diskSpec partitioner.DiskSpec, totalBytes int64) (*GPTResult, error) {
	if err := WipeDiskSignatures(f, totalBytes); err != nil {
		return nil, fmt.Errorf("wipe signatures: %w", err)
	}
	totalLBAs := uint64(totalBytes / gptSectorSize)
	if totalLBAs < 4096 {
		return nil, fmt.Errorf("disk too small for GPT: %d bytes", totalBytes)
	}
	diskGUID := randomGUIDBytes()
	entries := make([]byte, gptNumEntries*gptEntrySize)
	res := &GPTResult{
		DiskGUID:  formatGUID(diskGUID),
		PartGUIDs: make(map[int]string),
	}
	for _, pt := range diskSpec.Partitions {
		idx := pt.Number - 1
		if idx < 0 || idx >= gptNumEntries {
			return nil, fmt.Errorf("invalid GPT partition number %d", pt.Number)
		}
		ent := entries[idx*gptEntrySize : (idx+1)*gptEntrySize]
		typeBytes, err := parseGUIDMixedEndian(resolveTypeGUID(pt.TypeGUID))
		if err != nil {
			return nil, err
		}
		partGUID := randomGUIDBytes()
		res.PartGUIDs[pt.Number] = formatGUID(partGUID)
		copy(ent[0:16], typeBytes)
		copy(ent[16:32], partGUID)
		first := uint64(pt.ResolvedStartSector)
		last := first + uint64(pt.ResolvedSectorCount) - 1
		binary.LittleEndian.PutUint64(ent[32:40], first)
		binary.LittleEndian.PutUint64(ent[40:48], last)
		encodeUTF16LE(ent[56:128], pt.Label)
	}

	entriesCRC := crc32.ChecksumIEEE(entries)
	backupHeaderLBA := totalLBAs - 1
	backupEntriesLBA := backupHeaderLBA - uint64((len(entries)+int(gptSectorSize)-1)/int(gptSectorSize))
	firstUsable := uint64(34)
	lastUsable := backupEntriesLBA - 1

	mbr := buildProtectiveMBR(totalLBAs)
	primaryHdr := buildGPTHeader(1, backupHeaderLBA, firstUsable, lastUsable, diskGUID, 2, entriesCRC)
	backupHdr := buildGPTHeader(backupHeaderLBA, 1, firstUsable, lastUsable, diskGUID, backupEntriesLBA, entriesCRC)

	if _, err := f.WriteAt(mbr, 0); err != nil {
		return nil, err
	}
	if _, err := f.WriteAt(primaryHdr, gptSectorSize); err != nil {
		return nil, err
	}
	if _, err := f.WriteAt(entries, 2*gptSectorSize); err != nil {
		return nil, err
	}
	if _, err := f.WriteAt(entries, int64(backupEntriesLBA)*gptSectorSize); err != nil {
		return nil, err
	}
	if _, err := f.WriteAt(backupHdr, int64(backupHeaderLBA)*gptSectorSize); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	// Best-effort BLKRRPART on real block devices; ignored on regular image files.
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), blkRRPartIoctl, 0)
	return res, nil
}

func buildProtectiveMBR(totalLBAs uint64) []byte {
	mbr := make([]byte, gptSectorSize)
	ent := mbr[446:462]
	ent[4] = 0xEE
	ent[1] = 0x00
	ent[2] = 0x02
	ent[3] = 0x00
	ent[5] = 0xFF
	ent[6] = 0xFF
	ent[7] = 0xFF
	binary.LittleEndian.PutUint32(ent[8:12], 1)
	size := totalLBAs - 1
	if size > 0xFFFFFFFF {
		size = 0xFFFFFFFF
	}
	binary.LittleEndian.PutUint32(ent[12:16], uint32(size))
	mbr[510] = 0x55
	mbr[511] = 0xAA
	return mbr
}

func buildGPTHeader(currentLBA, backupLBA, firstUsable, lastUsable uint64, diskGUID []byte, entriesLBA uint64, entriesCRC uint32) []byte {
	hdr := make([]byte, gptSectorSize)
	copy(hdr[0:8], "EFI PART")
	binary.LittleEndian.PutUint32(hdr[8:12], 0x00010000)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(gptHeaderSize))
	binary.LittleEndian.PutUint64(hdr[24:32], currentLBA)
	binary.LittleEndian.PutUint64(hdr[32:40], backupLBA)
	binary.LittleEndian.PutUint64(hdr[40:48], firstUsable)
	binary.LittleEndian.PutUint64(hdr[48:56], lastUsable)
	copy(hdr[56:72], diskGUID)
	binary.LittleEndian.PutUint64(hdr[72:80], entriesLBA)
	binary.LittleEndian.PutUint32(hdr[80:84], uint32(gptNumEntries))
	binary.LittleEndian.PutUint32(hdr[84:88], uint32(gptEntrySize))
	binary.LittleEndian.PutUint32(hdr[88:92], entriesCRC)
	hdrCRC := crc32.ChecksumIEEE(hdr[:gptHeaderSize])
	binary.LittleEndian.PutUint32(hdr[16:20], hdrCRC)
	return hdr
}

func resolveTypeGUID(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "linux":
		return gptLinuxFSGUID
	case "efi", "esp":
		return gptEFISystemGUID
	case "bios":
		return gptBIOSBootGUID
	case "swap":
		return gptSwapGUID
	case "bf01", "zfs":
		return gptZFSGUID
	default:
		return raw
	}
}

func randomGUIDBytes() []byte {
	b := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, b)
	b[6] = (b[6] & 0x0F) | 0x40
	b[8] = (b[8] & 0x3F) | 0x80
	return b
}

func formatGUID(b []byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		binary.LittleEndian.Uint32(b[0:4]),
		binary.LittleEndian.Uint16(b[4:6]),
		binary.LittleEndian.Uint16(b[6:8]),
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
	)
}

func parseGUIDMixedEndian(s string) ([]byte, error) {
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return nil, fmt.Errorf("invalid GUID %q", s)
	}
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("invalid GUID hex %q: %w", s, err)
	}
	out := make([]byte, 16)
	out[0], out[1], out[2], out[3] = raw[3], raw[2], raw[1], raw[0]
	out[4], out[5] = raw[5], raw[4]
	out[6], out[7] = raw[7], raw[6]
	copy(out[8:16], raw[8:16])
	return out, nil
}

func encodeUTF16LE(dst []byte, s string) {
	u := utf16.Encode([]rune(s))
	for i, ch := range u {
		if (i+1)*2 > len(dst) {
			break
		}
		binary.LittleEndian.PutUint16(dst[i*2:(i+1)*2], ch)
	}
}
