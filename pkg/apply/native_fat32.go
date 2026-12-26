package apply

import (
	"encoding/binary"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"unicode/utf16"
)

const (
	fatSectorSize   uint32 = 512
	fatReservedSecs uint32 = 32
	fatNumFATs      uint32 = 2
	fatEOC          uint32 = 0x0FFFFFFF
)

// FAT32File represents a file to place inside a FAT32 filesystem image/partition.
type FAT32File struct {
	Path string // e.g. "EFI/BOOT/BOOTX64.EFI"
	Data []byte
}

type fatDirNode struct {
	name     string
	short    [11]byte
	cluster  uint32
	parent   *fatDirNode
	children []*fatDirNode
	fileData []byte
	isDir    bool
}

// FormatAndPopulateFAT32 writes a valid FAT32 filesystem directly at offsetBytes
// inside out (a regular image file or raw block device/partition) with zero shell/mount calls.
func FormatAndPopulateFAT32(out *os.File, offsetBytes, sizeBytes int64, volumeLabel string, files []FAT32File) error {
	totalSecs := uint32(sizeBytes / int64(fatSectorSize))
	if totalSecs < 65536/512*16 {
		return fmt.Errorf("FAT32 volume too small: %d bytes", sizeBytes)
	}
	spc := chooseSectorsPerCluster(totalSecs)
	clusterBytes := int(spc * fatSectorSize)
	fatSecs := computeFATSize(totalSecs, spc)
	dataStartSec := fatReservedSecs + fatNumFATs*fatSecs
	dataSecs := totalSecs - dataStartSec
	totalClusters := dataSecs / spc
	if totalClusters < 65525 {
		// Shrink spc down to 1 if volume is ~32-64 MiB so cluster count >= 65525 (strict FAT32).
		for spc > 1 && totalClusters < 65525 {
			spc /= 2
			clusterBytes = int(spc * fatSectorSize)
			fatSecs = computeFATSize(totalSecs, spc)
			dataStartSec = fatReservedSecs + fatNumFATs*fatSecs
			dataSecs = totalSecs - dataStartSec
			totalClusters = dataSecs / spc
		}
	}

	root := &fatDirNode{name: "", cluster: 2, isDir: true}
	fat := []uint32{0x0FFFFFF8, 0x0FFFFFFF, fatEOC} // clusters 0, 1, 2 (root)
	nextCluster := func() uint32 {
		c := uint32(len(fat))
		fat = append(fat, fatEOC)
		return c
	}

	// Build directory tree in deterministic sorted order.
	sorted := append([]FAT32File(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	for _, f := range sorted {
		clean := strings.Trim(path.Clean("/"+f.Path), "/")
		if clean == "" {
			continue
		}
		parts := strings.Split(clean, "/")
		cur := root
		for _, dirName := range parts[:len(parts)-1] {
			cur = ensureDirChild(cur, dirName, nextCluster)
		}
		base := parts[len(parts)-1]
		var startC uint32
		if len(f.Data) > 0 {
			startC = uint32(len(fat))
			nClust := (len(f.Data) + clusterBytes - 1) / clusterBytes
			for i := 0; i < nClust; i++ {
				if i+1 < nClust {
					fat = append(fat, uint32(len(fat)+1))
				} else {
					fat = append(fat, fatEOC)
				}
			}
		}
		cur.children = append(cur.children, &fatDirNode{
			name:     base,
			short:    makeUniqueShortName(cur, base, false),
			cluster:  startC,
			parent:   cur,
			fileData: f.Data,
			isDir:    false,
		})
	}

	label11 := formatVolumeLabel(volumeLabel)
	// Serialize directory entry clusters (grow FAT dynamically if a dir exceeds 1 cluster).
	dirPayloads := make(map[uint32][]byte)
	var serializeDir func(d *fatDirNode)
	serializeDir = func(d *fatDirNode) {
		raw := buildDirectoryEntries(d, label11)
		nClust := (len(raw) + clusterBytes - 1) / clusterBytes
		if nClust < 1 {
			nClust = 1
		}
		if nClust > 1 {
			curC := d.cluster
			for i := 1; i < nClust; i++ {
				nc := nextCluster()
				fat[curC] = nc
				curC = nc
			}
		}
		dirPayloads[d.cluster] = raw
		for _, ch := range d.children {
			if ch.isDir {
				serializeDir(ch)
			}
		}
	}
	serializeDir(root)

	if uint32(len(fat)) > totalClusters+2 {
		return fmt.Errorf("FAT32 volume overflow: need %d clusters, have %d", len(fat), totalClusters+2)
	}

	// Write BPB, backup BPB, FSInfo, FAT1, FAT2.
	bpb := buildFAT32BPB(totalSecs, spc, fatSecs, label11)
	fsinfo := buildFAT32FSInfo(totalClusters-uint32(len(fat)-2), uint32(len(fat)))
	if _, err := out.WriteAt(bpb, offsetBytes); err != nil {
		return err
	}
	if _, err := out.WriteAt(fsinfo, offsetBytes+int64(fatSectorSize)); err != nil {
		return err
	}
	if _, err := out.WriteAt(bpb, offsetBytes+6*int64(fatSectorSize)); err != nil {
		return err
	}
	if _, err := out.WriteAt(fsinfo, offsetBytes+7*int64(fatSectorSize)); err != nil {
		return err
	}

	fatBuf := make([]byte, len(fat)*4)
	for i, v := range fat {
		binary.LittleEndian.PutUint32(fatBuf[i*4:], v)
	}
	fat1Off := offsetBytes + int64(fatReservedSecs)*int64(fatSectorSize)
	fat2Off := fat1Off + int64(fatSecs)*int64(fatSectorSize)
	// Clear FAT region headers first so stale entries never linger.
	if err := writeZeroRegion(out, fat1Off, make([]byte, minInt(len(fatBuf)+4096, int(fatSecs*fatSectorSize)))); err != nil {
		return err
	}
	if err := writeZeroRegion(out, fat2Off, make([]byte, minInt(len(fatBuf)+4096, int(fatSecs*fatSectorSize)))); err != nil {
		return err
	}
	if _, err := out.WriteAt(fatBuf, fat1Off); err != nil {
		return err
	}
	if _, err := out.WriteAt(fatBuf, fat2Off); err != nil {
		return err
	}

	// Write all directory clusters and file data clusters.
	dataOff := offsetBytes + int64(dataStartSec)*int64(fatSectorSize)
	writeChain := func(start uint32, data []byte) error {
		pos := 0
		for c := start; c >= 2 && c < fatEOC-7; {
			clustOff := dataOff + int64(c-2)*int64(clusterBytes)
			buf := make([]byte, clusterBytes)
			if pos < len(data) {
				copy(buf, data[pos:])
				pos += clusterBytes
			}
			if _, err := out.WriteAt(buf, clustOff); err != nil {
				return err
			}
			next := fat[c]
			if next >= 0x0FFFFFF8 || next == 0 {
				break
			}
			c = next
		}
		return nil
	}
	for startC, raw := range dirPayloads {
		if err := writeChain(startC, raw); err != nil {
			return err
		}
	}
	var writeFiles func(d *fatDirNode) error
	writeFiles = func(d *fatDirNode) error {
		for _, ch := range d.children {
			if ch.isDir {
				if err := writeFiles(ch); err != nil {
					return err
				}
			} else if len(ch.fileData) > 0 {
				if err := writeChain(ch.cluster, ch.fileData); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return writeFiles(root)
}

func chooseSectorsPerCluster(totalSecs uint32) uint32 {
	switch {
	case totalSecs >= 1024*1024:
		return 8
	case totalSecs >= 262144:
		return 4
	default:
		return 1
	}
}

func computeFATSize(totalSecs, spc uint32) uint32 {
	tmp1 := totalSecs - fatReservedSecs
	tmp2 := (256*spc + fatNumFATs) / 2
	return (tmp1 + tmp2 - 1) / tmp2
}

func ensureDirChild(parent *fatDirNode, name string, alloc func() uint32) *fatDirNode {
	for _, ch := range parent.children {
		if ch.isDir && strings.EqualFold(ch.name, name) {
			return ch
		}
	}
	d := &fatDirNode{
		name:    name,
		short:   makeUniqueShortName(parent, name, true),
		cluster: alloc(),
		parent:  parent,
		isDir:   true,
	}
	parent.children = append(parent.children, d)
	return d
}

func buildFAT32BPB(totalSecs, spc, fatSecs uint32, label [11]byte) []byte {
	bpb := make([]byte, fatSectorSize)
	bpb[0], bpb[1], bpb[2] = 0xEB, 0x58, 0x90
	copy(bpb[3:11], "MYELIN  ")
	binary.LittleEndian.PutUint16(bpb[11:13], uint16(fatSectorSize))
	bpb[13] = byte(spc)
	binary.LittleEndian.PutUint16(bpb[14:16], uint16(fatReservedSecs))
	bpb[16] = byte(fatNumFATs)
	bpb[21] = 0xF8
	binary.LittleEndian.PutUint32(bpb[32:36], totalSecs)
	binary.LittleEndian.PutUint32(bpb[36:40], fatSecs)
	binary.LittleEndian.PutUint32(bpb[44:48], 2) // Root cluster
	binary.LittleEndian.PutUint16(bpb[48:50], 1) // FSInfo sector
	binary.LittleEndian.PutUint16(bpb[50:52], 6) // Backup boot sector
	bpb[64] = 0x80
	bpb[66] = 0x29
	binary.LittleEndian.PutUint32(bpb[67:71], 0x41584F4E) // "AXON" serial
	copy(bpb[71:82], label[:])
	copy(bpb[82:90], "FAT32   ")
	bpb[510], bpb[511] = 0x55, 0xAA
	return bpb
}

func buildFAT32FSInfo(freeClusters, nextFree uint32) []byte {
	fs := make([]byte, fatSectorSize)
	binary.LittleEndian.PutUint32(fs[0:4], 0x41615252)
	binary.LittleEndian.PutUint32(fs[484:488], 0x61417272)
	binary.LittleEndian.PutUint32(fs[488:492], freeClusters)
	binary.LittleEndian.PutUint32(fs[492:496], nextFree)
	binary.LittleEndian.PutUint32(fs[508:512], 0xAA550000)
	return fs
}

func buildDirectoryEntries(d *fatDirNode, label [11]byte) []byte {
	var out []byte
	if d.parent == nil {
		vol := make([]byte, 32)
		copy(vol[0:11], label[:])
		vol[11] = 0x08 // ATTR_VOLUME_ID
		out = append(out, vol...)
	} else {
		dot := make([]byte, 32)
		copy(dot[0:11], ".          ")
		dot[11] = 0x10
		setEntryCluster(dot, d.cluster)
		dotdot := make([]byte, 32)
		copy(dotdot[0:11], "..         ")
		dotdot[11] = 0x10
		pClust := d.parent.cluster
		if d.parent.parent == nil {
			pClust = 0
		}
		setEntryCluster(dotdot, pClust)
		out = append(out, dot...)
		out = append(out, dotdot...)
	}
	for _, ch := range d.children {
		chk := lfnChecksum(ch.short)
		out = append(out, buildLFNEntries(ch.name, chk)...)
		ent := make([]byte, 32)
		copy(ent[0:11], ch.short[:])
		if ch.isDir {
			ent[11] = 0x10
			setEntryCluster(ent, ch.cluster)
		} else {
			ent[11] = 0x20
			setEntryCluster(ent, ch.cluster)
			binary.LittleEndian.PutUint32(ent[28:32], uint32(len(ch.fileData)))
		}
		out = append(out, ent...)
	}
	return out
}

func buildLFNEntries(name string, checksum byte) []byte {
	u := utf16.Encode([]rune(name))
	nEnt := (len(u) + 12) / 13
	var out []byte
	for seq := nEnt; seq >= 1; seq-- {
		ent := make([]byte, 32)
		ent[0] = byte(seq)
		if seq == nEnt {
			ent[0] |= 0x40
		}
		ent[11] = 0x0F
		ent[13] = checksum
		start := (seq - 1) * 13
		for i := 0; i < 13; i++ {
			var ch uint16
			if start+i < len(u) {
				ch = u[start+i]
			} else if start+i == len(u) {
				ch = 0x0000
			} else {
				ch = 0xFFFF
			}
			putLFNChar(ent, i, ch)
		}
		out = append(out, ent...)
	}
	return out
}

func putLFNChar(ent []byte, idx int, ch uint16) {
	switch {
	case idx < 5:
		binary.LittleEndian.PutUint16(ent[1+idx*2:], ch)
	case idx < 11:
		binary.LittleEndian.PutUint16(ent[14+(idx-5)*2:], ch)
	default:
		binary.LittleEndian.PutUint16(ent[28+(idx-11)*2:], ch)
	}
}

func setEntryCluster(ent []byte, cluster uint32) {
	binary.LittleEndian.PutUint16(ent[20:22], uint16(cluster>>16))
	binary.LittleEndian.PutUint16(ent[26:28], uint16(cluster&0xFFFF))
}

func lfnChecksum(short [11]byte) byte {
	var sum byte
	for _, b := range short {
		sum = ((sum & 1) << 7) + (sum >> 1) + b
	}
	return sum
}

func makeUniqueShortName(parent *fatDirNode, name string, isDir bool) [11]byte {
	var res [11]byte
	for i := range res {
		res[i] = ' '
	}
	base, ext := name, ""
	if !isDir {
		if dot := strings.LastIndexByte(name, '.'); dot > 0 {
			base, ext = name[:dot], name[dot+1:]
		}
	}
	cleanBase := sanitize83(base)
	cleanExt := sanitize83(ext)
	if len(cleanBase) > 8 {
		cleanBase = cleanBase[:6] + "~1"
	}
	if len(cleanExt) > 3 {
		cleanExt = cleanExt[:3]
	}
	copy(res[0:8], cleanBase)
	copy(res[8:11], cleanExt)
	// Deduplicate if collision inside same directory.
	for n := 2; n < 99; n++ {
		coll := false
		for _, ch := range parent.children {
			if ch.short == res {
				coll = true
				break
			}
		}
		if !coll {
			break
		}
		suffix := fmt.Sprintf("~%d", n)
		prefixLen := 8 - len(suffix)
		if prefixLen > len(cleanBase) {
			prefixLen = len(cleanBase)
		}
		copy(res[0:8], "        ")
		copy(res[0:prefixLen], cleanBase[:prefixLen])
		copy(res[prefixLen:8], suffix)
	}
	return res
}

func sanitize83(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "FILE"
	}
	return b.String()
}

func formatVolumeLabel(lbl string) [11]byte {
	var out [11]byte
	for i := range out {
		out[i] = ' '
	}
	copy(out[:], sanitize83(strings.ToUpper(strings.TrimSpace(lbl))))
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
