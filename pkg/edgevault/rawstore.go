package edgevault

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	SuperMagic      = "AXNVLT01"
	ExtentMagic     = "AXNEXT01"
	FormatVersion   = uint32(1)
	BlockSize       = int64(4096)
	IndexSlotSize   = int64(4 * 1024 * 1024) // 4 MiB per A/B index slot
	SuperSlotAOff   = int64(0)
	SuperSlotBOff   = int64(4096)
	IndexSlotAOff   = int64(8192)
	IndexSlotBOff   = int64(8192 + IndexSlotSize)
	DataStartOffset = int64(8192 + 2*IndexSlotSize) // 8396800
	MinVaultBytes   = int64(32 * 1024 * 1024)       // 32 MiB
)

var (
	TierControlPlane   = "control-plane"
	TierAuditLedger    = "audit-ledger"
	TierGoldenArtifact = "golden-artifacts"
	TierVMDeltas       = "vm-deltas"
	TierHAWitness      = "ha-witness"

	ErrNotFormatted = errors.New("edge vault partition is not formatted with AXNVLT01")
	ErrCorrupt      = errors.New("edge vault superblock or index checksum mismatch")
	ErrNotFound     = errors.New("edge vault object not found")
)

// EdgeVaultTierPolicy defines per-tier quotas and retention rules for a single node.
type EdgeVaultTierPolicy struct {
	Enabled        bool   `json:"enabled"`
	MaxBytes       uint64 `json:"maxBytes,omitempty"`
	MaxObjects     int    `json:"maxObjects,omitempty"`
	RetentionHours int    `json:"retentionHours,omitempty"`
	AllowAutoPrune bool   `json:"allowAutoPrune"`
}

// EdgeVaultPolicy governs raw block vault usage, QoS, encryption, and per-tier limits.
type EdgeVaultPolicy struct {
	Enabled             bool                           `json:"enabled"`
	DevicePath          string                         `json:"devicePath,omitempty"`
	MaxDiskUsagePercent int                            `json:"maxDiskUsagePercent,omitempty"`
	MaxTotalBytes       uint64                         `json:"maxTotalBytes,omitempty"`
	BackupRateLimitMBps int                            `json:"backupRateLimitMBps,omitempty"`
	MasterRateLimitMBps int                            `json:"masterRateLimitMBps,omitempty"`
	PauseBulkOnMaster   bool                           `json:"pauseBulkOnMaster"`
	RequireEncrypted    bool                           `json:"requireEncrypted"`
	HubVerifyPubKeyHex  string                         `json:"hubVerifyPubKeyHex,omitempty"`
	Tiers               map[string]EdgeVaultTierPolicy `json:"tiers,omitempty"`
}

// EdgeVaultObjectMeta stores metadata and physical extent coordinates for one object.
type EdgeVaultObjectMeta struct {
	ID               string `json:"id"`
	Tier             string `json:"tier"`
	StreamKey        string `json:"streamKey,omitempty"`
	Generation       uint64 `json:"generation"`
	SizeBytes        uint64 `json:"sizeBytes"`
	ExtentOffset     uint64 `json:"extentOffset"`
	ExtentBytes      uint64 `json:"extentBytes"`
	CiphertextSHA256 string `json:"ciphertextSha256"`
	Encryption       string `json:"encryption"`
	NonceHex         string `json:"nonceHex,omitempty"`
	SignatureHex     string `json:"signatureHex,omitempty"`
	ContentType      string `json:"contentType,omitempty"`
	CreatedUnix      int64  `json:"createdUnix"`
	Pinned           bool   `json:"pinned,omitempty"`
}

// EdgeVaultWitnessRecord stores the Tier 5 HA quorum/fencing witness lease.
type EdgeVaultWitnessRecord struct {
	Epoch        uint64 `json:"epoch"`
	Holder       string `json:"holder,omitempty"`
	TermUnix     int64  `json:"termUnix,omitempty"`
	PayloadHash  string `json:"payloadHash,omitempty"`
	SignatureHex string `json:"signatureHex,omitempty"`
	UpdatedUnix  int64  `json:"updatedUnix,omitempty"`
}

// VaultIndexPayload is stored inside the active A/B index slot.
type VaultIndexPayload struct {
	Policy      EdgeVaultPolicy        `json:"policy"`
	Objects     []EdgeVaultObjectMeta  `json:"objects"`
	Witness     EdgeVaultWitnessRecord `json:"witness"`
	UpdatedUnix int64                  `json:"updatedUnix"`
}

// VaultSummary is returned by `myelin vault inspect`.
type VaultSummary struct {
	DeviceBytes      int64             `json:"deviceBytes"`
	FormatVersion    uint32            `json:"formatVersion"`
	SuperGeneration  uint64            `json:"superGeneration"`
	ActiveSlot       string            `json:"activeSlot"`
	ObjectCount      int               `json:"objectCount"`
	UsedBytes        uint64            `json:"usedBytes"`
	TierObjectCounts map[string]int    `json:"tierObjectCounts"`
	TierUsedBytes    map[string]uint64 `json:"tierUsedBytes"`
	WitnessEpoch     uint64            `json:"witnessEpoch"`
	WitnessHolder    string            `json:"witnessHolder,omitempty"`
	UpdatedUnix      int64             `json:"updatedUnix"`
}

// DefaultPolicy returns safe initial defaults for an Edge UKI vault partition.
func DefaultPolicy() EdgeVaultPolicy {
	return EdgeVaultPolicy{
		Enabled:             true,
		MaxDiskUsagePercent: 85,
		BackupRateLimitMBps: 32,
		MasterRateLimitMBps: 4,
		PauseBulkOnMaster:   true,
		RequireEncrypted:    true,
		Tiers: map[string]EdgeVaultTierPolicy{
			TierControlPlane:   {Enabled: true, MaxObjects: 32, RetentionHours: 2160, AllowAutoPrune: true},
			TierAuditLedger:    {Enabled: true, MaxObjects: 256, RetentionHours: 4320, AllowAutoPrune: true},
			TierGoldenArtifact: {Enabled: true, MaxObjects: 16, RetentionHours: 0, AllowAutoPrune: true},
			TierVMDeltas:       {Enabled: true, MaxObjects: 14, RetentionHours: 720, AllowAutoPrune: true},
			TierHAWitness:      {Enabled: true, MaxObjects: 1, AllowAutoPrune: false},
		},
	}
}

func alignUp4096(n int64) int64 {
	if n <= 0 {
		return 0
	}
	rem := n % BlockSize
	if rem == 0 {
		return n
	}
	return n + (BlockSize - rem)
}

func encodeSuperblock(gen uint64, devBytes uint64, idxLen uint64, idxHash [32]byte) []byte {
	buf := make([]byte, BlockSize)
	copy(buf[0:8], SuperMagic)
	binary.BigEndian.PutUint32(buf[8:12], FormatVersion)
	binary.BigEndian.PutUint64(buf[12:20], gen)
	binary.BigEndian.PutUint64(buf[20:28], devBytes)
	binary.BigEndian.PutUint64(buf[28:36], idxLen)
	copy(buf[36:68], idxHash[:])
	sum := sha256.Sum256(buf[0:4064])
	copy(buf[4064:4096], sum[:])
	return buf
}

func parseSuperblock(buf []byte) (gen, devBytes, idxLen uint64, idxHash [32]byte, ok bool) {
	if len(buf) < int(BlockSize) || string(buf[0:8]) != SuperMagic {
		return 0, 0, 0, idxHash, false
	}
	if binary.BigEndian.Uint32(buf[8:12]) != FormatVersion {
		return 0, 0, 0, idxHash, false
	}
	want := sha256.Sum256(buf[0:4064])
	if !equal32(want, buf[4064:4096]) {
		return 0, 0, 0, idxHash, false
	}
	gen = binary.BigEndian.Uint64(buf[12:20])
	devBytes = binary.BigEndian.Uint64(buf[20:28])
	idxLen = binary.BigEndian.Uint64(buf[28:36])
	copy(idxHash[:], buf[36:68])
	if gen == 0 || idxLen == 0 || int64(idxLen) > IndexSlotSize-4 {
		return 0, 0, 0, idxHash, false
	}
	return gen, devBytes, idxLen, idxHash, true
}

func equal32(a [32]byte, b []byte) bool {
	if len(b) != 32 {
		return false
	}
	var diff byte
	for i := 0; i < 32; i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// FormatPartition initializes a raw AXNVLT01 superblock and empty index at offsetBytes.
func FormatPartition(w io.WriterAt, offsetBytes, sizeBytes int64) error {
	if sizeBytes < MinVaultBytes {
		return fmt.Errorf("edge vault partition size %d bytes < minimum %d bytes (32 MiB)", sizeBytes, MinVaultBytes)
	}
	idx := VaultIndexPayload{
		Policy:      DefaultPolicy(),
		Objects:     []EdgeVaultObjectMeta{},
		UpdatedUnix: time.Now().UTC().Unix(),
	}
	raw, err := json.Marshal(&idx)
	if err != nil {
		return err
	}
	if int64(len(raw)) > IndexSlotSize-4 {
		return fmt.Errorf("initial vault index exceeds %d bytes", IndexSlotSize-4)
	}
	slotBuf := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(slotBuf[0:4], uint32(len(raw)))
	copy(slotBuf[4:], raw)
	idxHash := sha256.Sum256(raw)

	zeroSB := make([]byte, BlockSize)
	if _, err := w.WriteAt(zeroSB, offsetBytes+SuperSlotAOff); err != nil {
		return err
	}
	if _, err := w.WriteAt(zeroSB, offsetBytes+SuperSlotBOff); err != nil {
		return err
	}
	if _, err := w.WriteAt(slotBuf, offsetBytes+IndexSlotAOff); err != nil {
		return err
	}
	sb := encodeSuperblock(1, uint64(sizeBytes), uint64(len(raw)), idxHash)
	_, err = w.WriteAt(sb, offsetBytes+SuperSlotAOff)
	return err
}

func loadActiveSlot(r io.ReaderAt, offsetBytes int64) (*VaultIndexPayload, uint64, string, uint64, error) {
	type cand struct {
		slot     string
		sbOff    int64
		idxOff   int64
		gen      uint64
		devBytes uint64
		payload  *VaultIndexPayload
	}
	var best *cand
	for _, s := range []struct {
		name   string
		sbOff  int64
		idxOff int64
	}{
		{"A", SuperSlotAOff, IndexSlotAOff},
		{"B", SuperSlotBOff, IndexSlotBOff},
	} {
		sbBuf := make([]byte, BlockSize)
		if _, err := r.ReadAt(sbBuf, offsetBytes+s.sbOff); err != nil {
			continue
		}
		gen, devBytes, idxLen, wantHash, ok := parseSuperblock(sbBuf)
		if !ok {
			continue
		}
		hdr := make([]byte, 4)
		if _, err := r.ReadAt(hdr, offsetBytes+s.idxOff); err != nil {
			continue
		}
		storedLen := uint64(binary.BigEndian.Uint32(hdr))
		if storedLen != idxLen {
			continue
		}
		raw := make([]byte, idxLen)
		if _, err := r.ReadAt(raw, offsetBytes+s.idxOff+4); err != nil {
			continue
		}
		if sha256.Sum256(raw) != wantHash {
			continue
		}
		var payload VaultIndexPayload
		if err := json.Unmarshal(raw, &payload); err != nil {
			continue
		}
		if best == nil || gen > best.gen {
			best = &cand{slot: s.name, sbOff: s.sbOff, idxOff: s.idxOff, gen: gen, devBytes: devBytes, payload: &payload}
		}
	}
	if best == nil {
		return nil, 0, "", 0, ErrNotFormatted
	}
	return best.payload, best.gen, best.slot, best.devBytes, nil
}

// Inspect reads and validates the active AXNVLT01 superblock and returns summary metadata.
func Inspect(r io.ReaderAt, offsetBytes int64) (*VaultSummary, *VaultIndexPayload, error) {
	idx, gen, slot, devBytes, err := loadActiveSlot(r, offsetBytes)
	if err != nil {
		return nil, nil, err
	}
	tierCounts := make(map[string]int)
	tierBytes := make(map[string]uint64)
	var used uint64
	for _, o := range idx.Objects {
		tierCounts[o.Tier]++
		tierBytes[o.Tier] += o.SizeBytes
		used += o.SizeBytes
	}
	return &VaultSummary{
		DeviceBytes:      int64(devBytes),
		FormatVersion:    FormatVersion,
		SuperGeneration:  gen,
		ActiveSlot:       slot,
		ObjectCount:      len(idx.Objects),
		UsedBytes:        used,
		TierObjectCounts: tierCounts,
		TierUsedBytes:    tierBytes,
		WitnessEpoch:     idx.Witness.Epoch,
		WitnessHolder:    idx.Witness.Holder,
		UpdatedUnix:      idx.UpdatedUnix,
	}, idx, nil
}

// ExportObject reads an object's ciphertext from the raw AXNVLT01 store and verifies its SHA-256.
func ExportObject(r io.ReaderAt, offsetBytes int64, id string) (*EdgeVaultObjectMeta, []byte, error) {
	idx, _, _, _, err := loadActiveSlot(r, offsetBytes)
	if err != nil {
		return nil, nil, err
	}
	var target *EdgeVaultObjectMeta
	for i := range idx.Objects {
		if idx.Objects[i].ID == id {
			cp := idx.Objects[i]
			target = &cp
			break
		}
	}
	if target == nil {
		return nil, nil, ErrNotFound
	}
	extHdr := make([]byte, BlockSize)
	if _, err := r.ReadAt(extHdr, offsetBytes+int64(target.ExtentOffset)); err != nil {
		return nil, nil, err
	}
	if string(extHdr[0:8]) != ExtentMagic {
		return nil, nil, fmt.Errorf("%w: extent header magic mismatch for %s", ErrCorrupt, id)
	}
	storedSize := binary.BigEndian.Uint64(extHdr[8:16])
	if storedSize != target.SizeBytes {
		return nil, nil, fmt.Errorf("%w: extent size mismatch for %s", ErrCorrupt, id)
	}
	data := make([]byte, target.SizeBytes)
	if _, err := r.ReadAt(data, offsetBytes+int64(target.ExtentOffset)+BlockSize); err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(data)
	gotHex := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotHex, target.CiphertextSHA256) || !equal32(sum, extHdr[16:48]) {
		return nil, nil, fmt.Errorf("%w: ciphertext SHA-256 mismatch for %s", ErrCorrupt, id)
	}
	return target, data, nil
}

// LocateVaultPartition returns the byte offset of AXNVLT01 on a raw partition or whole-disk GPT image.
func LocateVaultPartition(path string, explicitOffsetMiB int64) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if explicitOffsetMiB >= 0 {
		return explicitOffsetMiB * 1024 * 1024, nil
	}
	magic := make([]byte, 8)
	if _, err := f.ReadAt(magic, 0); err == nil && string(magic) == SuperMagic {
		return 0, nil
	}
	hdr := make([]byte, 92)
	if _, err := f.ReadAt(hdr, 512); err != nil || string(hdr[0:8]) != "EFI PART" {
		return 0, ErrNotFormatted
	}
	entryLBA := binary.LittleEndian.Uint64(hdr[72:80])
	numEntries := binary.LittleEndian.Uint32(hdr[80:84])
	entrySize := binary.LittleEndian.Uint32(hdr[84:88])
	if numEntries == 0 || entrySize < 128 || entrySize > 512 || numEntries > 512 {
		return 0, ErrNotFormatted
	}
	buf := make([]byte, uint64(numEntries)*uint64(entrySize))
	if _, err := f.ReadAt(buf, int64(entryLBA)*512); err != nil {
		return 0, err
	}
	for i := uint32(0); i < numEntries; i++ {
		ent := buf[i*entrySize : (i+1)*entrySize]
		name := decodeUTF16Name(ent[56:128])
		if strings.EqualFold(name, "AXON_VAULT") || strings.HasSuffix(strings.ToUpper(name), "_VAULT") {
			firstLBA := binary.LittleEndian.Uint64(ent[32:40])
			return int64(firstLBA) * 512, nil
		}
	}
	return 0, fmt.Errorf("no AXON_VAULT partition found in GPT of %s", path)
}

func decodeUTF16Name(raw []byte) string {
	u16 := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		v := binary.LittleEndian.Uint16(raw[i : i+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return strings.TrimSpace(string(utf16.Decode(u16)))
}
