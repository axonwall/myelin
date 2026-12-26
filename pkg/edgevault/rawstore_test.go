package edgevault

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFormatInspectExportAndDecrypt(t *testing.T) {
	imgPath := filepath.Join(t.TempDir(), "vault.raw")
	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const imgSize = int64(64 * 1024 * 1024)
	if err := f.Truncate(imgSize); err != nil {
		t.Fatal(err)
	}
	if err := FormatPartition(f, 0, imgSize); err != nil {
		t.Fatalf("FormatPartition failed: %v", err)
	}

	sum, idx, err := Inspect(f, 0)
	if err != nil {
		t.Fatalf("Inspect failed: %v", err)
	}
	if sum.SuperGeneration != 1 || sum.ActiveSlot != "A" || sum.ObjectCount != 0 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	// Write one encrypted object manually into Slot B (gen=2) and verify Export + Decrypt.
	masterKey := bytes.Repeat([]byte{0x42}, 32)
	nonce := bytes.Repeat([]byte{0x11}, 12)
	plain := []byte("secret control-plane snapshot payload")
	meta := EdgeVaultObjectMeta{
		ID:          "cp-001",
		Tier:        TierControlPlane,
		StreamKey:   "eluvixos-hub",
		Generation:  1,
		Encryption:  "aes-256-gcm",
		NonceHex:    hex.EncodeToString(nonce),
		CreatedUnix: time.Now().UTC().Unix(),
	}
	ct, err := EncryptAES256GCM(masterKey, nonce, meta, plain)
	if err != nil {
		t.Fatal(err)
	}
	ctSum := sha256.Sum256(ct)
	const wantVectorSHA = "4e7c31722a09c9c7598193250d5ed1204a61d61332e782dc1c9363171ebcd74a"
	if got := hex.EncodeToString(ctSum[:]); got != wantVectorSHA {
		t.Fatalf("cross-language HKDF+AES-256-GCM vector mismatch: got %s want %s", got, wantVectorSHA)
	}
	meta.SizeBytes = uint64(len(ct))
	meta.ExtentOffset = uint64(DataStartOffset)
	meta.ExtentBytes = uint64(BlockSize + alignUp4096(int64(len(ct))))
	meta.CiphertextSHA256 = hex.EncodeToString(ctSum[:])

	extHdr := make([]byte, BlockSize)
	copy(extHdr[0:8], ExtentMagic)
	binary.BigEndian.PutUint64(extHdr[8:16], meta.SizeBytes)
	copy(extHdr[16:48], ctSum[:])
	if _, err := f.WriteAt(extHdr, int64(meta.ExtentOffset)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(ct, int64(meta.ExtentOffset)+BlockSize); err != nil {
		t.Fatal(err)
	}
	idx.Objects = append(idx.Objects, meta)
	rawIdx, _ := json.Marshal(idx)
	slotBuf := make([]byte, 4+len(rawIdx))
	binary.BigEndian.PutUint32(slotBuf[0:4], uint32(len(rawIdx)))
	copy(slotBuf[4:], rawIdx)
	if _, err := f.WriteAt(slotBuf, IndexSlotBOff); err != nil {
		t.Fatal(err)
	}
	sb := encodeSuperblock(2, uint64(imgSize), uint64(len(rawIdx)), sha256.Sum256(rawIdx))
	if _, err := f.WriteAt(sb, SuperSlotBOff); err != nil {
		t.Fatal(err)
	}

	gotMeta, gotCT, err := ExportObject(f, 0, "cp-001")
	if err != nil {
		t.Fatalf("ExportObject failed: %v", err)
	}
	gotPlain, err := DecryptAES256GCM(masterKey, *gotMeta, gotCT)
	if err != nil {
		t.Fatalf("DecryptAES256GCM failed: %v", err)
	}
	if !bytes.Equal(gotPlain, plain) {
		t.Fatalf("plaintext mismatch: got %q want %q", gotPlain, plain)
	}
}
