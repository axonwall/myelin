package edgevault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// HKDFSHA256 derives a 32-byte key using RFC 5869 HKDF with SHA-256 (stdlib only).
func HKDFSHA256(ikm, salt, info []byte) ([]byte, error) {
	if len(ikm) == 0 {
		return nil, fmt.Errorf("empty master key")
	}
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	extract := hmac.New(sha256.New, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)

	expand := hmac.New(sha256.New, prk)
	expand.Write(info)
	expand.Write([]byte{1})
	return expand.Sum(nil), nil
}

// BuildAAD constructs the canonical AES-256-GCM Additional Authenticated Data.
func BuildAAD(meta EdgeVaultObjectMeta) []byte {
	return []byte(fmt.Sprintf("axonwall-edge-vault-v1|%s|%s|%s|%s",
		meta.Tier, meta.ID, meta.StreamKey, strconv.FormatUint(meta.Generation, 10)))
}

// DecryptAES256GCM decrypts a Hub-encrypted Edge Vault object using the Hub master key.
func DecryptAES256GCM(masterKey []byte, meta EdgeVaultObjectMeta, ciphertext []byte) ([]byte, error) {
	if strings.EqualFold(meta.Encryption, "none+sha256") {
		return ciphertext, nil
	}
	if !strings.EqualFold(meta.Encryption, "aes-256-gcm") {
		return nil, fmt.Errorf("unsupported encryption scheme %q", meta.Encryption)
	}
	nonce, err := hex.DecodeString(strings.TrimSpace(meta.NonceHex))
	if err != nil || len(nonce) != 12 {
		return nil, fmt.Errorf("invalid 12-byte hex nonce for %s", meta.ID)
	}
	subkey, err := HKDFSHA256(masterKey, nonce, []byte("axonwall-edge-vault-key-v1|"+meta.ID))
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, BuildAAD(meta))
	if err != nil {
		return nil, fmt.Errorf("decrypt %s failed (wrong key or tampered ciphertext): %w", meta.ID, err)
	}
	return plain, nil
}

// EncryptAES256GCM encrypts a payload using the exact same contract as the EluvixOS Hub.
func EncryptAES256GCM(masterKey, nonce []byte, meta EdgeVaultObjectMeta, plaintext []byte) ([]byte, error) {
	if len(nonce) != 12 {
		return nil, fmt.Errorf("nonce must be 12 bytes")
	}
	subkey, err := HKDFSHA256(masterKey, nonce, []byte("axonwall-edge-vault-key-v1|"+meta.ID))
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, BuildAAD(meta)), nil
}
