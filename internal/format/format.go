package format

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
)

// MagicV1 is the legacy unsigned 5-byte file header.
const MagicV1 = "CDMN\x01"

// Magic is the v2 5-byte file header with per-frame Ed25519 digital signatures.
// Admins possess only the AES-256 decryption key + Ed25519 PUBLIC verify key,
// so even an admin cannot modify or re-sign any .cdmn frame.
const Magic = "CDMN\x02"

// NonceSize is the AES-GCM standard 12-byte nonce length.
const NonceSize = 12

// TagSize is the AES-GCM authentication tag length.
const TagSize = 16

// SignatureSize is the Ed25519 signature length appended to every v2 frame.
const SignatureSize = ed25519.SignatureSize // 64 bytes

// MaxFrameLen prevents corrupted length prefixes from allocating excessive memory.
const MaxFrameLen = 32 * 1024 * 1024 // 32 MiB

// MaxClipboardBytes caps stored clipboard text per event.
const MaxClipboardBytes = 65536

// Record types stored inside the encrypted .cdmn stream.
const (
	TypeHeader         = "HEADER"
	TypeScreenshot     = "SCREENSHOT"
	TypeClipboard      = "CLIPBOARD"
	TypeMetadata       = "METADATA"
	TypeSessionResumed = "SESSION_RESUMED"
	TypeTamperAlert    = "TAMPER_ALERT"
	TypeSessionEnd     = "SESSION_END"
)

// GenesisHash is used as PrevHash for the very first record (Seq == 0).
const GenesisHash = "GENESIS"

// DefaultTargetDurationSec is 140 minutes (8400 seconds).
const DefaultTargetDurationSec = 8400

// Injected at build time ONLY into participant binaries via -ldflags:
//   - secretKeyHex:   64-hex AES-256 encryption key
//   - signPrivKeyHex: 128-hex Ed25519 PRIVATE signing key
//
// Neither value is injected into codemon-admin.exe.
var (
	secretKeyHex   = ""
	signPrivKeyHex = ""
)

var (
	runtimeKeyMu     sync.RWMutex
	runtimeKey       []byte
	runtimeVerifyPub ed25519.PublicKey
)

// SetRuntimeKey sets the runtime decryption (and optional Ed25519 verification) key.
// Accepted formats:
//   - ""                                        -> clears runtime override
//   - "<64-hex AES-256>:<64-hex Ed25519 pub>"   -> view-only admin key (preferred, tamper-proof)
//   - "<64-hex AES-256>"                        -> legacy AES-only key (v1 verification only)
func SetRuntimeKey(input string) error {
	input = strings.TrimSpace(input)
	runtimeKeyMu.Lock()
	defer runtimeKeyMu.Unlock()
	if input == "" {
		clearBytes(runtimeKey)
		clearBytes(runtimeVerifyPub)
		runtimeKey = nil
		runtimeVerifyPub = nil
		return nil
	}

	var aesHex, pubHex string
	if strings.Contains(input, ":") {
		parts := strings.Split(input, ":")
		if len(parts) != 2 {
			return errors.New("contest key must be '<64-hex AES-256>:<64-hex Ed25519 public key>'")
		}
		aesHex = strings.TrimSpace(parts[0])
		pubHex = strings.TrimSpace(parts[1])
	} else {
		aesHex = input
	}

	aesBytes, err := hex.DecodeString(aesHex)
	if err != nil {
		return fmt.Errorf("contest AES key must be valid hex: %w", err)
	}
	if len(aesBytes) != 32 {
		return fmt.Errorf("contest AES key must be 64 hex characters (32 bytes), got %d bytes", len(aesBytes))
	}

	var pubBytes ed25519.PublicKey
	if pubHex != "" {
		pb, err := hex.DecodeString(pubHex)
		if err != nil {
			return fmt.Errorf("Ed25519 verify key must be valid hex: %w", err)
		}
		if len(pb) != ed25519.PublicKeySize {
			return fmt.Errorf("Ed25519 verify key must be 64 hex characters (32 bytes), got %d bytes", len(pb))
		}
		pubBytes = ed25519.PublicKey(pb)
	}

	clearBytes(runtimeKey)
	clearBytes(runtimeVerifyPub)
	runtimeKey = aesBytes
	runtimeVerifyPub = pubBytes
	return nil
}

// ClearRuntimeKey overwrites all in-memory runtime key bytes with zeroes and drops references.
func ClearRuntimeKey() {
	runtimeKeyMu.Lock()
	defer runtimeKeyMu.Unlock()
	clearBytes(runtimeKey)
	clearBytes(runtimeVerifyPub)
	runtimeKey = nil
	runtimeVerifyPub = nil
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// HasEmbeddedKey reports whether a contest AES key was injected at compile time.
func HasEmbeddedKey() bool {
	return secretKeyHex != ""
}

// HasRuntimeVerifyKey reports whether an Ed25519 verification public key was explicitly
// supplied at runtime (enforces anti-downgrade check rejecting unsigned v1 files).
func HasRuntimeVerifyKey() bool {
	runtimeKeyMu.RLock()
	defer runtimeKeyMu.RUnlock()
	return len(runtimeVerifyPub) == ed25519.PublicKeySize
}

// ErrBadMagic indicates the file does not start with a recognized .cdmn magic header.
var ErrBadMagic = errors.New("invalid .cdmn magic header")

// ErrBadChain indicates a hash-chain or sequence continuity break.
var ErrBadChain = errors.New("hash chain or sequence integrity violation")

// ErrDecrypt indicates AES-GCM authentication failed (wrong key or tampered frame).
var ErrDecrypt = errors.New("frame decryption/authentication failed")

// ErrBadSignature indicates the Ed25519 digital signature did not match the frame contents.
var ErrBadSignature = errors.New("Ed25519 digital signature verification failed")

// DisplayMeta describes one connected monitor.
type DisplayMeta struct {
	Index  int `json:"index"`
	X      int `json:"x"`
	Y      int `json:"y"`
	Width  int `json:"width"`
	Height int `json:"height"`
}

// Record is the JSON payload stored inside each encrypted, hash-chained, signed frame.
type Record struct {
	Seq       uint64 `json:"seq"`
	Type      string `json:"type"`
	WallUTCMs int64  `json:"wall_utc_ms"`
	MonoMs    int64  `json:"mono_ms"`
	PrevHash  string `json:"prev_hash"`

	// Header fields (TypeHeader)
	SessionID         string        `json:"session_id,omitempty"`
	Name              string        `json:"name,omitempty"`
	RollNumber        string        `json:"roll_number,omitempty"`
	CFHandle          string        `json:"cf_handle,omitempty"`
	TargetDurationSec int64         `json:"target_duration_sec,omitempty"`
	OS                string        `json:"os,omitempty"`
	Arch              string        `json:"arch,omitempty"`
	Hostname          string        `json:"hostname,omitempty"`
	InitialDisplays   []DisplayMeta `json:"initial_displays,omitempty"`

	// Screenshot fields (TypeScreenshot)
	JPEGBytes    []byte `json:"jpeg_bytes,omitempty"`
	Unchanged    bool   `json:"unchanged,omitempty"`
	Blank        bool   `json:"blank,omitempty"`
	Width        int    `json:"width,omitempty"`
	Height       int    `json:"height,omitempty"`
	DisplayCount int    `json:"display_count,omitempty"`

	// Metadata fields (TypeMetadata, optionally attached to other events)
	ActiveWindow  string        `json:"active_window,omitempty"`
	ActiveProcess string        `json:"active_process,omitempty"`
	Processes     []string      `json:"processes,omitempty"`
	Displays      []DisplayMeta `json:"displays,omitempty"`

	// Clipboard fields (TypeClipboard)
	ClipboardLen   int    `json:"clipboard_len,omitempty"`
	ClipboardLines int    `json:"clipboard_lines,omitempty"`
	ClipboardHash  string `json:"clipboard_hash,omitempty"`
	ClipboardText  string `json:"clipboard_text,omitempty"`

	// Resume fields (TypeSessionResumed)
	DowntimeSec    float64 `json:"downtime_sec,omitempty"`
	TruncatedBytes int64   `json:"truncated_bytes,omitempty"`

	// Tamper alert fields (TypeTamperAlert)
	AlertReason string `json:"alert_reason,omitempty"`

	// Session end fields (TypeSessionEnd)
	TotalFrames uint64 `json:"total_frames,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// KeyBytes returns the 32-byte AES-256 key.
// Priority: runtime override (SetRuntimeKey) -> compile-time embedded key -> dev key.
func KeyBytes() ([]byte, error) {
	runtimeKeyMu.RLock()
	if len(runtimeKey) == 32 {
		cp := make([]byte, 32)
		copy(cp, runtimeKey)
		runtimeKeyMu.RUnlock()
		return cp, nil
	}
	runtimeKeyMu.RUnlock()

	if secretKeyHex == "" {
		sum := sha256.Sum256([]byte("codemon-monitor-dev-key-do-not-use-in-prod"))
		return sum[:], nil
	}
	b, err := hex.DecodeString(strings.TrimSpace(secretKeyHex))
	if err != nil {
		return nil, fmt.Errorf("invalid embedded key hex: %w", err)
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("embedded key must be 32 bytes, got %d", len(b))
	}
	return b, nil
}

// SigningKey returns the Ed25519 private signing key used ONLY by the participant recorder.
// When neither secretKeyHex nor signPrivKeyHex is embedded (e.g., during go test), a
// deterministic dev keypair is derived. Admin binaries compiled without signPrivKeyHex
// cannot sign new frames.
func SigningKey() (ed25519.PrivateKey, error) {
	if signPrivKeyHex == "" {
		if secretKeyHex == "" {
			seed := sha256.Sum256([]byte("codemon-monitor-dev-ed25519-seed-do-not-use-in-prod"))
			return ed25519.NewKeyFromSeed(seed[:]), nil
		}
		return nil, errors.New("Ed25519 signing key is not embedded in this binary")
	}
	b, err := hex.DecodeString(strings.TrimSpace(signPrivKeyHex))
	if err != nil {
		return nil, fmt.Errorf("invalid embedded Ed25519 signing key hex: %w", err)
	}
	if len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("embedded Ed25519 signing key must be 64 bytes, got %d", len(b))
	}
	return ed25519.PrivateKey(b), nil
}

// VerifyPublicKey returns the Ed25519 public key used to verify signed CDMN\x02 frames.
// Priority: runtime override (from admin .contest-key) -> embedded signing key's public half -> dev public key.
func VerifyPublicKey() (ed25519.PublicKey, bool) {
	runtimeKeyMu.RLock()
	if len(runtimeVerifyPub) == ed25519.PublicKeySize {
		cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(cp, runtimeVerifyPub)
		runtimeKeyMu.RUnlock()
		return cp, true
	}
	runtimeKeyMu.RUnlock()

	if priv, err := SigningKey(); err == nil {
		if pub, ok := priv.Public().(ed25519.PublicKey); ok {
			return pub, true
		}
	}
	return nil, false
}

// IsDevKey reports whether the binary was compiled without an injected contest key.
func IsDevKey() bool {
	return secretKeyHex == ""
}

func newAEAD() (cipher.AEAD, error) {
	key, err := KeyBytes()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// RawFrameHash computes the SHA-256 hex digest of an entire raw wire frame
// (including length prefix, nonce, ciphertext, GCM tag, and v2 Ed25519 signature).
func RawFrameHash(rawFrame []byte) string {
	sum := sha256.Sum256(rawFrame)
	return hex.EncodeToString(sum[:])
}

// encodeFrameV2 serializes, encrypts, and Ed25519-signs a Record into wire format:
// [4B uint32 payload_len][12B nonce][AES-256-GCM ciphertext + 16B tag][64B Ed25519 sig]
// The Ed25519 signature covers [4B payload_len][12B nonce][ciphertext + tag].
func encodeFrameV2(aead cipher.AEAD, signKey ed25519.PrivateKey, rec Record) ([]byte, error) {
	plaintext, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("marshal record: %w", err)
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	sealed := aead.Seal(nil, nonce, plaintext, nil)
	payloadLen := len(nonce) + len(sealed)
	if payloadLen > MaxFrameLen {
		return nil, fmt.Errorf("frame too large: %d bytes", payloadLen)
	}

	bodyLen := 4 + payloadLen
	raw := make([]byte, bodyLen+SignatureSize)
	binary.BigEndian.PutUint32(raw[:4], uint32(payloadLen))
	copy(raw[4:4+NonceSize], nonce)
	copy(raw[4+NonceSize:bodyLen], sealed)

	sig := ed25519.Sign(signKey, raw[:bodyLen])
	copy(raw[bodyLen:], sig)
	return raw, nil
}

// decodeFrame decrypts a single raw wire frame payload (nonce + ciphertext + tag)
// and unmarshals the JSON Record.
func decodeFrame(aead cipher.AEAD, payload []byte) (Record, error) {
	var rec Record
	if len(payload) < NonceSize+TagSize {
		return rec, ErrDecrypt
	}
	nonce := payload[:NonceSize]
	ciphertext := payload[NonceSize:]
	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return rec, ErrDecrypt
	}
	if err := json.Unmarshal(plaintext, &rec); err != nil {
		return rec, fmt.Errorf("unmarshal record: %w", err)
	}
	return rec, nil
}

// verifyFrameSignature verifies the 64-byte Ed25519 signature over rawWithoutSig.
func verifyFrameSignature(pub ed25519.PublicKey, rawWithoutSig, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize || len(sig) != SignatureSize {
		return ErrBadSignature
	}
	if !ed25519.Verify(pub, rawWithoutSig, sig) {
		return ErrBadSignature
	}
	return nil
}

// NewSessionID generates a random 16-byte hex session ID.
func NewSessionID() string {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(b[:])
}

var nonFilenameSafe = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// SanitizeToken normalizes identity fields for safe cross-platform filenames.
func SanitizeToken(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, " ", "_")
	s = nonFilenameSafe.ReplaceAllString(s, "_")
	s = strings.Trim(s, "_-")
	if s == "" {
		return "UNKNOWN"
	}
	if len(s) > 48 {
		s = s[:48]
	}
	return s
}

// BuildOutputFilename creates <ROLL>_<NAME>_<CF_HANDLE>.cdmn.
func BuildOutputFilename(roll, name, cfHandle string) string {
	return fmt.Sprintf("%s_%s_%s.cdmn",
		SanitizeToken(roll),
		SanitizeToken(name),
		SanitizeToken(cfHandle),
	)
}

// HashStringSHA256 returns the hex SHA-256 hash of a string.
func HashStringSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
