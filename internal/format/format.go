package format

import (
	"crypto/aes"
	"crypto/cipher"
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

// Magic is the 5-byte file header identifying a CodeMon .cdmn v1 archive.
const Magic = "CDMN\x01"

// NonceSize is the AES-GCM standard 12-byte nonce length.
const NonceSize = 12

// TagSize is the AES-GCM authentication tag length.
const TagSize = 16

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
	TypeSessionEnd     = "SESSION_END"
)

// GenesisHash is used as PrevHash for the very first record (Seq == 0).
const GenesisHash = "GENESIS"

// DefaultTargetDurationSec is 140 minutes (8400 seconds).
const DefaultTargetDurationSec = 8400

// secretKeyHex is injected at build time via:
// -ldflags "-X github.com/vvadithya/codemon-monitor/internal/format.secretKeyHex=<64 hex chars>"
var secretKeyHex = ""

var (
	runtimeKeyMu sync.RWMutex
	runtimeKey   []byte
)

// SetRuntimeKey overrides the AES-256 key at runtime (e.g., entered by the organizer in the Admin UI).
// Passing an empty string clears the runtime override and falls back to the embedded key.
func SetRuntimeKey(hexKey string) error {
	hexKey = strings.TrimSpace(hexKey)
	runtimeKeyMu.Lock()
	defer runtimeKeyMu.Unlock()
	if hexKey == "" {
		runtimeKey = nil
		return nil
	}
	b, err := hex.DecodeString(hexKey)
	if err != nil {
		return fmt.Errorf("contest key must be valid hex: %w", err)
	}
	if len(b) != 32 {
		return fmt.Errorf("contest key must be exactly 64 hex characters (32 bytes), got %d bytes", len(b))
	}
	runtimeKey = b
	return nil
}

// ClearRuntimeKey overwrites the in-memory runtime key bytes with zeroes and drops the reference.
func ClearRuntimeKey() {
	runtimeKeyMu.Lock()
	defer runtimeKeyMu.Unlock()
	for i := range runtimeKey {
		runtimeKey[i] = 0
	}
	runtimeKey = nil
}

// HasEmbeddedKey reports whether a contest key was injected at compile time.
func HasEmbeddedKey() bool {
	return secretKeyHex != ""
}

// ErrBadMagic indicates the file does not start with Magic.
var ErrBadMagic = errors.New("invalid .cdmn magic header")

// ErrBadChain indicates a hash-chain or sequence continuity break.
var ErrBadChain = errors.New("hash chain or sequence integrity violation")

// ErrDecrypt indicates AES-GCM authentication failed (wrong key or tampered frame).
var ErrDecrypt = errors.New("frame decryption/authentication failed")

// DisplayMeta describes one connected monitor.
type DisplayMeta struct {
	Index  int `json:"index"`
	X      int `json:"x"`
	Y      int `json:"y"`
	Width  int `json:"width"`
	Height int `json:"height"`
}

// Record is the JSON payload stored inside each encrypted, hash-chained frame.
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
// (4-byte length prefix + nonce + ciphertext + GCM tag).
func RawFrameHash(rawFrame []byte) string {
	sum := sha256.Sum256(rawFrame)
	return hex.EncodeToString(sum[:])
}

// encodeFrame serializes and encrypts a Record into its wire representation:
// [4B uint32 big-endian payload_len][12B random nonce][AES-256-GCM ciphertext + 16B tag]
func encodeFrame(aead cipher.AEAD, rec Record) ([]byte, error) {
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
	raw := make([]byte, 4+payloadLen)
	binary.BigEndian.PutUint32(raw[:4], uint32(payloadLen))
	copy(raw[4:4+NonceSize], nonce)
	copy(raw[4+NonceSize:], sealed)
	return raw, nil
}

// decodeFrame decrypts a single raw wire frame body (nonce + ciphertext + tag)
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
