package format

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// Writer provides crash-safe, append-only, fsync'd writes to a .cdmn file.
type Writer struct {
	mu       sync.Mutex
	file     *os.File
	path     string
	aead     cipher.AEAD
	seq      uint64
	lastHash string
	frames   uint64
	closed   bool
}

// ResumeInfo describes an existing .cdmn file scanned for crash/power-loss recovery.
type ResumeInfo struct {
	Path           string
	Header         Record
	LastWallUTCMs  int64
	LastMonoMs     int64
	LastSeq        uint64
	FrameCount     uint64
	TruncatedBytes int64
	AlreadySealed  bool
	ValidOffset    int64
}

// Create creates a brand-new .cdmn archive, writes the Magic header and HEADER record,
// and fsyncs to disk.
func Create(path string, header Record) (*Writer, error) {
	aead, err := newAEAD()
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := f.Write([]byte(Magic)); err != nil {
		f.Close()
		return nil, fmt.Errorf("write magic: %w", err)
	}
	w := &Writer{
		file:     f,
		path:     path,
		aead:     aead,
		seq:      0,
		lastHash: GenesisHash,
	}
	header.Type = TypeHeader
	if header.TargetDurationSec <= 0 {
		header.TargetDurationSec = DefaultTargetDurationSec
	}
	if header.SessionID == "" {
		header.SessionID = NewSessionID()
	}
	if err := w.Append(header); err != nil {
		f.Close()
		return nil, err
	}
	return w, nil
}

// OpenForResume validates all intact frames in an existing .cdmn file, truncates any
// partial trailing bytes left by a crash or sudden power cut, and returns a Writer
// positioned to continue the SHA-256 hash chain inside the same file.
func OpenForResume(path string) (*Writer, ResumeInfo, error) {
	var info ResumeInfo
	info.Path = path

	aead, err := newAEAD()
	if err != nil {
		return nil, info, err
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return nil, info, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, info, err
	}
	fileSize := st.Size()
	if fileSize < int64(len(Magic)) {
		f.Close()
		return nil, info, ErrBadMagic
	}

	magicBuf := make([]byte, len(Magic))
	if _, err := io.ReadFull(f, magicBuf); err != nil {
		f.Close()
		return nil, info, err
	}
	if string(magicBuf) != Magic {
		f.Close()
		return nil, info, ErrBadMagic
	}

	var (
		offset      = int64(len(Magic))
		validOffset = int64(len(Magic))
		expectSeq   uint64
		expectPrev  = GenesisHash
		lastHash    = GenesisHash
		hasHeader   bool
	)

	lenBuf := make([]byte, 4)
	for offset < fileSize {
		if fileSize-offset < 4 {
			// Truncated length prefix at tail (power cut mid-write).
			break
		}
		if _, err := io.ReadFull(f, lenBuf); err != nil {
			break
		}
		payloadLen := binary.BigEndian.Uint32(lenBuf)
		if payloadLen == 0 || payloadLen > MaxFrameLen {
			break
		}
		if fileSize-offset < 4+int64(payloadLen) {
			// Partial trailing frame body (power cut mid-write).
			break
		}
		raw := make([]byte, 4+payloadLen)
		copy(raw[:4], lenBuf)
		if _, err := io.ReadFull(f, raw[4:]); err != nil {
			break
		}
		rec, err := decodeFrame(aead, raw[4:])
		if err != nil {
			// If this is near the very end, treat as partial/corrupt tail; if earlier frames exist, stop here.
			break
		}
		if rec.Seq != expectSeq || rec.PrevHash != expectPrev {
			f.Close()
			return nil, info, fmt.Errorf("%w at seq %d (got seq=%d prev=%s)", ErrBadChain, expectSeq, rec.Seq, rec.PrevHash)
		}

		frameHash := RawFrameHash(raw)
		if rec.Type == TypeHeader {
			info.Header = rec
			hasHeader = true
		}
		if rec.Type == TypeSessionEnd {
			info.AlreadySealed = true
		}
		info.LastWallUTCMs = rec.WallUTCMs
		info.LastMonoMs = rec.MonoMs
		info.LastSeq = rec.Seq
		info.FrameCount++

		offset += int64(len(raw))
		validOffset = offset
		lastHash = frameHash
		expectPrev = frameHash
		expectSeq++
	}

	if !hasHeader {
		f.Close()
		return nil, info, errors.New("cannot resume: missing valid HEADER record")
	}

	info.ValidOffset = validOffset
	if info.AlreadySealed {
		f.Close()
		return nil, info, nil
	}

	if fileSize > validOffset {
		info.TruncatedBytes = fileSize - validOffset
		if err := f.Truncate(validOffset); err != nil {
			f.Close()
			return nil, info, fmt.Errorf("truncate partial tail: %w", err)
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return nil, info, fmt.Errorf("sync after truncate: %w", err)
		}
	}

	if _, err := f.Seek(validOffset, io.SeekStart); err != nil {
		f.Close()
		return nil, info, err
	}

	w := &Writer{
		file:     f,
		path:     path,
		aead:     aead,
		seq:      expectSeq,
		lastHash: lastHash,
		frames:   info.FrameCount,
	}
	return w, info, nil
}

// Append assigns Seq and PrevHash, encrypts, writes, and fsyncs a single record.
func (w *Writer) Append(rec Record) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errors.New("writer is closed")
	}
	rec.Seq = w.seq
	rec.PrevHash = w.lastHash

	raw, err := encodeFrame(w.aead, rec)
	if err != nil {
		return err
	}
	if _, err := w.file.Write(raw); err != nil {
		return fmt.Errorf("write frame %d: %w", rec.Seq, err)
	}
	if err := w.file.Sync(); err != nil {
		return fmt.Errorf("fsync frame %d: %w", rec.Seq, err)
	}
	w.lastHash = RawFrameHash(raw)
	w.seq++
	w.frames++
	return nil
}

// Path returns the output file path.
func (w *Writer) Path() string {
	return w.path
}

// FrameCount returns the number of frames successfully written so far.
func (w *Writer) FrameCount() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.frames
}

// FileSize returns the current size on disk of the .cdmn file.
func (w *Writer) FileSize() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return 0
	}
	st, err := w.file.Stat()
	if err != nil {
		return 0
	}
	return st.Size()
}

// Seal writes the SESSION_END record, fsyncs, and closes the file.
func (w *Writer) Seal(reason string, wallMs, monoMs int64) error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	endRec := Record{
		Seq:         w.seq,
		Type:        TypeSessionEnd,
		WallUTCMs:   wallMs,
		MonoMs:      monoMs,
		PrevHash:    w.lastHash,
		TotalFrames: w.frames + 1,
		Reason:      reason,
	}
	raw, err := encodeFrame(w.aead, endRec)
	if err != nil {
		w.mu.Unlock()
		return err
	}
	if _, err := w.file.Write(raw); err != nil {
		w.mu.Unlock()
		return fmt.Errorf("write SESSION_END: %w", err)
	}
	_ = w.file.Sync()
	w.lastHash = RawFrameHash(raw)
	w.seq++
	w.frames++
	w.closed = true
	err = w.file.Close()
	w.mu.Unlock()
	return err
}

// Close closes the underlying file without writing SESSION_END (used on abrupt shutdown).
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	return w.file.Close()
}
