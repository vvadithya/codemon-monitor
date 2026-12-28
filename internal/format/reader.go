package format

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// GapEvent marks a recording gap longer than 12 seconds.
type GapEvent struct {
	FromWallMs int64   `json:"from_wall_ms"`
	ToWallMs   int64   `json:"to_wall_ms"`
	GapSec     float64 `json:"gap_sec"`
	AfterSeq   uint64  `json:"after_seq"`
	Resumed    bool    `json:"resumed"`
}

// AuditResult summarizes integrity and activity metrics for one .cdmn archive.
type AuditResult struct {
	Path                 string     `json:"path"`
	Filename             string     `json:"filename"`
	FileSizeBytes        int64      `json:"file_size_bytes"`
	Name                 string     `json:"name"`
	RollNumber           string     `json:"roll_number"`
	CFHandle             string     `json:"cf_handle"`
	SessionID            string     `json:"session_id"`
	OS                   string     `json:"os"`
	Arch                 string     `json:"arch"`
	Hostname             string     `json:"hostname"`
	StartWallUTCMs       int64      `json:"start_wall_utc_ms"`
	EndWallUTCMs         int64      `json:"end_wall_utc_ms"`
	TargetDurationSec    int64      `json:"target_duration_sec"`
	DurationSec          float64    `json:"duration_sec"`
	FilenameMatches      bool       `json:"filename_matches_header"`
	ChainValid           bool       `json:"chain_valid"`
	ChainError           string     `json:"chain_error,omitempty"`
	Sealed               bool       `json:"sealed"`
	EndReason            string     `json:"end_reason,omitempty"`
	UncleanShutdown      bool       `json:"unclean_shutdown"`
	TrailingCorruptBytes int64      `json:"trailing_corrupt_bytes"`
	TotalRecords         uint64     `json:"total_records"`
	TotalScreenshots     int        `json:"total_screenshots"`
	FullScreenshots      int        `json:"full_screenshots"`
	UnchangedScreenshots int        `json:"unchanged_screenshots"`
	BlankScreenshots     int        `json:"blank_screenshots"`
	BlankPct             float64    `json:"blank_pct"`
	MaxGapSec            float64    `json:"max_gap_sec"`
	Gaps                 []GapEvent `json:"gaps,omitempty"`
	ClockSkewDetected    bool       `json:"clock_skew_detected"`
	MaxClockSkewSec      float64    `json:"max_clock_skew_sec"`
	ResumeCount          int        `json:"resume_count"`
	TotalClipboardEvents int        `json:"total_clipboard_events"`
	LargeClipboardCount  int        `json:"large_clipboard_count"`
	DisplayChanges       int        `json:"display_changes"`
	TopApps              []string   `json:"top_apps,omitempty"`
	Flags                []string   `json:"flags,omitempty"`
	FinalChainHash       string     `json:"final_chain_hash"`
}

// ReadAll streams every valid record in path through fn (which may be nil) and
// returns the computed AuditResult.
func ReadAll(path string, fn func(Record) error) (*AuditResult, error) {
	res := &AuditResult{
		Path:       path,
		Filename:   filepath.Base(path),
		ChainValid: true,
	}

	aead, err := newAEAD()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	res.FileSizeBytes = st.Size()
	if st.Size() < int64(len(Magic)) {
		res.ChainValid = false
		res.ChainError = ErrBadMagic.Error()
		res.Flags = append(res.Flags, "BAD_MAGIC")
		return res, nil
	}

	magicBuf := make([]byte, len(Magic))
	if _, err := io.ReadFull(f, magicBuf); err != nil {
		res.ChainValid = false
		res.ChainError = err.Error()
		res.Flags = append(res.Flags, "READ_ERROR")
		return res, nil
	}
	if string(magicBuf) != Magic {
		res.ChainValid = false
		res.ChainError = ErrBadMagic.Error()
		res.Flags = append(res.Flags, "BAD_MAGIC")
		return res, nil
	}

	var (
		offset      = int64(len(Magic))
		expectSeq   uint64
		expectPrev  = GenesisHash
		prevRec     *Record
		prevDisplay int
		appCounts   = make(map[string]int)
	)

	lenBuf := make([]byte, 4)
	for offset < st.Size() {
		remaining := st.Size() - offset
		if remaining < 4 {
			res.UncleanShutdown = true
			res.TrailingCorruptBytes = remaining
			break
		}
		if _, err := io.ReadFull(f, lenBuf); err != nil {
			res.UncleanShutdown = true
			res.TrailingCorruptBytes = remaining
			break
		}
		payloadLen := binary.BigEndian.Uint32(lenBuf)
		if payloadLen == 0 || payloadLen > MaxFrameLen {
			res.ChainValid = false
			res.ChainError = fmt.Sprintf("invalid frame length %d at offset %d", payloadLen, offset)
			break
		}
		if remaining < 4+int64(payloadLen) {
			// Truncated trailing frame (e.g., power cut before resume).
			res.UncleanShutdown = true
			res.TrailingCorruptBytes = remaining
			break
		}

		raw := make([]byte, 4+payloadLen)
		copy(raw[:4], lenBuf)
		if _, err := io.ReadFull(f, raw[4:]); err != nil {
			res.UncleanShutdown = true
			res.TrailingCorruptBytes = remaining
			break
		}

		rec, err := decodeFrame(aead, raw[4:])
		if err != nil {
			// Mid-file or tampered frame is a hard chain failure.
			res.ChainValid = false
			res.ChainError = fmt.Sprintf("%s at seq %d (offset %d)", err.Error(), expectSeq, offset)
			break
		}
		if rec.Seq != expectSeq || rec.PrevHash != expectPrev {
			res.ChainValid = false
			res.ChainError = fmt.Sprintf("%s at seq %d (got seq=%d prev=%s)", ErrBadChain.Error(), expectSeq, rec.Seq, rec.PrevHash)
			break
		}

		frameHash := RawFrameHash(raw)
		res.FinalChainHash = frameHash
		res.TotalRecords++

		if rec.Type == TypeHeader {
			res.Name = rec.Name
			res.RollNumber = rec.RollNumber
			res.CFHandle = rec.CFHandle
			res.SessionID = rec.SessionID
			res.OS = rec.OS
			res.Arch = rec.Arch
			res.Hostname = rec.Hostname
			res.StartWallUTCMs = rec.WallUTCMs
			res.TargetDurationSec = rec.TargetDurationSec
			prevDisplay = len(rec.InitialDisplays)
			res.FilenameMatches = strings.Contains(
				strings.ToLower(res.Filename),
				strings.ToLower(SanitizeToken(rec.RollNumber)),
			)
		}

		if rec.WallUTCMs > res.EndWallUTCMs {
			res.EndWallUTCMs = rec.WallUTCMs
		}

		if prevRec != nil && rec.Type != TypeSessionResumed {
			gapSec := float64(rec.WallUTCMs-prevRec.WallUTCMs) / 1000.0
			if gapSec > res.MaxGapSec {
				res.MaxGapSec = gapSec
			}
			if gapSec > 12.0 {
				res.Gaps = append(res.Gaps, GapEvent{
					FromWallMs: prevRec.WallUTCMs,
					ToWallMs:   rec.WallUTCMs,
					GapSec:     gapSec,
					AfterSeq:   prevRec.Seq,
				})
			}
			// Within the same continuous run (MonoMs >= prevRec.MonoMs), compare wall delta vs mono delta.
			if rec.MonoMs >= prevRec.MonoMs {
				wallDelta := float64(rec.WallUTCMs-prevRec.WallUTCMs) / 1000.0
				monoDelta := float64(rec.MonoMs-prevRec.MonoMs) / 1000.0
				skew := wallDelta - monoDelta
				if skew < 0 {
					skew = -skew
				}
				if skew > res.MaxClockSkewSec {
					res.MaxClockSkewSec = skew
				}
				if skew > 15.0 {
					res.ClockSkewDetected = true
				}
			}
		}

		switch rec.Type {
		case TypeSessionResumed:
			res.ResumeCount++
			if prevRec != nil {
				gapSec := rec.DowntimeSec
				if gapSec > res.MaxGapSec {
					res.MaxGapSec = gapSec
				}
				if gapSec > 12.0 {
					res.Gaps = append(res.Gaps, GapEvent{
						FromWallMs: prevRec.WallUTCMs,
						ToWallMs:   rec.WallUTCMs,
						GapSec:     gapSec,
						AfterSeq:   prevRec.Seq,
						Resumed:    true,
					})
				}
			}
		case TypeScreenshot:
			res.TotalScreenshots++
			if rec.Unchanged {
				res.UnchangedScreenshots++
			} else {
				res.FullScreenshots++
			}
			if rec.Blank {
				res.BlankScreenshots++
			}
			if rec.DisplayCount > 0 && prevDisplay > 0 && rec.DisplayCount != prevDisplay {
				res.DisplayChanges++
			}
			if rec.DisplayCount > 0 {
				prevDisplay = rec.DisplayCount
			}
		case TypeClipboard:
			res.TotalClipboardEvents++
			if rec.ClipboardLen > 200 || rec.ClipboardLines > 10 {
				res.LargeClipboardCount++
			}
		case TypeMetadata:
			if len(rec.Displays) > 0 && prevDisplay > 0 && len(rec.Displays) != prevDisplay {
				res.DisplayChanges++
			}
			if len(rec.Displays) > 0 {
				prevDisplay = len(rec.Displays)
			}
		case TypeSessionEnd:
			res.Sealed = true
			res.EndReason = rec.Reason
		}

		label := rec.ActiveProcess
		if rec.ActiveWindow != "" {
			if label != "" {
				label = label + " — " + rec.ActiveWindow
			} else {
				label = rec.ActiveWindow
			}
		}
		if label != "" {
			if len(label) > 80 {
				label = label[:80]
			}
			appCounts[label]++
		}

		if fn != nil {
			if err := fn(rec); err != nil {
				return res, err
			}
		}

		recCopy := rec
		recCopy.JPEGBytes = nil
		prevRec = &recCopy

		offset += int64(len(raw))
		expectPrev = frameHash
		expectSeq++
	}

	if res.StartWallUTCMs > 0 && res.EndWallUTCMs >= res.StartWallUTCMs {
		res.DurationSec = float64(res.EndWallUTCMs-res.StartWallUTCMs) / 1000.0
	}
	if res.TotalScreenshots > 0 {
		res.BlankPct = float64(res.BlankScreenshots) * 100.0 / float64(res.TotalScreenshots)
	}

	type kv struct {
		k string
		v int
	}
	pairs := make([]kv, 0, len(appCounts))
	for k, v := range appCounts {
		pairs = append(pairs, kv{k, v})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].v == pairs[j].v {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v > pairs[j].v
	})
	for i := 0; i < len(pairs) && i < 5; i++ {
		res.TopApps = append(res.TopApps, pairs[i].k)
	}

	// Build summary flags (neutral factual flags — no hardcoded banned apps).
	if !res.ChainValid {
		res.Flags = append(res.Flags, "BROKEN_CHAIN")
	}
	if res.UncleanShutdown {
		res.Flags = append(res.Flags, "UNCLEAN_SHUTDOWN")
	}
	if !res.Sealed && !res.UncleanShutdown {
		res.Flags = append(res.Flags, "NOT_SEALED")
	}
	if !res.FilenameMatches && res.RollNumber != "" {
		res.Flags = append(res.Flags, "FILENAME_MISMATCH")
	}
	if res.ClockSkewDetected {
		res.Flags = append(res.Flags, "CLOCK_SKEW")
	}
	if res.ResumeCount > 0 {
		res.Flags = append(res.Flags, fmt.Sprintf("RESUMED_x%d", res.ResumeCount))
	}
	if len(res.Gaps) > 0 {
		res.Flags = append(res.Flags, fmt.Sprintf("GAPS_x%d", len(res.Gaps)))
	}
	if res.BlankPct >= 20.0 {
		res.Flags = append(res.Flags, "HIGH_BLANK_PCT")
	}
	if res.LargeClipboardCount > 0 {
		res.Flags = append(res.Flags, fmt.Sprintf("LARGE_PASTE_x%d", res.LargeClipboardCount))
	}
	if res.DisplayChanges > 0 {
		res.Flags = append(res.Flags, fmt.Sprintf("DISPLAY_CHG_x%d", res.DisplayChanges))
	}
	if res.TargetDurationSec > 0 && res.DurationSec < float64(res.TargetDurationSec)*0.9 {
		res.Flags = append(res.Flags, "SHORT_DURATION")
	}

	return res, nil
}

// AuditFile audits a single .cdmn file without holding JPEGs in memory.
func AuditFile(path string) (*AuditResult, error) {
	return ReadAll(path, nil)
}

// PeekSession checks whether a .cdmn file is unsealed and returns its ResumeInfo
// without modifying the file.
func PeekSession(path string) (ResumeInfo, error) {
	var info ResumeInfo
	info.Path = path

	aead, err := newAEAD()
	if err != nil {
		return info, err
	}
	f, err := os.Open(path)
	if err != nil {
		return info, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return info, err
	}
	if st.Size() < int64(len(Magic)) {
		return info, ErrBadMagic
	}
	magicBuf := make([]byte, len(Magic))
	if _, err := io.ReadFull(f, magicBuf); err != nil || string(magicBuf) != Magic {
		return info, ErrBadMagic
	}

	offset := int64(len(Magic))
	expectSeq := uint64(0)
	expectPrev := GenesisHash
	lenBuf := make([]byte, 4)

	for offset < st.Size() {
		if st.Size()-offset < 4 {
			break
		}
		if _, err := io.ReadFull(f, lenBuf); err != nil {
			break
		}
		payloadLen := binary.BigEndian.Uint32(lenBuf)
		if payloadLen == 0 || payloadLen > MaxFrameLen || st.Size()-offset < 4+int64(payloadLen) {
			break
		}
		raw := make([]byte, 4+payloadLen)
		copy(raw[:4], lenBuf)
		if _, err := io.ReadFull(f, raw[4:]); err != nil {
			break
		}
		rec, err := decodeFrame(aead, raw[4:])
		if err != nil || rec.Seq != expectSeq || rec.PrevHash != expectPrev {
			break
		}
		if rec.Type == TypeHeader {
			info.Header = rec
		}
		if rec.Type == TypeSessionEnd {
			info.AlreadySealed = true
		}
		info.LastWallUTCMs = rec.WallUTCMs
		info.LastMonoMs = rec.MonoMs
		info.LastSeq = rec.Seq
		info.FrameCount++
		offset += int64(len(raw))
		expectPrev = RawFrameHash(raw)
		expectSeq++
	}
	info.ValidOffset = offset
	if info.Header.SessionID == "" {
		return info, fmt.Errorf("no valid HEADER record in %s", path)
	}
	return info, nil
}
