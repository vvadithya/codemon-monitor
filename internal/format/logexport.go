package format

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type procLaunch struct {
	TimeUTC string
	Name    string
}

// BuildAILog reads a .cdmn file strictly read-only (ignoring all screenshot/JPEG bytes)
// and formats a compact, token-efficient UTF-8 forensic .log document optimized for AI review.
func BuildAILog(path string) (string, *AuditResult, error) {
	var (
		timeline      []string
		winDurations  = make(map[string]float64)
		baselineProcs []string
		seenProcs     = make(map[string]struct{})
		newProcs      []procLaunch
		clipByHash    = make(map[string]string)

		curWinLabel string
		curWinStart int64
		curDisplay  int
		inBlank     bool
		lastClipH   string
		lastWallMs  int64
	)

	fmtTS := func(ms int64) string {
		if ms <= 0 {
			return "??:??:??"
		}
		return time.UnixMilli(ms).UTC().Format("15:04:05")
	}

	addWindowTime := func(label string, fromMs, toMs int64) {
		if label == "" || fromMs <= 0 || toMs <= fromMs {
			return
		}
		dt := float64(toMs-fromMs) / 1000.0
		// Clamp abnormal downtime spikes so a power-off gap isn't billed to a window.
		if dt > 60.0 {
			dt = 60.0
		}
		winDurations[label] += dt
	}

	audit, err := ReadAll(path, func(rec Record) error {
		ts := fmtTS(rec.WallUTCMs)
		if rec.ClipboardHash != "" && rec.ClipboardText != "" {
			clipByHash[rec.ClipboardHash] = rec.ClipboardText
		}

		// Track gap events before advancing timestamps.
		if lastWallMs > 0 && rec.Type != TypeSessionResumed {
			gapSec := float64(rec.WallUTCMs-lastWallMs) / 1000.0
			if gapSec > 12.0 {
				timeline = append(timeline, fmt.Sprintf("[%s UTC] GAP duration=%.1fs (from %s UTC)", ts, gapSec, fmtTS(lastWallMs)))
			}
		}

		// Record active window label transitions.
		label := strings.TrimSpace(rec.ActiveProcess)
		if rec.ActiveWindow != "" {
			if label != "" {
				label = label + " — " + rec.ActiveWindow
			} else {
				label = rec.ActiveWindow
			}
		}
		if label != "" {
			if curWinLabel == "" {
				curWinLabel = label
				curWinStart = rec.WallUTCMs
				timeline = append(timeline, fmt.Sprintf("[%s UTC] WINDOW_INITIAL %q", ts, label))
			} else if label != curWinLabel {
				spent := float64(rec.WallUTCMs-curWinStart) / 1000.0
				if spent < 0 {
					spent = 0
				}
				addWindowTime(curWinLabel, curWinStart, rec.WallUTCMs)
				timeline = append(timeline, fmt.Sprintf("[%s UTC] WINDOW_SWITCH to=%q (prev_duration=%.1fs)", ts, label, spent))
				curWinLabel = label
				curWinStart = rec.WallUTCMs
			}
		}

		// Track baseline vs mid-session launched processes.
		if len(rec.Processes) > 0 {
			if len(seenProcs) == 0 {
				cp := make([]string, len(rec.Processes))
				copy(cp, rec.Processes)
				sort.Strings(cp)
				baselineProcs = cp
				for _, p := range cp {
					seenProcs[p] = struct{}{}
				}
			} else {
				var added []string
				for _, p := range rec.Processes {
					if _, ok := seenProcs[p]; !ok {
						seenProcs[p] = struct{}{}
						added = append(added, p)
						newProcs = append(newProcs, procLaunch{TimeUTC: ts, Name: p})
					}
				}
				if len(added) > 0 {
					sort.Strings(added)
					timeline = append(timeline, fmt.Sprintf("[%s UTC] PROCESS_LAUNCHED %s", ts, strings.Join(added, ", ")))
				}
			}
		}

		switch rec.Type {
		case TypeHeader:
			curDisplay = len(rec.InitialDisplays)
			timeline = append(timeline, fmt.Sprintf("[%s UTC] SESSION_START roll=%q name=%q handle=%q os=%s/%s displays=%d",
				ts, rec.RollNumber, rec.Name, rec.CFHandle, rec.OS, rec.Arch, curDisplay))

		case TypeScreenshot:
			// Blank screen transition.
			if rec.Blank && !inBlank {
				inBlank = true
				timeline = append(timeline, fmt.Sprintf("[%s UTC] BLANK_SCREEN_START", ts))
			} else if !rec.Blank && inBlank {
				inBlank = false
				timeline = append(timeline, fmt.Sprintf("[%s UTC] BLANK_SCREEN_END", ts))
			}
			// Display count change.
			if rec.DisplayCount > 0 {
				if curDisplay > 0 && rec.DisplayCount != curDisplay {
					timeline = append(timeline, fmt.Sprintf("[%s UTC] DISPLAY_COUNT_CHANGED from=%d to=%d", ts, curDisplay, rec.DisplayCount))
				}
				curDisplay = rec.DisplayCount
			}
			// Live clipboard change on 5s tick.
			if rec.ClipboardHash != "" && rec.ClipboardHash != lastClipH {
				lastClipH = rec.ClipboardHash
				text := rec.ClipboardText
				if text == "" {
					text = clipByHash[rec.ClipboardHash]
				}
				timeline = append(timeline, formatClipboardEvent(ts, "CLIPBOARD_LIVE", rec.ClipboardLen, rec.ClipboardLines, rec.ClipboardHash, label, text))
			} else if rec.ClipboardHash == "" && lastClipH != "" {
				lastClipH = ""
				timeline = append(timeline, fmt.Sprintf("[%s UTC] CLIPBOARD_CLEARED", ts))
			}

		case TypeClipboard:
			if rec.ClipboardHash != lastClipH {
				lastClipH = rec.ClipboardHash
				text := rec.ClipboardText
				if text == "" {
					text = clipByHash[rec.ClipboardHash]
				}
				timeline = append(timeline, formatClipboardEvent(ts, "CLIPBOARD_CHANGE", rec.ClipboardLen, rec.ClipboardLines, rec.ClipboardHash, label, text))
			}

		case TypeMetadata:
			if len(rec.Displays) > 0 {
				if curDisplay > 0 && len(rec.Displays) != curDisplay {
					timeline = append(timeline, fmt.Sprintf("[%s UTC] DISPLAY_COUNT_CHANGED from=%d to=%d", ts, curDisplay, len(rec.Displays)))
				}
				curDisplay = len(rec.Displays)
			}

		case TypeSessionResumed:
			timeline = append(timeline, fmt.Sprintf("[%s UTC] SESSION_RESUMED downtime=%.1fs truncated_bytes=%d",
				ts, rec.DowntimeSec, rec.TruncatedBytes))
			curWinStart = rec.WallUTCMs

		case TypeTamperAlert:
			timeline = append(timeline, fmt.Sprintf("[%s UTC] TAMPER_ALERT reason=%s", ts, rec.AlertReason))

		case TypeSessionEnd:
			if curWinLabel != "" {
				addWindowTime(curWinLabel, curWinStart, rec.WallUTCMs)
			}
			timeline = append(timeline, fmt.Sprintf("[%s UTC] SESSION_END reason=%s total_records=%d",
				ts, rec.Reason, rec.TotalFrames))
		}

		if rec.WallUTCMs > lastWallMs {
			lastWallMs = rec.WallUTCMs
		}
		return nil
	})
	if err != nil {
		return "", nil, err
	}

	// Build final report.
	var sb strings.Builder
	sb.WriteString("=== CODEMON FORENSIC AUDIT LOG ===\n")
	sb.WriteString("NOTE: Text-only forensic export (all screenshots/JPEG bytes omitted for AI analysis).\n\n")
	sb.WriteString(fmt.Sprintf("Roll Number:        %s\n", audit.RollNumber))
	sb.WriteString(fmt.Sprintf("Name:               %s\n", audit.Name))
	sb.WriteString(fmt.Sprintf("Codeforces Handle:  %s\n", audit.CFHandle))
	sb.WriteString(fmt.Sprintf("Filename:           %s (matches_roll=%v)\n", audit.Filename, audit.FilenameMatches))
	sb.WriteString(fmt.Sprintf("OS / Arch / Host:   %s / %s / %s\n", audit.OS, audit.Arch, audit.Hostname))
	sb.WriteString(fmt.Sprintf("Session ID:         %s\n", audit.SessionID))
	sb.WriteString(fmt.Sprintf("Start UTC:          %s\n", formatUTCISO(audit.StartWallUTCMs)))
	sb.WriteString(fmt.Sprintf("End UTC:            %s\n", formatUTCISO(audit.EndWallUTCMs)))
	sb.WriteString(fmt.Sprintf("Duration:           %.2f min (target %.0f min)\n", audit.DurationSec/60.0, float64(audit.TargetDurationSec)/60.0))
	sb.WriteString(fmt.Sprintf("Format Version:     CDMN v%d\n", audit.FormatVersion))
	sb.WriteString(fmt.Sprintf("Ed25519 Signature:  signed=%v valid=%v\n", audit.Signed, audit.SignatureValid))
	sb.WriteString(fmt.Sprintf("Hash Chain Valid:   %v", audit.ChainValid))
	if audit.ChainError != "" {
		sb.WriteString(fmt.Sprintf(" (%s)", audit.ChainError))
	}
	sb.WriteString("\n")
	sb.WriteString(fmt.Sprintf("File SHA-256:       %s\n", audit.FileSHA256))
	sb.WriteString(fmt.Sprintf("Sealed:             %v (reason=%s, unclean_shutdown=%v)\n", audit.Sealed, audit.EndReason, audit.UncleanShutdown))
	sb.WriteString(fmt.Sprintf("Clock Skew:         detected=%v (max=%.1fs)\n", audit.ClockSkewDetected, audit.MaxClockSkewSec))
	sb.WriteString(fmt.Sprintf("Max Gap:            %.1fs (total_gaps=%d, resumes=%d)\n", audit.MaxGapSec, len(audit.Gaps), audit.ResumeCount))
	sb.WriteString(fmt.Sprintf("Tamper Alerts:      %d", audit.TamperAlertCount))
	if len(audit.TamperAlerts) > 0 {
		sb.WriteString(fmt.Sprintf(" (%s)", strings.Join(audit.TamperAlerts, ", ")))
	}
	sb.WriteString("\n")
	sb.WriteString(fmt.Sprintf("Screenshots:        %d total (%d full, %d unchanged, %.1f%% blank)\n",
		audit.TotalScreenshots, audit.FullScreenshots, audit.UnchangedScreenshots, audit.BlankPct))
	sb.WriteString(fmt.Sprintf("Display Changes:    %d\n", audit.DisplayChanges))
	sb.WriteString(fmt.Sprintf("Clipboard Events:   %d total (%d large >200 chars or >10 lines)\n",
		audit.TotalClipboardEvents, audit.LargeClipboardCount))
	flags := "NONE"
	if len(audit.Flags) > 0 {
		flags = strings.Join(audit.Flags, ", ")
	}
	sb.WriteString(fmt.Sprintf("Flags:              %s\n", flags))

	// Section 2: Active window time breakdown.
	sb.WriteString("\n=== ACTIVE WINDOW TIME BREAKDOWN ===\n")
	type winKV struct {
		label string
		sec   float64
	}
	var wins []winKV
	var totalWinSec float64
	for k, v := range winDurations {
		wins = append(wins, winKV{k, v})
		totalWinSec += v
	}
	sort.Slice(wins, func(i, j int) bool {
		if wins[i].sec == wins[j].sec {
			return wins[i].label < wins[j].label
		}
		return wins[i].sec > wins[j].sec
	})
	if len(wins) == 0 {
		sb.WriteString("(no active window metadata recorded)\n")
	} else {
		for _, w := range wins {
			pct := 0.0
			if totalWinSec > 0 {
				pct = (w.sec * 100.0) / totalWinSec
			}
			sb.WriteString(fmt.Sprintf("%7.1fs (%5.1f%%)  %s\n", w.sec, pct, w.label))
		}
	}

	// Section 3: Process activity (baseline + mid-session launches).
	sb.WriteString("\n=== PROCESS ACTIVITY ===\n")
	if len(baselineProcs) == 0 {
		sb.WriteString("Baseline Processes: (none recorded)\n")
	} else {
		sb.WriteString(fmt.Sprintf("Baseline Processes (%d): %s\n", len(baselineProcs), strings.Join(baselineProcs, ", ")))
	}
	sb.WriteString(fmt.Sprintf("\nProcesses Launched Mid-Session (%d):\n", len(newProcs)))
	if len(newProcs) == 0 {
		sb.WriteString("  (none)\n")
	} else {
		for _, np := range newProcs {
			sb.WriteString(fmt.Sprintf("  [%s UTC] %s\n", np.TimeUTC, np.Name))
		}
	}

	// Section 4: Chronological event timeline.
	sb.WriteString("\n=== CHRONOLOGICAL EVENT TIMELINE ===\n")
	for _, line := range timeline {
		sb.WriteString(line)
		sb.WriteString("\n")
	}

	return sb.String(), audit, nil
}

// BuildContestOverviewLog generates a compact summary log across all scanned .cdmn files.
func BuildContestOverviewLog(folder string, results []*AuditResult) string {
	var sb strings.Builder
	sb.WriteString("=== CODEMON CONTEST OVERVIEW LOG ===\n")
	sb.WriteString(fmt.Sprintf("Folder:      %s\n", folder))
	sb.WriteString(fmt.Sprintf("Generated:   %s\n", time.Now().UTC().Format(time.RFC3339)))
	sb.WriteString(fmt.Sprintf("Total Files: %d\n\n", len(results)))

	sb.WriteString("ROLL | NAME | CF_HANDLE | CHAIN | SIG | DUR_MIN | BLANK% | LARGE_PASTES | RESUMES | TAMPER_ALERTS | FLAGS\n")
	sb.WriteString(strings.Repeat("-", 110) + "\n")
	var flagged []string
	for _, r := range results {
		flagStr := "NONE"
		if len(r.Flags) > 0 {
			flagStr = strings.Join(r.Flags, "; ")
			flagged = append(flagged, fmt.Sprintf("  - %s (%s / %s): %s", r.RollNumber, r.Name, r.CFHandle, flagStr))
		}
		sb.WriteString(fmt.Sprintf("%s | %s | %s | %v | %v | %.1f | %.1f | %d | %d | %d | %s\n",
			r.RollNumber, r.Name, r.CFHandle,
			r.ChainValid, r.SignatureValid,
			r.DurationSec/60.0, r.BlankPct,
			r.LargeClipboardCount, r.ResumeCount, r.TamperAlertCount,
			flagStr))
	}

	sb.WriteString(fmt.Sprintf("\n=== FLAGGED SUBMISSIONS (%d) ===\n", len(flagged)))
	if len(flagged) == 0 {
		sb.WriteString("  (none)\n")
	} else {
		for _, line := range flagged {
			sb.WriteString(line + "\n")
		}
	}
	return sb.String()
}

func formatClipboardEvent(ts, kind string, length, lines int, hash, win, text string) string {
	if len(hash) > 12 {
		hash = hash[:12]
	}
	if text == "" {
		text = "(text unavailable)"
	}
	return fmt.Sprintf("[%s UTC] %s len=%d lines=%d sha256=%s window=%q\n--- CLIPBOARD BEGIN ---\n%s\n--- CLIPBOARD END ---",
		ts, kind, length, lines, hash, win, text)
}

func formatUTCISO(ms int64) string {
	if ms <= 0 {
		return "unknown"
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}
