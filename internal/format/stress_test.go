package format

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFull140MinContestStress(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, BuildOutputFilename("25CSAOA56", "Stress Tester", "stress_cf"))
	t.Cleanup(func() { makeWritable(path) })

	// Realistic ~40 KB JPEG-like frame template (starts with JPEG SOI marker).
	jpegTemplate := make([]byte, 40*1024)
	jpegTemplate[0] = 0xFF
	jpegTemplate[1] = 0xD8
	if _, err := rand.Read(jpegTemplate[2:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	startMs := time.Now().UTC().UnixMilli()
	testStart := time.Now()
	w, err := Create(path, Record{
		WallUTCMs:         startMs,
		MonoMs:            0,
		Name:              "Stress Tester",
		RollNumber:        "25CSAOA56",
		CFHandle:          "stress_cf",
		TargetDurationSec: DefaultTargetDurationSec,
		OS:                "windows",
		Arch:              "amd64",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	const totalTicks = 1680 // 140 minutes * 12 ticks/min (every 5s)
	const cut1 = 560
	const cut2 = 1120
	var monoOffset int64
	var wallOffset int64
	var jpegFrames int
	var unchangedFrames int

	for tick := 1; tick <= totalTicks; tick++ {
		wallMs := startMs + int64(tick*5000) + wallOffset
		monoMs := int64(tick*5000) - monoOffset

		isKeyframe := tick%12 == 0 || tick == 1
		isChanged := isKeyframe || tick%3 == 0
		rec := Record{
			Type:          TypeScreenshot,
			WallUTCMs:     wallMs,
			MonoMs:        monoMs,
			Width:         1280,
			Height:        720,
			DisplayCount:  1,
			ActiveWindow:  "Codeforces - Problem A - Google Chrome",
			ActiveProcess: "chrome.exe",
		}
		if isChanged {
			buf := make([]byte, len(jpegTemplate))
			copy(buf, jpegTemplate)
			buf[len(buf)-1] = byte(tick)
			buf[len(buf)-2] = byte(tick >> 8)
			rec.JPEGBytes = buf
			jpegFrames++
		} else {
			rec.Unchanged = true
			unchangedFrames++
		}
		if isKeyframe || tick%20 == 0 {
			clipText := fmt.Sprintf("// tick %d\nint solve(int n) { return n * 2; }\n", tick)
			rec.ClipboardText = clipText
			rec.ClipboardLen = len(clipText)
			rec.ClipboardLines = 2
			rec.ClipboardHash = HashStringSHA256(clipText)
		}
		if err := w.Append(rec); err != nil {
			t.Fatalf("Append tick %d: %v", tick, err)
		}

		if tick%120 == 0 {
			if err := w.Append(Record{
				Type:           TypeClipboard,
				WallUTCMs:      wallMs + 1000,
				MonoMs:         monoMs + 1000,
				ClipboardLen:   320,
				ClipboardLines: 14,
				ClipboardHash:  HashStringSHA256(fmt.Sprintf("paste-%d", tick)),
				ClipboardText:  strings.Repeat("for(int i=0;i<n;i++) a[i]+=i;\n", 10),
				ActiveWindow:   "VS Code",
				ActiveProcess:  "Code.exe",
			}); err != nil {
				t.Fatalf("Append clipboard tick %d: %v", tick, err)
			}
			if err := w.Append(Record{
				Type:          TypeMetadata,
				WallUTCMs:     wallMs + 2000,
				MonoMs:        monoMs + 2000,
				ActiveWindow:  "VS Code",
				ActiveProcess: "Code.exe",
				Processes:     []string{"Code.exe", "chrome.exe", "explorer.exe"},
			}); err != nil {
				t.Fatalf("Append metadata tick %d: %v", tick, err)
			}
		}

		if tick == cut1 || tick == cut2 {
			_ = w.Close()
			// Simulate abrupt power cut leaving partial trailing frame bytes.
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatalf("open append power cut %d: %v", tick, err)
			}
			garbage := []byte{0x00, 0x01, 0x20, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0xAA, 0x55}
			if _, err := f.Write(garbage); err != nil {
				f.Close()
				t.Fatalf("write garbage: %v", err)
			}
			_ = f.Close()

			var info ResumeInfo
			w, info, err = OpenForResume(path)
			if err != nil {
				t.Fatalf("OpenForResume at tick %d: %v", tick, err)
			}
			if info.TruncatedBytes != int64(len(garbage)) {
				t.Fatalf("tick %d: expected TruncatedBytes=%d, got %d", tick, len(garbage), info.TruncatedBytes)
			}
			wallOffset += 15000
			monoOffset = int64(tick * 5000)
			resumeWall := startMs + int64(tick*5000) + wallOffset
			if err := w.Append(Record{
				Type:           TypeSessionResumed,
				WallUTCMs:      resumeWall,
				MonoMs:         0,
				DowntimeSec:    15,
				TruncatedBytes: info.TruncatedBytes,
			}); err != nil {
				t.Fatalf("Append resume at tick %d: %v", tick, err)
			}
			if err := w.Append(Record{
				Type:          TypeTamperAlert,
				WallUTCMs:     resumeWall + 100,
				MonoMs:        100,
				AlertReason:   "POWER_LOSS_RECOVERY",
				Reason:        fmt.Sprintf("Recovered after simulated power cut at tick %d", tick),
				ActiveWindow:  "Codeforces",
				ActiveProcess: "chrome.exe",
			}); err != nil {
				t.Fatalf("Append tamper alert at tick %d: %v", tick, err)
			}
		}
	}

	endWall := startMs + int64(totalTicks*5000) + wallOffset + 5000
	endMono := int64(totalTicks*5000) - monoOffset + 5000
	if err := w.Seal("auto_stop_140m", endWall, endMono); err != nil {
		t.Fatalf("Seal: %v", err)
	}

	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if st.Mode().Perm()&0o222 != 0 {
		t.Fatalf("expected sealed file to be read-only, got mode %o", st.Mode().Perm())
	}

	auditStart := time.Now()
	res, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile: %v", err)
	}
	if !res.ChainValid || !res.Signed || !res.SignatureValid || !res.Sealed {
		t.Fatalf("expected valid signed sealed archive, got valid=%v signed=%v sig=%v sealed=%v err=%s",
			res.ChainValid, res.Signed, res.SignatureValid, res.Sealed, res.ChainError)
	}
	if res.UncleanShutdown {
		t.Fatalf("expected UncleanShutdown=false after clean resume+seal")
	}
	if res.TotalScreenshots != totalTicks {
		t.Fatalf("expected %d screenshots, got %d", totalTicks, res.TotalScreenshots)
	}
	if res.ResumeCount != 2 {
		t.Fatalf("expected ResumeCount=2, got %d", res.ResumeCount)
	}
	if res.TamperAlertCount != 2 {
		t.Fatalf("expected TamperAlertCount=2, got %d", res.TamperAlertCount)
	}

	logStart := time.Now()
	logText, logAudit, err := BuildAILog(path)
	if err != nil {
		t.Fatalf("BuildAILog: %v", err)
	}
	if logAudit.RollNumber != "25CSAOA56" || len(logText) < 500 {
		t.Fatalf("unexpected AI log output: roll=%s len=%d", logAudit.RollNumber, len(logText))
	}
	if !strings.Contains(logText, "POWER_LOSS_RECOVERY") || !strings.Contains(logText, "auto_stop_140m") {
		t.Fatalf("AI log missing expected events")
	}

	t.Logf("140m stress: %d ticks (%d JPEG, %d dedup), size=%.2f MiB, write=%v, audit=%v, aiLog=%v (len=%d)",
		totalTicks, jpegFrames, unchangedFrames, float64(st.Size())/(1024*1024),
		time.Since(testStart), time.Since(auditStart), time.Since(logStart), len(logText))
}

func TestConcurrentWriterStress(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "25CSAOA59_Concurrent_conc.cdmn")
	t.Cleanup(func() { makeWritable(path) })

	now := time.Now().UTC().UnixMilli()
	w, err := Create(path, Record{
		WallUTCMs:  now,
		Name:       "Concurrent",
		RollNumber: "25CSAOA59",
		CFHandle:   "conc",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	const workers = 4
	const perWorker = 100
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)

	wg.Add(workers)
	for g := 0; g < workers; g++ {
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				err := w.Append(Record{
					Type:          TypeMetadata,
					WallUTCMs:     now + int64(gid*1000+i),
					MonoMs:        int64(i),
					ActiveWindow:  fmt.Sprintf("worker-%d-item-%d", gid, i),
					ActiveProcess: "test.exe",
				})
				if err != nil {
					errCh <- err
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Append error: %v", err)
	}

	if err := w.Seal("auto_stop_140m", now+10000, 10000); err != nil {
		t.Fatalf("Seal: %v", err)
	}

	const wantTotal = 1 + workers*perWorker + 1 // HEADER + 400 + SESSION_END
	var seen uint64
	var lastSeq uint64
	_, err = ReadAll(path, func(rec Record) error {
		if seen > 0 && rec.Seq != lastSeq+1 {
			return fmt.Errorf("non-contiguous seq: prev=%d cur=%d", lastSeq, rec.Seq)
		}
		lastSeq = rec.Seq
		seen++
		return nil
	})
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if seen != wantTotal {
		t.Fatalf("expected %d records, got %d", wantTotal, seen)
	}

	res, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile: %v", err)
	}
	if !res.ChainValid || !res.SignatureValid || res.TotalRecords != wantTotal {
		t.Fatalf("unexpected audit result: valid=%v sig=%v records=%d err=%s",
			res.ChainValid, res.SignatureValid, res.TotalRecords, res.ChainError)
	}
}

func makeValidTestArchive(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	now := time.Now().UTC().UnixMilli()
	w, err := Create(path, Record{
		WallUTCMs:  now,
		Name:       "Adv",
		RollNumber: "25CSAOA60",
		CFHandle:   "adv_cf",
	})
	if err != nil {
		t.Fatalf("Create %s: %v", name, err)
	}
	for i := 1; i <= 3; i++ {
		if err := w.Append(Record{
			Type:      TypeScreenshot,
			WallUTCMs: now + int64(i*5000),
			MonoMs:    int64(i * 5000),
			JPEGBytes: []byte{0xFF, 0xD8, byte(i), 0x01, 0x02, 0x03, 0xFF, 0xD9},
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if err := w.Seal("auto_stop_140m", now+20000, 20000); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	makeWritable(path)
	return path
}

func TestAdversarialTamperAndCorruption(t *testing.T) {
	dir := t.TempDir()
	pathA := makeValidTestArchive(t, dir, "25CSAOA60_Adv_a.cdmn")
	pathB := makeValidTestArchive(t, dir, "25CSAOA60_Adv_b.cdmn")

	origA, err := os.ReadFile(pathA)
	if err != nil {
		t.Fatalf("ReadFile A: %v", err)
	}
	origB, err := os.ReadFile(pathB)
	if err != nil {
		t.Fatalf("ReadFile B: %v", err)
	}

	assertRejected := func(label string, content []byte) {
		t.Helper()
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("%s panicked: %v", label, r)
			}
		}()
		p := filepath.Join(dir, fmt.Sprintf("adv_%s.cdmn", strings.ReplaceAll(label, " ", "_")))
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatalf("WriteFile %s: %v", label, err)
		}
		res, err := AuditFile(p)
		if err == nil && res.ChainValid {
			t.Fatalf("%s: expected rejection, got ChainValid=true", label)
		}
		// Also make sure ReadAll and BuildAILog never panic.
		_, _ = ReadAll(p, func(Record) error { return nil })
		_, _, _ = BuildAILog(p)
	}

	// 1. 0xFFFFFFFF length prefix after valid magic.
	huge := append([]byte(Magic), 0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3, 4)
	assertRejected("huge_len_prefix", huge)

	// 2. Bad magic header.
	badMagic := append([]byte(nil), origA...)
	badMagic[0] = 'X'
	assertRejected("bad_magic", badMagic)

	// 3. Empty, 1-byte, and random garbage files.
	assertRejected("empty", nil)
	assertRejected("one_byte", []byte{0x42})
	garbage := make([]byte, 4096)
	_, _ = io.ReadFull(rand.Reader, garbage)
	assertRejected("random_garbage", garbage)

	// 4. Flip bytes specifically inside frame 0's nonce, ciphertext, GCM tag, and Ed25519 signature.
	frame0Off := len(Magic)
	frame0Len := int(binary.BigEndian.Uint32(origA[frame0Off : frame0Off+4]))
	payloadStart := frame0Off + 4
	payloadEnd := payloadStart + frame0Len
	sigStart := payloadEnd - SignatureSize
	tagStart := sigStart - TagSize
	flipPoints := map[string]int{
		"flip_nonce":      payloadStart + 1,
		"flip_ciphertext": payloadStart + NonceSize + 5,
		"flip_gcm_tag":    tagStart + 3,
		"flip_ed25519sig": sigStart + 10,
	}
	for name, idx := range flipPoints {
		mut := append([]byte(nil), origA...)
		mut[idx] ^= 0x01
		assertRejected(name, mut)
	}

	// 5. Splice frame 0 from A with frames 1..end from B.
	spliced := make([]byte, 0, len(origA)+len(origB))
	spliced = append(spliced, origA[:payloadEnd]...)
	bFrame0Len := int(binary.BigEndian.Uint32(origB[frame0Off : frame0Off+4]))
	bFrame1Off := frame0Off + 4 + bFrame0Len
	spliced = append(spliced, origB[bFrame1Off:]...)
	assertRejected("spliced_archives", spliced)

	// 6. Truncate at every byte offset 0..64 — zero panics, none may appear completely valid+sealed.
	for off := 0; off <= 64 && off <= len(origA); off++ {
		func(offset int) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("trunc_%d panicked: %v", offset, r)
				}
			}()
			p := filepath.Join(dir, fmt.Sprintf("trunc_%d.cdmn", offset))
			if err := os.WriteFile(p, origA[:offset], 0o600); err != nil {
				t.Fatalf("WriteFile trunc_%d: %v", offset, err)
			}
			res, err := AuditFile(p)
			if err == nil && res.ChainValid && res.Sealed {
				t.Fatalf("trunc_%d unexpectedly reported ChainValid && Sealed", offset)
			}
			_, _ = ReadAll(p, func(Record) error { return nil })
			_, _, _ = OpenForResume(p)
		}(off)
	}

	// 7. Also verify anti-downgrade check: with runtime pubkey set, valid magic v1 must be rejected.
	pub, _ := VerifyPublicKey()
	aesHex := hex.EncodeToString(make([]byte, 32))
	_ = SetRuntimeKey(aesHex + ":" + hex.EncodeToString(pub))
	t.Cleanup(func() { _ = SetRuntimeKey("") })
	v1 := append([]byte(MagicV1), 0, 0, 0, 10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
	assertRejected("v1_downgrade", v1)
}
