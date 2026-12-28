package format

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRoundTripAndSeal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, BuildOutputFilename("22CS001", "Alice Doe", "alice_cp"))

	startMs := time.Now().UTC().UnixMilli()
	w, err := Create(path, Record{
		WallUTCMs:         startMs,
		MonoMs:            0,
		Name:              "Alice Doe",
		RollNumber:        "22CS001",
		CFHandle:          "alice_cp",
		TargetDurationSec: 8400,
		OS:                "windows",
		Arch:              "amd64",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := w.Append(Record{
		Type:         TypeScreenshot,
		WallUTCMs:    startMs + 5000,
		MonoMs:       5000,
		JPEGBytes:    []byte("fake-jpeg-bytes"),
		Width:        1280,
		Height:       720,
		DisplayCount: 1,
	}); err != nil {
		t.Fatalf("Append screenshot: %v", err)
	}
	if err := w.Append(Record{
		Type:           TypeClipboard,
		WallUTCMs:      startMs + 7000,
		MonoMs:         7000,
		ClipboardLen:   250,
		ClipboardLines: 12,
		ClipboardHash:  HashStringSHA256("code"),
		ClipboardText:  "int main() { return 0; }",
	}); err != nil {
		t.Fatalf("Append clipboard: %v", err)
	}
	if err := w.Seal("auto_stop_140m", startMs+10000, 10000); err != nil {
		t.Fatalf("Seal: %v", err)
	}

	res, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile: %v", err)
	}
	if !res.ChainValid {
		t.Fatalf("expected valid chain, got err=%s", res.ChainError)
	}
	if !res.Sealed || res.EndReason != "auto_stop_140m" {
		t.Fatalf("expected sealed session, got sealed=%v reason=%s", res.Sealed, res.EndReason)
	}
	if !res.FilenameMatches {
		t.Fatalf("expected filename match for %s", res.Filename)
	}
	if res.TotalScreenshots != 1 || res.LargeClipboardCount != 1 {
		t.Fatalf("unexpected counts: screenshots=%d largeClip=%d", res.TotalScreenshots, res.LargeClipboardCount)
	}
}

func TestTamperDetection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "22CS002_Bob_bobcp.cdmn")

	startMs := time.Now().UTC().UnixMilli()
	w, err := Create(path, Record{
		WallUTCMs:  startMs,
		Name:       "Bob",
		RollNumber: "22CS002",
		CFHandle:   "bobcp",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	for i := 1; i <= 5; i++ {
		if err := w.Append(Record{
			Type:      TypeScreenshot,
			WallUTCMs: startMs + int64(i*5000),
			MonoMs:    int64(i * 5000),
			JPEGBytes: []byte("frame-data"),
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if err := w.Seal("manual_stop", startMs+30000, 30000); err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Flip 1 byte in the middle of the file.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	data[len(data)/2] ^= 0xFF
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	res, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile: %v", err)
	}
	if res.ChainValid {
		t.Fatalf("expected broken chain after flipping a byte")
	}
}

func TestPowerCutResume(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "22CS003_Carol_carol.cdmn")

	startMs := time.Now().UTC().UnixMilli()
	w, err := Create(path, Record{
		WallUTCMs:         startMs,
		MonoMs:            0,
		Name:              "Carol",
		RollNumber:        "22CS003",
		CFHandle:          "carol",
		TargetDurationSec: 8400,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := w.Append(Record{
		Type:      TypeScreenshot,
		WallUTCMs: startMs + 5000,
		MonoMs:    5000,
		JPEGBytes: []byte("before-crash"),
	}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	// Simulate abrupt crash (no Seal).
	_ = w.Close()

	// Append garbage partial trailing bytes as if power died mid-write.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	partial := []byte{0x00, 0x00, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF}
	if _, err := f.Write(partial); err != nil {
		t.Fatalf("write partial: %v", err)
	}
	_ = f.Close()

	// First audit without resume should see UncleanShutdown and still keep chain valid up to crash.
	preAudit, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile pre-resume: %v", err)
	}
	if !preAudit.ChainValid || !preAudit.UncleanShutdown || preAudit.TrailingCorruptBytes != int64(len(partial)) {
		t.Fatalf("unexpected pre-resume audit: %+v", preAudit)
	}

	// Resume session: truncates partial bytes and continues chain.
	rw, info, err := OpenForResume(path)
	if err != nil {
		t.Fatalf("OpenForResume: %v", err)
	}
	if info.AlreadySealed {
		t.Fatalf("expected unsealed session")
	}
	if info.TruncatedBytes != int64(len(partial)) {
		t.Fatalf("expected %d truncated bytes, got %d", len(partial), info.TruncatedBytes)
	}

	resumeMs := startMs + 25000
	if err := rw.Append(Record{
		Type:           TypeSessionResumed,
		WallUTCMs:      resumeMs,
		MonoMs:         0,
		DowntimeSec:    20,
		TruncatedBytes: info.TruncatedBytes,
	}); err != nil {
		t.Fatalf("Append resume: %v", err)
	}
	if err := rw.Append(Record{
		Type:      TypeScreenshot,
		WallUTCMs: resumeMs + 5000,
		MonoMs:    5000,
		JPEGBytes: []byte("after-crash"),
	}); err != nil {
		t.Fatalf("Append after resume: %v", err)
	}
	if err := rw.Seal("auto_stop_140m", resumeMs+10000, 10000); err != nil {
		t.Fatalf("Seal: %v", err)
	}

	postAudit, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile post-resume: %v", err)
	}
	if !postAudit.ChainValid || postAudit.UncleanShutdown || !postAudit.Sealed {
		t.Fatalf("expected clean sealed chain after resume, got %+v", postAudit)
	}
	if postAudit.ResumeCount != 1 || postAudit.TotalScreenshots != 2 {
		t.Fatalf("unexpected post-resume counts: resumes=%d screenshots=%d", postAudit.ResumeCount, postAudit.TotalScreenshots)
	}
}

func TestRuntimeKeyOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "25CSAOA56_KeyTest_keycp.cdmn")

	keyA := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	keyB := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	t.Cleanup(func() {
		_ = SetRuntimeKey("")
	})

	if err := SetRuntimeKey("not-hex"); err == nil {
		t.Fatalf("expected error for invalid hex key")
	}
	if err := SetRuntimeKey("abcd"); err == nil {
		t.Fatalf("expected error for short key")
	}
	if err := SetRuntimeKey(keyA); err != nil {
		t.Fatalf("SetRuntimeKey(keyA): %v", err)
	}

	now := time.Now().UTC().UnixMilli()
	w, err := Create(path, Record{
		WallUTCMs:  now,
		Name:       "KeyTest",
		RollNumber: "25CSAOA56",
		CFHandle:   "keycp",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := w.Seal("auto_stop_140m", now+5000, 5000); err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Wrong runtime key must fail decryption / chain validation.
	if err := SetRuntimeKey(keyB); err != nil {
		t.Fatalf("SetRuntimeKey(keyB): %v", err)
	}
	badRes, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile wrong key: %v", err)
	}
	if badRes.ChainValid {
		t.Fatalf("expected broken/failed decryption with wrong runtime key")
	}

	// Matching runtime key must succeed.
	if err := SetRuntimeKey(keyA); err != nil {
		t.Fatalf("SetRuntimeKey(keyA): %v", err)
	}
	goodRes, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile right key: %v", err)
	}
	if !goodRes.ChainValid || !goodRes.Sealed || goodRes.RollNumber != "25CSAOA56" {
		t.Fatalf("expected valid audit with matching runtime key, got %+v", goodRes)
	}
}

func TestClearRuntimeKey(t *testing.T) {
	keyA := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := SetRuntimeKey(keyA); err != nil {
		t.Fatalf("SetRuntimeKey: %v", err)
	}
	ClearRuntimeKey()
	runtimeKeyMu.RLock()
	wiped := runtimeKey == nil
	runtimeKeyMu.RUnlock()
	if !wiped {
		t.Fatalf("expected runtimeKey to be nil after ClearRuntimeKey")
	}
}
