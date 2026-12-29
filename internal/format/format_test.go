package format

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeWritable(path string) {
	_ = os.Chmod(path, 0o600)
}

func TestRoundTripAndSeal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, BuildOutputFilename("25CSAOA56", "Alice Doe", "alice_cp"))

	startMs := time.Now().UTC().UnixMilli()
	w, err := Create(path, Record{
		WallUTCMs:         startMs,
		MonoMs:            0,
		Name:              "Alice Doe",
		RollNumber:        "25CSAOA56",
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
	t.Cleanup(func() { makeWritable(path) })

	res, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile: %v", err)
	}
	if !res.ChainValid || !res.Signed || !res.SignatureValid || res.FileSHA256 == "" {
		t.Fatalf("expected valid signed v2 chain, got valid=%v signed=%v sigValid=%v sha=%s err=%s",
			res.ChainValid, res.Signed, res.SignatureValid, res.FileSHA256, res.ChainError)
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
	path := filepath.Join(dir, "25CSAOA57_Bob_bobcp.cdmn")

	startMs := time.Now().UTC().UnixMilli()
	w, err := Create(path, Record{
		WallUTCMs:  startMs,
		Name:       "Bob",
		RollNumber: "25CSAOA57",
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
	if err := w.Seal("auto_stop_140m", startMs+30000, 30000); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	makeWritable(path)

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
	if res.ChainValid || res.SignatureValid {
		t.Fatalf("expected broken chain and invalid signature after flipping a byte")
	}
}

func TestPowerCutResume(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "25CSAOA58_Carol_carol.cdmn")

	startMs := time.Now().UTC().UnixMilli()
	w, err := Create(path, Record{
		WallUTCMs:         startMs,
		MonoMs:            0,
		Name:              "Carol",
		RollNumber:        "25CSAOA58",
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
	_ = w.Close()

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	partial := []byte{0x00, 0x00, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF}
	if _, err := f.Write(partial); err != nil {
		t.Fatalf("write partial: %v", err)
	}
	_ = f.Close()

	preAudit, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile pre-resume: %v", err)
	}
	if !preAudit.ChainValid || !preAudit.SignatureValid || !preAudit.UncleanShutdown || preAudit.TrailingCorruptBytes != int64(len(partial)) {
		t.Fatalf("unexpected pre-resume audit: %+v", preAudit)
	}

	rw, info, err := OpenForResume(path)
	if err != nil {
		t.Fatalf("OpenForResume: %v", err)
	}
	if info.AlreadySealed || info.TruncatedBytes != int64(len(partial)) {
		t.Fatalf("unexpected ResumeInfo: %+v", info)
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
	t.Cleanup(func() { makeWritable(path) })

	postAudit, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile post-resume: %v", err)
	}
	if !postAudit.ChainValid || !postAudit.SignatureValid || postAudit.UncleanShutdown || !postAudit.Sealed {
		t.Fatalf("expected clean signed sealed chain after resume, got %+v", postAudit)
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
	pub, _ := VerifyPublicKey()
	adminKeyA := keyA + ":" + hex.EncodeToString(pub)
	adminKeyB := keyB + ":" + hex.EncodeToString(pub)

	t.Cleanup(func() {
		_ = SetRuntimeKey("")
		makeWritable(path)
	})

	if err := SetRuntimeKey("not-hex"); err == nil {
		t.Fatalf("expected error for invalid hex key")
	}
	if err := SetRuntimeKey("abcd"); err == nil {
		t.Fatalf("expected error for short key")
	}
	if err := SetRuntimeKey(adminKeyA); err != nil {
		t.Fatalf("SetRuntimeKey(adminKeyA): %v", err)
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

	if err := SetRuntimeKey(adminKeyB); err != nil {
		t.Fatalf("SetRuntimeKey(adminKeyB): %v", err)
	}
	badRes, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile wrong key: %v", err)
	}
	if badRes.ChainValid {
		t.Fatalf("expected broken/failed decryption with wrong runtime key")
	}

	if err := SetRuntimeKey(adminKeyA); err != nil {
		t.Fatalf("SetRuntimeKey(adminKeyA): %v", err)
	}
	goodRes, err := AuditFile(path)
	if err != nil {
		t.Fatalf("AuditFile right key: %v", err)
	}
	if !goodRes.ChainValid || !goodRes.SignatureValid || !goodRes.Sealed || goodRes.RollNumber != "25CSAOA56" {
		t.Fatalf("expected valid signed audit with matching runtime key, got %+v", goodRes)
	}
}

func TestClearRuntimeKey(t *testing.T) {
	keyA := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	pub, _ := VerifyPublicKey()
	if err := SetRuntimeKey(keyA + ":" + hex.EncodeToString(pub)); err != nil {
		t.Fatalf("SetRuntimeKey: %v", err)
	}
	ClearRuntimeKey()
	runtimeKeyMu.RLock()
	wiped := runtimeKey == nil && runtimeVerifyPub == nil
	runtimeKeyMu.RUnlock()
	if !wiped {
		t.Fatalf("expected both runtimeKey and runtimeVerifyPub to be nil after ClearRuntimeKey")
	}
}

func TestAdminCannotForgeWithAdminKey(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "25CSAOA56_Alice_alice.cdmn")
	forgedPath := filepath.Join(dir, "25CSAOA56_Alice_forged.cdmn")
	downgradePath := filepath.Join(dir, "25CSAOA56_Alice_v1.cdmn")

	aesHex := "1111111111111111111111111111111111111111111111111111111111111111"
	pub, _ := VerifyPublicKey()
	adminViewKey := aesHex + ":" + hex.EncodeToString(pub)
	t.Cleanup(func() {
		_ = SetRuntimeKey("")
		makeWritable(goodPath)
	})

	if err := SetRuntimeKey(adminViewKey); err != nil {
		t.Fatalf("SetRuntimeKey: %v", err)
	}

	now := time.Now().UTC().UnixMilli()
	w, err := Create(goodPath, Record{
		WallUTCMs:  now,
		Name:       "Alice",
		RollNumber: "25CSAOA56",
		CFHandle:   "alice",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := w.Seal("auto_stop_140m", now+5000, 5000); err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// 1. Admin audit is read-only and leaves file SHA-256 identical.
	res1, err := AuditFile(goodPath)
	if err != nil || !res1.ChainValid || !res1.SignatureValid || !res1.Signed {
		t.Fatalf("expected valid signed audit, got res=%+v err=%v", res1, err)
	}
	res2, err := AuditFile(goodPath)
	if err != nil || res2.FileSHA256 != res1.FileSHA256 {
		t.Fatalf("file hash changed after read-only audit!")
	}

	// 2. Rogue admin with AES key re-encrypts a forged HEADER frame using a rogue Ed25519 key.
	_, roguePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey rogue: %v", err)
	}
	aead, err := newAEAD()
	if err != nil {
		t.Fatalf("newAEAD: %v", err)
	}
	forgedRec := Record{
		Seq:        0,
		Type:       TypeHeader,
		WallUTCMs:  now,
		PrevHash:   GenesisHash,
		Name:       "Mallory",
		RollNumber: "25CSAOA56",
		CFHandle:   "forged",
	}
	forgedFrame, err := encodeFrameV2(aead, roguePriv, forgedRec)
	if err != nil {
		t.Fatalf("encodeFrameV2 rogue: %v", err)
	}
	if err := os.WriteFile(forgedPath, append([]byte(Magic), forgedFrame...), 0o600); err != nil {
		t.Fatalf("write forgedPath: %v", err)
	}
	forgedRes, err := AuditFile(forgedPath)
	if err != nil {
		t.Fatalf("AuditFile forged: %v", err)
	}
	if forgedRes.ChainValid || forgedRes.SignatureValid {
		t.Fatalf("expected forged frame signed with rogue key to be rejected! got %+v", forgedRes)
	}

	// 3. Rogue admin strips signature and downgrades header to unsigned CDMN\x01.
	bodyLen := int(binary.BigEndian.Uint32(forgedFrame[:4])) + 4
	downgraded := append([]byte(MagicV1), forgedFrame[:bodyLen]...)
	if err := os.WriteFile(downgradePath, downgraded, 0o600); err != nil {
		t.Fatalf("write downgradePath: %v", err)
	}
	dgRes, err := AuditFile(downgradePath)
	if err != nil {
		t.Fatalf("AuditFile downgrade: %v", err)
	}
	if dgRes.ChainValid || dgRes.SignatureValid {
		t.Fatalf("expected unsigned v1 downgrade to be rejected when verify pubkey is set! got %+v", dgRes)
	}
}

func TestEnsureFilePresentRecovery(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "25CSAOA56_Recover_rec.cdmn")
	movedPath := filepath.Join(dir, "moved_away.cdmn")

	now := time.Now().UTC().UnixMilli()
	w, err := Create(path, Record{
		WallUTCMs:  now,
		Name:       "Recover",
		RollNumber: "25CSAOA56",
		CFHandle:   "rec",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := w.Append(Record{
		Type:      TypeScreenshot,
		WallUTCMs: now + 5000,
		MonoMs:    5000,
		JPEGBytes: []byte("kept-bytes"),
	}); err != nil {
		_ = w.Close()
		t.Fatalf("Append: %v", err)
	}

	// On POSIX (macOS/Linux), renaming/unlinking an open file succeeds and EnsureFilePresent restores it.
	// On Windows, the OS itself blocks renaming/deleting the open .cdmn file; we verify the lock and
	// point w.path at a missing destination to exercise the exact same FD restoration code path.
	targetPath := path
	if err := os.Rename(path, movedPath); err != nil {
		targetPath = filepath.Join(dir, "restored_after_unlink.cdmn")
		w.path = targetPath
	}

	recovered, err := w.EnsureFilePresent()
	if err != nil {
		_ = w.Close()
		t.Fatalf("EnsureFilePresent: %v", err)
	}
	if !recovered {
		_ = w.Close()
		t.Fatalf("expected EnsureFilePresent to detect missing file and recover it")
	}
	if err := w.Append(Record{
		Type:        TypeTamperAlert,
		WallUTCMs:   now + 6000,
		MonoMs:      6000,
		AlertReason: "OUTPUT_FILE_DELETED_AND_RESTORED",
	}); err != nil {
		_ = w.Close()
		t.Fatalf("Append tamper alert: %v", err)
	}
	if err := w.Seal("auto_stop_140m", now+10000, 10000); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	t.Cleanup(func() {
		makeWritable(path)
		makeWritable(targetPath)
	})

	res, err := AuditFile(targetPath)
	if err != nil {
		t.Fatalf("AuditFile: %v", err)
	}
	if !res.ChainValid || !res.SignatureValid || !res.Sealed {
		t.Fatalf("expected intact signed chain after recovery, got %+v", res)
	}
	if res.TamperAlertCount != 1 || res.TotalScreenshots != 1 {
		t.Fatalf("unexpected counts after recovery: alerts=%d screenshots=%d", res.TamperAlertCount, res.TotalScreenshots)
	}
}

func TestBuildAILog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "25CSAOA56_LogTest_logcp.cdmn")

	now := time.Now().UTC().UnixMilli()
	w, err := Create(path, Record{
		WallUTCMs:  now,
		Name:       "LogTest",
		RollNumber: "25CSAOA56",
		CFHandle:   "logcp",
		OS:         "windows",
		Arch:       "amd64",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := w.Append(Record{
		Type:          TypeMetadata,
		WallUTCMs:     now + 1000,
		MonoMs:        1000,
		ActiveProcess: "code.exe",
		ActiveWindow:  "sol.cpp - VS Code",
		Processes:     []string{"code.exe", "explorer.exe"},
	}); err != nil {
		t.Fatalf("Append meta 1: %v", err)
	}
	if err := w.Append(Record{
		Type:           TypeScreenshot,
		WallUTCMs:      now + 5000,
		MonoMs:         5000,
		JPEGBytes:      []byte("SECRET_JPEG_BINARY_MARKER_XYZ"),
		ActiveProcess:  "chrome.exe",
		ActiveWindow:   "Codeforces Round",
		ClipboardLen:   28,
		ClipboardLines: 1,
		ClipboardHash:  HashStringSHA256("for(int i=0;i<n;i++) cin>>a;"),
		ClipboardText:  "for(int i=0;i<n;i++) cin>>a;",
	}); err != nil {
		t.Fatalf("Append screenshot: %v", err)
	}
	if err := w.Append(Record{
		Type:          TypeMetadata,
		WallUTCMs:     now + 20000,
		MonoMs:        20000,
		ActiveProcess: "chrome.exe",
		ActiveWindow:  "Codeforces Round",
		Processes:     []string{"code.exe", "explorer.exe", "discord.exe"},
	}); err != nil {
		t.Fatalf("Append meta 2: %v", err)
	}
	if err := w.Append(Record{
		Type:        TypeTamperAlert,
		WallUTCMs:   now + 22000,
		MonoMs:      22000,
		AlertReason: "EXECUTABLE_DELETED_MID_RECORDING",
	}); err != nil {
		t.Fatalf("Append tamper alert: %v", err)
	}
	if err := w.Seal("auto_stop_140m", now+25000, 25000); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	t.Cleanup(func() { makeWritable(path) })

	logText, audit, err := BuildAILog(path)
	if err != nil {
		t.Fatalf("BuildAILog: %v", err)
	}
	if audit == nil || !audit.ChainValid || !audit.SignatureValid {
		t.Fatalf("expected valid signed audit, got %+v", audit)
	}
	for _, want := range []string{
		"=== CODEMON FORENSIC AUDIT LOG ===",
		"=== ACTIVE WINDOW TIME BREAKDOWN ===",
		"=== PROCESS ACTIVITY ===",
		"=== CHRONOLOGICAL EVENT TIMELINE ===",
		"25CSAOA56",
		"WINDOW_SWITCH",
		"discord.exe",
		"for(int i=0;i<n;i++) cin>>a;",
		"TAMPER_ALERT reason=EXECUTABLE_DELETED_MID_RECORDING",
	} {
		if !strings.Contains(logText, want) {
			t.Fatalf("expected AI log to contain %q\n---LOG---\n%s", want, logText)
		}
	}
	if strings.Contains(logText, "SECRET_JPEG_BINARY_MARKER_XYZ") {
		t.Fatalf("AI log must NOT contain raw JPEG bytes!")
	}
}
