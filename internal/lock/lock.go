package lock

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const lockFilename = "codemon.lock"

type lockData struct {
	PID int    `json:"pid"`
	URL string `json:"url"`
}

// Lock manages the single-instance lock file.
type Lock struct {
	path string
}

// CheckExisting returns the URL of an already-running CodeMon instance if alive.
func CheckExisting(dir string) (string, bool) {
	path := filepath.Join(dir, lockFilename)
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	var data lockData
	if err := json.Unmarshal(raw, &data); err != nil || data.URL == "" {
		return "", false
	}
	client := &http.Client{Timeout: 500 * time.Millisecond}
	resp, err := client.Get(data.URL + "/api/ping")
	if err != nil {
		return "", false
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return data.URL, true
	}
	return "", false
}

// Acquire writes the lock file for this running instance.
func Acquire(dir, url string) (*Lock, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, lockFilename)
	data := lockData{
		PID: os.Getpid(),
		URL: url,
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, err
	}
	return &Lock{path: path}, nil
}

// Release removes the lock file.
func (l *Lock) Release() {
	if l == nil || l.path == "" {
		return
	}
	_ = os.Remove(l.path)
}
