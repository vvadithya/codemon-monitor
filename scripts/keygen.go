//go:build ignore

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
)

// Generates a paired contest key set:
//   - .contest-key       -> <64-hex AES-256 key>:<64-hex Ed25519 PUBLIC verify key>  (safe to share with read-only admins)
//   - .contest-sign.key  -> <128-hex Ed25519 PRIVATE signing key>                     (embedded ONLY in participant binaries; NEVER share with admins)
func main() {
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		fmt.Fprintf(os.Stderr, "generate AES key: %v\n", err)
		os.Exit(1)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate Ed25519 keypair: %v\n", err)
		os.Exit(1)
	}

	adminKeyLine := hex.EncodeToString(aesKey) + ":" + hex.EncodeToString(pub)
	if err := os.WriteFile(".contest-key", []byte(adminKeyLine), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write .contest-key: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(".contest-sign.key", []byte(hex.EncodeToString(priv)), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write .contest-sign.key: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Generated paired AES-256 + Ed25519 contest keys:")
	fmt.Println("  .contest-key       (admin view-only key: AES-256 + Ed25519 PUBLIC verify key)")
	fmt.Println("  .contest-sign.key  (participant signing key: Ed25519 PRIVATE key — NEVER share with admins!)")
}
