//go:build ignore

package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Small cross-platform packager that preserves Unix 0755 executable permissions
// inside .zip (macOS) and .tar.gz (Linux) archives when built on Windows.
func main() {
	if len(os.Args) != 4 {
		fmt.Println("Usage: go run scripts/pack.go <zip|targz> <srcBinary> <dstArchive>")
		os.Exit(1)
	}
	mode, src, dst := os.Args[1], os.Args[2], os.Args[3]
	switch mode {
	case "zip":
		if err := packZip(src, dst); err != nil {
			fmt.Fprintf(os.Stderr, "pack zip failed: %v\n", err)
			os.Exit(1)
		}
	case "targz":
		if err := packTarGz(src, dst); err != nil {
			fmt.Fprintf(os.Stderr, "pack tar.gz failed: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q\n", mode)
		os.Exit(1)
	}
}

func packZip(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	zw := zip.NewWriter(out)
	hdr, err := zip.FileInfoHeader(st)
	if err != nil {
		return err
	}
	hdr.Name = filepath.Base(src)
	hdr.Method = zip.Deflate
	hdr.SetMode(0o755)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, in); err != nil {
		return err
	}
	return zw.Close()
}

func packTarGz(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	gzw := gzip.NewWriter(out)
	defer gzw.Close()
	tw := tar.NewWriter(gzw)
	defer tw.Close()

	hdr := &tar.Header{
		Name: filepath.Base(src),
		Mode: 0o755,
		Size: st.Size(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.Copy(tw, in)
	return err
}
