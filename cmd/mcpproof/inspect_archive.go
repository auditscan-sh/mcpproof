package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/auditscan-sh/mcpproof/internal/policypack"
)

// zipDirectoryForInspect builds a deterministic zip archive of a local skill
// or MCP directory for upload to AuditScan /v1/inspect. Build caches and VCS
// metadata are skipped, matching the local preflight scanner.
func zipDirectoryForInspect(dir string) ([]byte, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	total := int64(0)
	const maxFileBytes = 8 << 20
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", ".venv", "__pycache__":
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if fi.Size() > maxFileBytes {
			return fmt.Errorf("file %s exceeds %d bytes for inspection upload", filepath.ToSlash(rel), maxFileBytes)
		}
		total += fi.Size()
		if total > policypack.MaxInspectArchiveBytes {
			return errors.New("directory exceeds inspection upload size limit")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		hdr := &zip.FileHeader{
			Name:     filepath.ToSlash(rel),
			Method:   zip.Deflate,
			Modified: time.Unix(0, 0).UTC(),
		}
		hdr.SetMode(fi.Mode())
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if buf.Len() == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	return buf.Bytes(), nil
}
