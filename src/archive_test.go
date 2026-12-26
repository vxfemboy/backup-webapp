package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestArchiveFileContents(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backup filenames contain colons")
	}
	old := config.Backup
	t.Cleanup(func() { config.Backup = old })
	dir := t.TempDir()
	config.Backup.Dirs = []string{dir}
	config.Backup.BackupPrefix = "test"
	files := map[string][]byte{
		"a-large": bytes.Repeat([]byte("archive"), 10000),
		"b-empty": nil,
		"c-small": []byte("end"),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, mode := range []string{"direct", "progress"} {
		t.Run(mode, func(t *testing.T) {
			config.Backup.StoragePath = t.TempDir()
			var filename string
			var err error
			if mode == "progress" {
				filename, err = createBackupWithProgress(make(chan BackupProgress, 2), make(chan struct{}))
			} else {
				filename, err = createBackup()
			}
			if err != nil {
				t.Fatal(err)
			}

			f, err := os.Open(filepath.Join(config.Backup.StoragePath, filename))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			gz, err := gzip.NewReader(f)
			if err != nil {
				t.Fatal(err)
			}
			defer gz.Close()
			tr := tar.NewReader(gz)
			if h, err := tr.Next(); err != nil || h.Typeflag != tar.TypeDir {
				t.Fatalf("expected directory, got %v, %v", h, err)
			}
			for _, name := range []string{"a-large", "b-empty", "c-small"} {
				h, err := tr.Next()
				if err != nil || h.Name != filepath.Join(filepath.Base(dir), name) {
					t.Fatalf("expected %s, got %v, %v", name, h, err)
				}
				if got, err := io.ReadAll(tr); err != nil || !bytes.Equal(got, files[name]) {
					t.Fatalf("incorrect contents for %s: %v", name, err)
				}
			}
			if _, err := tr.Next(); err != io.EOF {
				t.Fatalf("expected end of archive, got %v", err)
			}
		})
	}
}

func TestCopyArchiveFileErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	tw := tar.NewWriter(io.Discard)
	buf := make([]byte, archiveBufferSize)
	if err := copyArchiveFile(tw, path, buf); err == nil || !strings.HasPrefix(err.Error(), "failed to open file: ") {
		t.Fatalf("expected open failure, got %v", err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "file", Size: 1}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("grew"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyArchiveFile(tw, path, buf); err == nil || !strings.Contains(err.Error(), tar.ErrWriteTooLong.Error()) {
		t.Fatalf("expected oversize write error, got %v", err)
	}
}
