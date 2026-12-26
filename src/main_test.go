package main

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/synctest"
	"time"
)

func TestBackupSnapshotsAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &BackupManager{activeBackups: make(map[string]*BackupState)}
		id := manager.StartBackup().ID
		manager.UpdateBackup(id, "sample.tar.gz", 0, "starting")
		active := manager.GetActiveBackup()
		manager.UpdateBackup(id, "sample.tar.gz", 100, "completed")
		if active == nil || active.Status != "starting" || active.Percentage != 0 {
			t.Fatalf("previous snapshot changed: %+v", active)
		}
		if manager.GetActiveBackup() != nil {
			t.Fatal("completed backup still active")
		}
		time.Sleep(5*time.Minute - time.Nanosecond)
		if state := manager.GetBackup(id); state == nil || state.Status != "completed" {
			t.Fatalf("completed backup expired early: %+v", state)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if manager.GetBackup(id) != nil {
			t.Fatal("completed backup did not expire")
		}
	})
}

func TestFailedBackupStream(t *testing.T) {
	oldManager, oldPath := backupManager, config.Backup.StoragePath
	defer func() { backupManager, config.Backup.StoragePath = oldManager, oldPath }()
	config.Backup.StoragePath = filepath.Join(t.TempDir(), "missing")

	for _, mode := range []string{"slow", "disconnected"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				backupManager = &BackupManager{activeBackups: make(map[string]*BackupState)}
				events := make(chan BackupProgress, 1)
				done := make(chan struct{})
				go streamBackup(events, done)
				synctest.Wait() // The starting event fills the queue.
				if len(events) != 1 || backupManager.GetActiveBackup() != nil {
					t.Fatal("failed backup still active or missing start event")
				}
				if mode == "disconnected" {
					close(done)
					synctest.Wait()
				}
				start := <-events
				if start.Status != "starting" {
					t.Fatalf("unexpected first event: %+v", start)
				}
				if mode == "slow" {
					if event := <-events; event.Status != "error" || event.Filename == "" {
						t.Fatalf("missing error event: %+v", event)
					}
				}
				if _, ok := <-events; ok {
					t.Fatal("unexpected event after stream ended")
				}
				backupManager.mu.RLock()
				var ids []string
				for id := range backupManager.activeBackups {
					ids = append(ids, id)
				}
				backupManager.mu.RUnlock()
				if len(ids) != 1 {
					t.Fatalf("expected one failed job, got %d", len(ids))
				}
				job := backupManager.GetBackup(ids[0])
				if job == nil || job.Status != "error" || job.Filename != start.Filename {
					t.Fatalf("failed job: %+v", job)
				}
				time.Sleep(5 * time.Minute)
				synctest.Wait()
				if backupManager.GetBackup(ids[0]) != nil {
					t.Fatal("failed job did not expire")
				}
			})
		})
	}
}

func TestSuccessfulBackupStream(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("archive timestamps contain colons, which Windows filenames cannot contain")
	}
	oldManager, oldBackup := backupManager, config.Backup
	defer func() { backupManager, config.Backup = oldManager, oldBackup }()
	src := t.TempDir()
	const payload = "synthetic backup contents\n"
	if err := os.WriteFile(filepath.Join(src, "sample.txt"), []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}
	config.Backup.Dirs = []string{src}
	config.Backup.BackupPrefix = "test"

	for _, mode := range []string{"slow", "disconnected"} {
		t.Run(mode, func(t *testing.T) {
			dst := t.TempDir()
			config.Backup.StoragePath = dst
			var filename string
			synctest.Test(t, func(t *testing.T) {
				backupManager = &BackupManager{activeBackups: make(map[string]*BackupState)}
				events := make(chan BackupProgress)
				done := make(chan struct{})
				go streamBackup(events, done)
				synctest.Wait() // No reader yet, so the starting event is blocked.
				if mode == "disconnected" {
					close(done)
				} else {
					start := <-events
					if start.Status != "starting" {
						t.Fatalf("unexpected first event: %+v", start)
					}
					filename = start.Filename
				}
				synctest.Wait()
				if mode == "slow" {
					final := <-events
					if final.Status != "completed" || final.Percentage != 100 || final.Filename != filename {
						t.Fatalf("unexpected final event: %+v", final)
					}
				}
				if _, ok := <-events; ok || backupManager.GetActiveBackup() != nil {
					t.Fatal("backup did not finish")
				}
			})

			files, err := os.ReadDir(dst)
			if err != nil || len(files) != 1 || (mode == "slow" && files[0].Name() != filename) {
				t.Fatalf("unexpected archives: %v, %v", files, err)
			}
			checkArchive(t, filepath.Join(dst, files[0].Name()), filepath.Join(filepath.Base(src), "sample.txt"), payload)
		})
	}
}

func checkArchive(t *testing.T, path, name, payload string) {
	t.Helper()
	f, err := os.Open(path)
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
	if dir, err := tr.Next(); err != nil || dir.Typeflag != tar.TypeDir {
		t.Fatalf("expected directory: %v, %v", dir, err)
	}
	if file, err := tr.Next(); err != nil || file.Name != name || file.Typeflag != tar.TypeReg {
		t.Fatalf("expected %q: %v, %v", name, file, err)
	}
	if got, err := io.ReadAll(tr); err != nil || string(got) != payload {
		t.Fatalf("unexpected file contents: %q, %v", got, err)
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Fatalf("expected end of archive: %v", err)
	}
	if _, err := io.Copy(io.Discard, gz); err != nil {
		t.Fatal(err)
	}
}
