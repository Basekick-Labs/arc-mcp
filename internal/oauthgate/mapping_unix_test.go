//go:build !windows

package oauthgate

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestMappingFilePermissions(t *testing.T) {
	for mode, ok := range map[os.FileMode]bool{0o600: true, 0o400: true, 0o640: true, 0o440: true, 0o644: false, 0o620: false, 0o604: false, 0o602: false, 0o660: false} {
		dir := t.TempDir()
		path := filepath.Join(dir, "m.json")
		writeMapping(t, path, "s", "t")
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadStore(path, testIssuer); (err == nil) != ok {
			t.Errorf("mode %04o: err %v, want ok=%v", mode, err, ok)
		}
	}
	for mode, ok := range map[os.FileMode]bool{0o700: true, 0o755: true, 0o775: false, 0o777: false, os.ModeSticky | 0o777: true, 0o757: false} {
		dir := filepath.Join(t.TempDir(), "d")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "m.json")
		writeMapping(t, path, "s", "t")
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadStore(path, testIssuer); (err == nil) != ok {
			t.Errorf("directory mode %04o: err %v, want ok=%v", mode, err, ok)
		}
		_ = os.Chmod(dir, 0o700)
	}
	// Through a symlink, as a Kubernetes Secret volume mounts it: the
	// directory of the link and of the file are both checked.
	safe := t.TempDir()
	target := filepath.Join(safe, "m.json")
	writeMapping(t, target, "s", "t")
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(open, "m.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStore(link, testIssuer); err != nil {
		t.Errorf("symlink in a safe directory refused: %v", err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStore(link, testIssuer); err == nil {
		t.Error("symlink in a world-writable directory accepted")
	}
	_ = os.Chmod(open, 0o700)
}

// The directory of the symlink's target is checked too.
func TestMappingTargetDirectoryChecked(t *testing.T) {
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(open, "m.json")
	writeMapping(t, target, "s", "t")
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(open, 0o700) })
	link := filepath.Join(t.TempDir(), "m.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStore(link, testIssuer); err == nil {
		t.Error("a target in a world-writable directory accepted through a symlink")
	}
}

// A FIFO in place of the file fails the reload at once (it is not a
// regular file) instead of blocking it.
func TestMappingFIFODoesNotBlock(t *testing.T) {
	_ = captureLog(t)
	path := filepath.Join(t.TempDir(), "m.json")
	writeMapping(t, path, "s", "t")
	s, err := LoadStore(path, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	done := make(chan struct{})
	go func() { s.Reload(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO blocked the reload")
	}
	if _, ok := s.Lookup("s"); !ok {
		t.Error("a FIFO unmapped everyone at once (it is a broken file, not a missing one)")
	}
}

// otherOwner is a FileInfo of path whose owner is another uid.
type otherOwner struct {
	os.FileInfo
	uid uint32
}

func (o otherOwner) Sys() any { return &syscall.Stat_t{Uid: o.uid} }

// The file must belong to this process's user or to root.
func TestMappingFileOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.json")
	writeMapping(t, path, "s", "t")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	me := uint32(os.Geteuid()) //nolint:gosec // a uid fits
	for uid, ok := range map[uint32]bool{me: true, 0: true, me + 1: false} {
		if err := checkFile(path, otherOwner{fi, uid}); (err == nil) != ok {
			t.Errorf("owner uid %d: err %v, want ok=%v", uid, err, ok)
		}
	}
}
