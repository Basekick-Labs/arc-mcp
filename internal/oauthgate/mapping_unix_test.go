//go:build !windows

package oauthgate

import (
	"os"
	"path/filepath"
	"testing"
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
