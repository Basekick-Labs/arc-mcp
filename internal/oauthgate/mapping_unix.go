//go:build !windows

package oauthgate

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openFile opens path without blocking on a FIFO or a device (the regular
// file check then refuses it) and without leaking it into a child.
func openFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0) //nolint:gosec // #nosec G304 -- the operator's --oauth-mapping-file
}

// checkFile refuses a mapping file others could read or change: any
// permission for others, write for the group, an owner that is neither
// this process's user nor root, or a parent directory (after symlinks)
// that the group or others can write to without the sticky bit, where the
// file could be swapped. Group read is allowed: Kubernetes mounts a Secret
// with at least 0440 when the pod has an fsGroup.
func checkFile(path string, fi os.FileInfo) error {
	mode := fi.Mode().Perm()
	if mode&0o007 != 0 || mode&0o020 != 0 {
		return fmt.Errorf("the mapping file %s has mode %04o: others must have no access and the group no write (chmod 600, or 440 with a group)", path, mode)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("the mapping file %s belongs to uid %d, neither this process's user (uid %d) nor root: chown it to uid %d, or make it root's with mode 440 and this process's group",
			path, st.Uid, os.Geteuid(), os.Geteuid())
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolving the mapping file's path: %w", err)
	}
	for _, dir := range []string{filepath.Dir(path), filepath.Dir(resolved)} {
		di, err := os.Stat(dir)
		if err != nil {
			return fmt.Errorf("checking the mapping file's directory: %w", err)
		}
		if dm := di.Mode(); dm&0o022 != 0 && dm&os.ModeSticky == 0 {
			return fmt.Errorf("the mapping file's directory %s has mode %04o: the group or others could replace the file", dir, dm.Perm())
		}
	}
	return nil
}
