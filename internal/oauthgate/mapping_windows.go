//go:build windows

package oauthgate

import "os"

// checkFile: Windows mode bits are synthetic, so nothing is checked; the
// file's ACL must restrict it (documented).
func checkFile(string, os.FileInfo) error { return nil }

func openFile(path string) (*os.File, error) {
	return os.Open(path) //nolint:gosec // #nosec G304 -- the operator's --oauth-mapping-file
}
