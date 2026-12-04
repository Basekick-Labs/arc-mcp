package oauthgate

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const testIssuer = "http://127.0.0.1:18121/realms/arc"

// secretTok is a token value that must never reach an error or the log.
const secretTok = "SECRETTOKEN0123456789abcdef"

func TestParseMapping(t *testing.T) {
	good := `{"issuer":"` + testIssuer + `","identities":[{"subject":"s1","arc_token":"t1","name":"alice"},{"subject":"s2","arc_token":"t2"}]}`
	m, err := ParseMapping([]byte(good), testIssuer)
	if err != nil || m.Len() != 2 || m.bySubject["s1"].ArcToken != "t1" || m.bySubject["s1"].Name != "alice" {
		t.Fatalf("good mapping: %v %+v", err, m)
	}
	if m, err := ParseMapping([]byte(`{"issuer":"`+testIssuer+`","identities":[]}`), testIssuer); err != nil || m.Len() != 0 {
		t.Fatalf("empty list refused: %v", err)
	}
	iss := `"issuer":"` + testIssuer + `"`
	bad := map[string]string{
		"not an object":              `[]`,
		"no issuer":                  `{"identities":[]}`,
		"other issuer":               `{"issuer":"http://127.0.0.1:18121/realms/arc/","identities":[]}`,
		"no identities":              `{` + iss + `}`,
		"identities null":            `{` + iss + `,"identities":null}`,
		"identities an object":       `{` + iss + `,"identities":{"subject":"s"}}`,
		"unknown top member":         `{` + iss + `,"identities":[],"groups":[]}`,
		"member in another case":     `{` + iss + `,"identities":[{"Subject":"s","arc_token":"t"}]}`,
		"repeated member":            `{` + iss + `,"identities":[{"subject":"a","subject":"b","arc_token":"t"}]}`,
		"repeated, case differs":     `{` + iss + `,"Issuer":"x","identities":[]}`,
		"repeated top member":        `{` + iss + `,` + iss + `,"identities":[]}`,
		"repeated subject":           `{` + iss + `,"identities":[{"subject":"a","arc_token":"t"},{"subject":"a","arc_token":"u"}]}`,
		"empty subject":              `{` + iss + `,"identities":[{"subject":"","arc_token":"t"}]}`,
		"no arc_token":               `{` + iss + `,"identities":[{"subject":"a"}]}`,
		"arc_token with a space":     `{` + iss + `,"identities":[{"subject":"a","arc_token":"t t"}]}`,
		"arc_token non-ASCII":        `{` + iss + `,"identities":[{"subject":"a","arc_token":"tä"}]}`,
		"arc_token a number":         `{` + iss + `,"identities":[{"subject":"a","arc_token":5}]}`,
		"name with a space":          `{` + iss + `,"identities":[{"subject":"a","arc_token":"t","name":"a b"}]}`,
		"name too long":              `{` + iss + `,"identities":[{"subject":"a","arc_token":"t","name":"` + strings.Repeat("n", 65) + `"}]}`,
		"subject an object":          `{` + iss + `,"identities":[{"subject":{"x":1},"arc_token":"t"}]}`,
		"subject a list":             `{` + iss + `,"identities":[{"subject":["a"],"arc_token":"t"}]}`,
		"trailing data":              `{` + iss + `,"identities":[]} {}`,
		"not JSON":                   `{` + iss + `,`,
		"token as a member name":     `{` + iss + `,"identities":[{"subject":"a","` + secretTok + `":"t"}]}`,
		"token as a repeated name":   `{` + iss + `,"identities":[{"subject":"a","arc_token":"` + secretTok + `","arc_token":"` + secretTok + `"}]}`,
		"token pasted as the issuer": `{"issuer":"` + secretTok + `","identities":[]}`,
	}
	for name, doc := range bad {
		_, err := ParseMapping([]byte(doc), testIssuer)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), secretTok) {
			t.Errorf("%s: the error quotes the token: %v", name, err)
		}
	}
}

// writeMapping writes a mapping of subject -> token pairs at path, mode 0600.
func writeMapping(t testing.TB, path string, pairs ...string) {
	t.Helper()
	var ids []string
	for i := 0; i+1 < len(pairs); i += 2 {
		ids = append(ids, `{"subject":"`+pairs[i]+`","arc_token":"`+pairs[i+1]+`"}`)
	}
	doc := `{"issuer":"` + testIssuer + `","identities":[` + strings.Join(ids, ",") + `]}`
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil { // atomic, as an editor or a Secret swap
		t.Fatal(err)
	}
}

// captureLog sends the standard logger to a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	w, f := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(w); log.SetFlags(f) })
	return &buf
}

func TestStoreReload(t *testing.T) {
	logs := captureLog(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "mapping.json")
	writeMapping(t, path, "s1", "t1", "s2", "t2")
	s, err := LoadStore(path, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	clk := time.Now()
	s.now = func() time.Time { return clk }
	lookup := func(sub string) bool { _, ok := s.Lookup(sub); return ok }
	if !lookup("s1") || !lookup("s2") || lookup("s3") {
		t.Fatal("initial lookups")
	}
	// Same content: nothing happens, nothing logged.
	writeMapping(t, path, "s1", "t1", "s2", "t2")
	s.Reload()
	if logs.Len() != 0 {
		t.Fatalf("unchanged file logged: %q", logs)
	}
	// An entry removed: gone at the next reload.
	writeMapping(t, path, "s1", "t1")
	s.Reload()
	if lookup("s2") || !lookup("s1") || !strings.Contains(logs.String(), "oauth mapping loaded: 1 identities") {
		t.Fatalf("removal not applied: %q", logs)
	}
	// An empty list maps nobody.
	writeMapping(t, path)
	s.Reload()
	if lookup("s1") {
		t.Fatal("empty list still maps s1")
	}
	// A broken file keeps the last good mapping, logs every reload, and
	// never the token.
	writeMapping(t, path, "s1", secretTok)
	s.Reload()
	if err := os.WriteFile(path, []byte(`{"issuer":"`+testIssuer+`","identities":[{"subject":"s1","`+secretTok+`":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	logs.Reset()
	s.Reload()
	s.Reload()
	if !lookup("s1") || strings.Count(logs.String(), "ERROR: oauth mapping") != 2 || strings.Contains(logs.String(), secretTok) {
		t.Fatalf("broken file: s1 %v, log %q", lookup("s1"), logs)
	}
	// ...for at most MaxStale after the last good read.
	clk = clk.Add(MaxStale)
	s.Reload()
	if lookup("s1") || !strings.Contains(logs.String(), "nobody is mapped") {
		t.Fatalf("stale mapping still in force: %q", logs)
	}
	// Fixed: back, even with the content it had before.
	writeMapping(t, path, "s1", secretTok)
	s.Reload()
	if !lookup("s1") {
		t.Fatal("fixed file not applied")
	}
	// Deleted: nobody, at once.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s.Reload()
	if lookup("s1") || s.Len() != 0 {
		t.Fatal("deleted file still maps s1")
	}
	if strings.Contains(logs.String(), secretTok) {
		t.Fatal("token in the log")
	}
}

func TestLoadStoreRefusesABadFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadStore(filepath.Join(dir, "none.json"), testIssuer); err == nil {
		t.Error("missing file accepted at start")
	}
	path := filepath.Join(dir, "m.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStore(path, testIssuer); err == nil {
		t.Error("invalid file accepted at start")
	}
	if err := os.WriteFile(path, bytes.Repeat([]byte(" "), maxMappingBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStore(path, testIssuer); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Errorf("oversized file: %v", err)
	}
	if _, err := LoadStore(dir, testIssuer); err == nil {
		t.Error("a directory accepted")
	}
}

// Only a file that cannot be opened because it does not exist is "gone":
// a path that vanishes while the opened file is checked (a Secret volume
// swapping its data directory) keeps the last good mapping.
func TestStoreVanishingPathIsNotGone(t *testing.T) {
	_ = captureLog(t)
	path := filepath.Join(t.TempDir(), "m.json")
	writeMapping(t, path, "s1", "t1")
	s, err := LoadStore(path, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	checkFileFn = func(string, os.FileInfo) error {
		return fmt.Errorf("checking the mapping file's directory: %w", fs.ErrNotExist)
	}
	t.Cleanup(func() { checkFileFn = checkFile })
	s.Reload()
	if _, ok := s.Lookup("s1"); !ok {
		t.Fatal("a vanishing directory unmapped everyone")
	}
	checkFileFn = checkFile
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s.Reload()
	if _, ok := s.Lookup("s1"); ok {
		t.Fatal("a missing file still maps s1")
	}
}

// Lookup itself stops answering once the file has not read good for
// MaxStale, whether or not a reload ever returns.
func TestLookupEnforcesMaxStale(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.json")
	writeMapping(t, path, "s1", "t1")
	s, err := LoadStore(path, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	clk := time.Now()
	s.now = func() time.Time { return clk }
	clk = clk.Add(MaxStale - time.Second)
	if _, ok := s.Lookup("s1"); !ok {
		t.Fatal("unmapped before MaxStale")
	}
	clk = clk.Add(time.Second)
	if _, ok := s.Lookup("s1"); ok {
		t.Fatal("still mapped at MaxStale with no good read")
	}
}

// Run reloads on every signal value, and stops with its context.
func TestStoreRunReloadsOnSignal(t *testing.T) {
	_ = captureLog(t)
	path := filepath.Join(t.TempDir(), "m.json")
	writeMapping(t, path, "s1", "t1")
	s, err := LoadStore(path, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	hup := make(chan os.Signal)
	done := make(chan struct{})
	go func() { s.Run(ctx, hup); close(done) }()
	writeMapping(t, path, "s2", "t2")
	hup <- syscall.SIGHUP // unbuffered: received once Run is waiting
	hup <- syscall.SIGHUP // ...and the first reload has finished
	if _, ok := s.Lookup("s2"); !ok {
		t.Fatal("SIGHUP did not reload")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop with its context")
	}
}
