package oauthgate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// maxMappingBytes bounds the mapping file.
	maxMappingBytes = 1 << 20
	// PollInterval is how often the mapping file is checked for a change.
	PollInterval = 30 * time.Second
	maxNameLen   = 64
	maxSubject   = 1024
	maxArcToken  = 4096
)

// Identity is one caller the mapping knows: the subject (sub) its access
// tokens carry, the Arc token arc-mcp uses on its behalf, and a label for
// the logs.
type Identity struct {
	Subject  string
	ArcToken string
	Name     string
}

// Mapping is one loaded mapping file. An empty mapping maps nobody.
type Mapping struct {
	bySubject map[string]Identity
}

// Len is the number of identities.
func (m *Mapping) Len() int { return len(m.bySubject) }

// mappingKeys are the members a mapping file may have, per level, spelled
// exactly: encoding/json matches member names without regard to case, so
// "Subject" would otherwise fill subject.
var (
	fileKeys     = map[string]bool{"issuer": true, "identities": true}
	identityKeys = map[string]bool{"subject": true, "arc_token": true, "name": true}
)

// ParseMapping reads a mapping file:
//
//	{"issuer": "https://idp.example/realms/x",
//	 "identities": [{"subject": "…", "arc_token": "…", "name": "alice"}]}
//
// Strict: no member outside the ones above, none repeated (in any case),
// nothing after the object, issuer equal to the configured one, every
// subject and Arc token present and the subjects distinct. "identities": []
// is valid and maps nobody. Errors give a fixed cause and a position, never
// anything from the file: a token pasted in the wrong place must not reach
// the log.
func ParseMapping(data []byte, issuer string) (*Mapping, error) {
	if err := checkShape(data); err != nil {
		return nil, err
	}
	var f struct {
		Issuer     *string `json:"issuer"`
		Identities *[]struct {
			Subject  *string `json:"subject"`
			ArcToken *string `json:"arc_token"`
			Name     *string `json:"name"`
		} `json:"identities"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, errors.New("not a mapping: a member has the wrong type")
	}
	switch {
	case f.Issuer == nil:
		return nil, errors.New(`"issuer" is missing`)
	case *f.Issuer != issuer:
		return nil, errors.New(`"issuer" is not the configured --oauth-issuer, exactly (a trailing slash counts)`)
	case f.Identities == nil:
		return nil, errors.New(`"identities" is missing (an empty list maps nobody)`)
	}
	m := &Mapping{bySubject: make(map[string]Identity, len(*f.Identities))}
	first := map[string]int{}
	for i, id := range *f.Identities {
		n := i + 1
		switch {
		case id.Subject == nil || *id.Subject == "":
			return nil, fmt.Errorf("identity %d: subject is missing or empty", n)
		case len(*id.Subject) > maxSubject:
			return nil, fmt.Errorf("identity %d: subject is longer than %d bytes", n, maxSubject)
		case id.ArcToken == nil || *id.ArcToken == "":
			return nil, fmt.Errorf("identity %d: arc_token is missing or empty", n)
		case len(*id.ArcToken) > maxArcToken || !visibleASCII(*id.ArcToken):
			return nil, fmt.Errorf("identity %d: arc_token holds a space, control or non-ASCII character, or is too long", n)
		case id.Name != nil && (len(*id.Name) > maxNameLen || !visibleASCII(*id.Name)):
			return nil, fmt.Errorf("identity %d: name must be at most %d visible ASCII characters with no space", n, maxNameLen)
		}
		if j, dup := first[*id.Subject]; dup {
			return nil, fmt.Errorf("identity %d: same subject as identity %d", n, j)
		}
		first[*id.Subject] = n
		ident := Identity{Subject: *id.Subject, ArcToken: *id.ArcToken}
		if id.Name != nil {
			ident.Name = *id.Name
		}
		m.bySubject[ident.Subject] = ident
	}
	return m, nil
}

func visibleASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

// checkShape walks the JSON tokens: one object, members only from
// fileKeys and (inside identities' objects) identityKeys, spelled exactly,
// none repeated even in another case, and nothing after the object.
func checkShape(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walk(dec, 0, fileKeys); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("not a mapping: data after the object")
	}
	return nil
}

// walk reads one value. keys, when not nil, says the value must be an
// object with those members; depth 0 is the file, 1 identities, 2 one
// identity.
func walk(dec *json.Decoder, depth int, keys map[string]bool) error {
	tok, err := dec.Token()
	if err != nil {
		return errors.New("not a mapping: invalid JSON")
	}
	d, isDelim := tok.(json.Delim)
	switch {
	case keys != nil && d != '{':
		return errors.New("not a mapping: an object was expected")
	case depth == 1 && isDelim && d == '[':
		for dec.More() {
			if err := walk(dec, 2, identityKeys); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return errors.New("not a mapping: invalid JSON")
		}
		return nil
	case !isDelim:
		return nil
	case d != '{':
		return errors.New("not a mapping: unexpected list")
	}
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return errors.New("not a mapping: invalid JSON")
		}
		k, _ := kt.(string)
		if !keys[k] {
			return fmt.Errorf("not a mapping: unknown member before byte %d (the members are issuer, identities, and subject, arc_token, name in each identity, spelled exactly)", dec.InputOffset())
		}
		if seen[strings.ToLower(k)] {
			return fmt.Errorf("not a mapping: a member is repeated before byte %d", dec.InputOffset())
		}
		seen[strings.ToLower(k)] = true
		next := 3 // a leaf
		if depth == 0 && k == "identities" {
			next = 1
		}
		if err := walk(dec, next, nil); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return errors.New("not a mapping: invalid JSON")
	}
	return nil
}

// Store holds the current mapping and keeps it in step with the file:
// read again every PollInterval (and on Reload, for SIGHUP), applied when
// its content changed. When the file is gone, nobody is mapped from then
// on: deleting it revokes everyone. When it cannot be used (unreadable,
// wrong permissions, not a valid mapping), the last good mapping stays for
// at most MaxStale after it was last read good, then nobody is mapped; the
// error is logged on every poll until the file is fixed. Lookup enforces
// MaxStale itself, so a reload that never returns (a hung mount) cannot
// keep the last good mapping in force past it.
type Store struct {
	path, issuer string
	cur          atomic.Pointer[Mapping]
	now          func() time.Time
	lastGood     atomic.Int64 // UnixNano of the last time the file read as a good mapping

	mu      sync.Mutex // serializes reloads
	curHash [32]byte   // content of the file cur came from; zero when cur is a fallback
	failing bool
}

// MaxStale bounds how long a broken mapping file leaves the last good
// mapping in force.
const MaxStale = time.Hour

var nobody = &Mapping{bySubject: map[string]Identity{}}

// LoadStore reads the mapping file; an error refuses the start.
func LoadStore(path, issuer string) (*Store, error) {
	s := &Store{path: path, issuer: issuer, now: time.Now}
	m, h, err := loadFile(path, issuer)
	if err != nil {
		return nil, err
	}
	s.cur.Store(m)
	s.curHash = h
	s.lastGood.Store(s.now().UnixNano())
	return s, nil
}

// Lookup returns the identity mapped to subject; nobody once the file has
// not read good for MaxStale.
func (s *Store) Lookup(subject string) (Identity, bool) {
	if s.now().Sub(time.Unix(0, s.lastGood.Load())) >= MaxStale {
		return Identity{}, false
	}
	id, ok := s.cur.Load().bySubject[subject]
	return id, ok
}

// Len is the number of identities in the current mapping.
func (s *Store) Len() int { return s.cur.Load().Len() }

// Reload reads the file now (SIGHUP, and every poll).
func (s *Store) Reload() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	m, h, err := loadFile(s.path, s.issuer)
	switch {
	case err == nil:
		s.lastGood.Store(now.UnixNano())
		if h == s.curHash && !s.failing {
			return
		}
		s.cur.Store(m)
		s.curHash, s.failing = h, false
		log.Printf("oauth mapping loaded: %d identities", m.Len())
	case errors.Is(err, errGone):
		s.cur.Store(nobody)
		s.curHash, s.failing = [32]byte{}, true
		log.Printf("ERROR: oauth mapping: the file %s is gone: nobody is mapped until it is back", s.path)
	case now.Sub(time.Unix(0, s.lastGood.Load())) >= MaxStale:
		s.cur.Store(nobody)
		s.curHash, s.failing = [32]byte{}, true
		log.Printf("ERROR: oauth mapping: %v; the last good mapping is over %s old, so nobody is mapped until the file is fixed", err, MaxStale)
	default:
		s.failing = true
		log.Printf("ERROR: oauth mapping: %v; still using the last good mapping (%d identities) until the file is fixed, at most %s after it was last read good", err, s.Len(), MaxStale)
	}
}

// Run reloads every PollInterval and on every value from hup, until ctx
// is done.
func (s *Store) Run(ctx context.Context, hup <-chan os.Signal) {
	t := time.NewTicker(PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-hup:
		}
		s.Reload()
	}
}

// errGone is a mapping file that does not exist: only opening it says
// so. A path that vanishes while the opened file is checked (a Secret
// volume swapping its data directory) is an ordinary failed reload.
var errGone = errors.New("the mapping file does not exist")

// checkFileFn is checkFile; a test replaces it.
var checkFileFn = checkFile

// loadFile opens path (openFile: a FIFO or device fails instead of
// blocking), checks the opened file (checkFile), reads at most
// maxMappingBytes and parses it.
func loadFile(path, issuer string) (*Mapping, [32]byte, error) {
	var none [32]byte
	f, err := openFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, none, errGone
	}
	if err != nil {
		return nil, none, fmt.Errorf("opening the mapping file: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, none, fmt.Errorf("reading the mapping file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, none, errors.New("the mapping file is not a regular file")
	}
	if err := checkFileFn(path, fi); err != nil {
		return nil, none, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxMappingBytes+1))
	if err != nil {
		return nil, none, fmt.Errorf("reading the mapping file: %w", err)
	}
	if len(data) > maxMappingBytes {
		return nil, none, errors.New("the mapping file is larger than 1 MiB")
	}
	m, err := ParseMapping(data, issuer)
	if err != nil {
		return nil, none, fmt.Errorf("the mapping file: %w", err)
	}
	return m, sha256.Sum256(data), nil
}
