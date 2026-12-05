package main

import (
	"errors"
	"flag"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/basekick-labs/arc-mcp/internal/arc"
)

// Go's flag package stops at the first argument that is not a flag, and
// every flag after it is silently ignored: "--insecure false --tls-cert c
// --tls-key k" would set --insecure and drop the TLS flags. arc-mcp takes
// no positional argument, so parseArgs walks the whole command line the
// way the flag package reads one flag at a time (flag.(*FlagSet).parseOne),
// and hands the flag package only flags and their values:
//
//   - a boolean flag followed by a separate true or false (anything
//     strconv.ParseBool accepts) takes it as its value: "--insecure false"
//     is --insecure=false;
//   - any other argument that is neither a flag nor a flag's value ("stray",
//     "", "-", "--") is set aside as a stray, and the walk goes on, so every
//     flag on the command line applies wherever it sits. "--" is a stray too:
//     with no positional argument it has no use, and stopping there would
//     drop the flags after it.
//
// An undefined flag or a malformed one ends the walk, and the start is
// refused (exit 2, as the flag package would) by badFlag, which quotes the
// argument only when it is shaped like a short flag name: Arc mints tokens
// in base64url, so about one in 64 starts with "-" and would otherwise be
// printed as "flag provided but not defined: <token>". -h and -help still
// reach the flag package, which prints the usage. A value given to a
// defined flag is that flag's input: its own check may quote it ("invalid
// value", "unknown --transport"), after a stray too.

// stray is an argument that is neither a flag nor a flag's value.
type stray struct {
	pos  int    // 1-based position among the arguments
	text string // never printed unless safe (see String)
	// after names the flag right before it ("" when it comes first or
	// after another stray), with "and its value" for a flag that took one.
	after string
	// bareBool is the boolean flag right before it when that flag was given
	// without a value (so it is on) and the stray is not "--": most likely
	// a value meant for it that is not true or false ("--tls-upstream no").
	bareBool string
}

// String describes the stray without its text, unless the text is empty,
// "-", "--" or a boolean word: an argument pasted by mistake can be a
// token, and this line goes to logs. The position finds it.
func (s stray) String() string {
	var d string
	switch {
	case s.text == "":
		d = "empty"
	case s.text == "-" || s.text == "--" || isBoolWord(s.text):
		d = strconv.Quote(s.text)
	default:
		d = "not shown"
	}
	if s.after != "" {
		d += "; after " + s.after
	}
	return fmt.Sprintf("argument %d (%s)", s.pos, d)
}

// flagLike returns the flag a stray names when it is written with
// something other than ASCII hyphens before the name: an en or em dash, a
// minus sign or a slash, as text pasted from a document or a chat can
// carry ("—tls-cert"). Such a flag would otherwise be ignored with a
// warning, and the server would start without it.
func flagLike(fs *flag.FlagSet, text string) string {
	rest, trimmed := text, false
	for rest != "" {
		r, size := utf8.DecodeRuneInString(rest)
		if r != '-' && r != '/' && r != '\u2212' && r != '\uFF0D' && (r < '\u2010' || r > '\u2015') {
			break
		}
		trimmed = trimmed || r != '-'
		rest = rest[size:]
	}
	name, _, _ := strings.Cut(rest, "=")
	if !trimmed || name == "" || fs.Lookup(name) == nil {
		return ""
	}
	return name
}

func isBoolWord(s string) bool {
	_, err := strconv.ParseBool(s)
	return err == nil
}

func isBoolFlag(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// badFlag is the first argument that looks like a flag but is not one
// arc-mcp defines ("--max-row"), or is not a valid flag at all ("---x").
type badFlag struct {
	pos       int
	text      string
	malformed bool
	after     string
}

// flagShaped matches what is shown of a bad flag: one or two hyphens and
// a short lowercase name, the shape of a mistyped flag. It matches at most
// 28 characters: room for a mistyped name longer than the longest flag
// arc-mcp defines (20 characters), and fewer than any Arc token, minted
// (44) or chosen through ARC_AUTH_BOOTSTRAP_TOKEN (32 or more). Anything
// else is described by its length only. A value after "=" is never shown.
// A shorter lowercase secret of another kind would fit.
var flagShaped = regexp.MustCompile(`^--?[a-z][a-z0-9-]{0,25}$`)

func (b badFlag) Error() string {
	name, _, hasValue := strings.Cut(b.text, "=")
	var d string
	switch {
	case flagShaped.MatchString(name) && hasValue:
		d = strconv.Quote(name + "=…")
	case flagShaped.MatchString(name):
		d = strconv.Quote(name)
	default:
		d = fmt.Sprintf("not shown: %d characters", utf8.RuneCountInString(b.text))
	}
	if b.after != "" {
		d += "; after " + b.after
	}
	if b.malformed {
		return fmt.Sprintf("argument %d (%s) is not a valid flag: a flag starts with one or two hyphens and a name", b.pos, d)
	}
	return fmt.Sprintf("argument %d (%s) is not a flag arc-mcp knows; -h lists them", b.pos, d)
}

// walkArgs splits args into what the flag package should parse (flags,
// their values, and a boolean's separate true/false joined as
// --name=value) and the strays. It mirrors flag.(*FlagSet).parseOne token
// by token, so a flag's value is consumed exactly where the flag package
// would consume it: in "--listen --insecure false", --listen takes
// "--insecure" and "false" is a stray, not a boolean's value. It stops at
// the first undefined or malformed flag and returns it as bad; out then
// holds what came before, so a -h or a flag error there still comes first,
// as with the flag package.
func walkArgs(fs *flag.FlagSet, args []string) (out []string, strays []stray, bad *badFlag) {
	out = make([]string, 0, len(args))
	after, bare := "", ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) < 2 || a[0] != '-' || a == "--" {
			s := stray{pos: i + 1, text: a, after: after}
			if a != "--" {
				s.bareBool = bare
			}
			strays = append(strays, s)
			after, bare = "", ""
			continue
		}
		dashes := 1
		if a[1] == '-' {
			dashes = 2
		}
		name := a[dashes:]
		if name[0] == '-' || name[0] == '=' {
			// "---x", "-=x": the flag package would refuse it ("bad flag syntax").
			return out, strays, &badFlag{pos: i + 1, text: a, malformed: true, after: after}
		}
		name, _, hasValue := strings.Cut(name, "=")
		f := fs.Lookup(name)
		if f == nil {
			if name == "h" || name == "help" {
				// The flag package prints the usage (exit 0).
				out = append(out, a)
				after, bare = "", ""
				continue
			}
			return out, strays, &badFlag{pos: i + 1, text: a, after: after}
		}
		after, bare = "--"+name, ""
		if isBoolFlag(f) {
			if !hasValue && i+1 < len(args) && isBoolWord(args[i+1]) {
				i++
				out = append(out, a+"="+args[i])
				after += " and its value"
				continue
			}
			out = append(out, a)
			if hasValue {
				after += " and its value"
			} else {
				bare = name
			}
			continue
		}
		// Any other flag takes the next argument as its value, whatever it
		// is, as the flag package does; at the end it has none, and the flag
		// package says so.
		out = append(out, a)
		if !hasValue && i+1 < len(args) {
			i++
			out = append(out, args[i])
			hasValue = true
		}
		if hasValue {
			after += " and its value"
		}
	}
	return out, strays, nil
}

// parseArgs parses args into fs (an ExitOnError set exits on a flag error,
// as flag.Parse does) and returns the strays it set aside, or the first
// undefined or malformed flag as a badFlag error.
func parseArgs(fs *flag.FlagSet, args []string) ([]stray, error) {
	out, strays, bad := walkArgs(fs, args)
	if err := fs.Parse(out); err != nil {
		return nil, err
	}
	if bad != nil {
		return nil, *bad
	}
	return strays, checkAllParsed(fs)
}

// checkAllParsed fails closed if the flag package stopped before the end
// of what walkArgs handed it: that would mean the walk and the flag package
// disagree, and the flags after the stop would be dropped. It names no
// argument, since any of them could be a token.
func checkAllParsed(fs *flag.FlagSet) error {
	if fs.NArg() != 0 {
		return fmt.Errorf("internal error: %d command-line arguments were not read as flags; please report this", fs.NArg())
	}
	return nil
}

// checkStrays decides what the strays mean, once the flags are parsed:
//   - a stray that names a flag written with a dash other than ASCII
//     hyphens, or a slash ("—tls-cert"), is refused: the flag would be lost;
//   - a boolean flag given without a value and followed by a word that is
//     not true or false ("--tls-upstream no", or an empty argument) is
//     refused: the flag is on, most likely against what was meant. Except
//     --insecure over stdio in static mode, the only place it existed in
//     v26.04.2, which read it that way: it stays on, with a warning, so a
//     command line that started then still starts. (--version is no
//     exception in practice: main answers it before this check, unless a
//     later --version=false turned it off.);
//   - in oauth mode any stray is refused: oauth fails closed on a mistake,
//     and an unquoted "--oauth-scopes mcp:read mcp:write" would leave
//     mcp:write over and require fewer scopes than meant;
//   - otherwise each stray is named in a warning and ignored.
func checkStrays(fs *flag.FlagSet, strays []stray, transport, authMode string) (warnings []string, err error) {
	released := transport == "stdio" && authMode == "static"
	for _, s := range strays {
		if name := flagLike(fs, s.text); name != "" {
			return nil, fmt.Errorf("%s looks like the flag --%s written with a character other than an ASCII hyphen: write it as --%s", s, name, name)
		}
		switch {
		case s.bareBool == "", s.bareBool == "version", s.bareBool == "insecure" && released:
		default:
			return nil, fmt.Errorf("%s is not true or false, so --%s would be on: give the flag its value with = (--%s=true or --%s=false)", s, s.bareBool, s.bareBool, s.bareBool)
		}
	}
	if authMode == "oauth" && len(strays) > 0 {
		return nil, fmt.Errorf("%s is not a flag, and --auth-mode oauth takes flags only: quote a value that holds a space (--oauth-scopes \"a b\"), and give a boolean its value with = (--oauth-untyped-tokens=false)", strays[0])
	}
	for _, s := range strays {
		if s.bareBool == "insecure" {
			warnings = append(warnings, fmt.Sprintf("WARNING: --insecure is on: %s is not true or false; to turn it off, write --insecure=false", s))
			continue
		}
		warnings = append(warnings, fmt.Sprintf("WARNING: ignoring %s: arc-mcp takes flags only; the other flags apply", s))
	}
	return warnings, nil
}

// hideSecretDefaults keeps secrets out of the usage text the flag package
// prints on a flag error or -h: a flag's default comes from the
// environment, so --arc-token's would be ARC_TOKEN, and a URL's could carry
// userinfo or a signed query (--arc-url, and the oauth URLs when they are
// defined). Only the printed default changes; the values do not.
func hideSecretDefaults(fs *flag.FlagSet) error {
	tok, u := fs.Lookup("arc-token"), fs.Lookup("arc-url")
	if tok == nil || u == nil {
		return errors.New("arc-token and arc-url must be defined")
	}
	tok.DefValue = ""
	u.DefValue = arc.RedactURL(u.DefValue)
	for _, name := range []string{"oauth-issuer", "oauth-jwks-url", "oauth-resource", "oauth-audience"} {
		if f := fs.Lookup(name); f != nil {
			f.DefValue = arc.RedactURL(f.DefValue)
		}
	}
	return nil
}
