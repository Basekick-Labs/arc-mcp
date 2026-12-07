package arc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// opsURL builds the URL of one of Arc's fixed operations routes on c's base
// URL, so a trailing slash or a path prefix in the configured URL (a proxy
// serving Arc under /arc, say) is kept rather than doubled or dropped, and a
// query string on it is kept with query appended. path is a constant of
// arc-mcp's, never model input.
func (c *Client) opsURL(path string, query url.Values) (string, error) {
	built, err := c.buildURL(strings.Split(strings.TrimPrefix(path, "/"), "/")...)
	if err != nil {
		return "", err
	}
	if len(query) == 0 {
		return built, nil
	}
	u, err := url.Parse(built)
	if err != nil {
		return "", err
	}
	if u.RawQuery != "" {
		u.RawQuery += "&"
	}
	u.RawQuery += query.Encode()
	return u.String(), nil
}

// errTrailingData is decodeWhole's error for bytes after the JSON value.
var errTrailingData = errors.New("data after the JSON value")

// decodeWhole is decodeExact for a body that must be one JSON value and
// nothing else, so that Arc's answer followed by a proxy's page (or two
// values) is not taken for Arc's. Query keeps decodeExact: its streamed
// answers are read as they were.
func decodeWhole(raw []byte, v any) error {
	dec := newExactDecoder(bytes.NewReader(raw))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errTrailingData
	}
	return nil
}

// opsGet sends a GET for one of Arc's fixed operations routes. A request that
// gets no answer comes back as a classified *Error (KindTimeout or
// KindNetwork) whose text holds no URL.
func (c *Client) opsGet(ctx context.Context, path string, query url.Values) (*http.Response, error) {
	u, err := c.opsURL(path, query)
	if err != nil {
		return nil, loggedError(KindNetwork, fmt.Sprintf("GET %s: building the URL: %v", path, RedactError(err)))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, loggedError(KindNetwork, fmt.Sprintf("GET %s: creating the request: %v", path, RedactError(err)))
	}
	req.Header.Set("Accept", "application/json")
	if err := c.setAuth(req); err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, transportError("GET "+path, err)
	}
	return resp, nil
}

// GetJSON reads one of Arc's fixed JSON routes (the /api/v1/metrics family,
// and the routes arc_enterprise and arc_storage read) and returns its 200
// answer decoded with exact numbers (see decodeWhole):
// map[string]any for an object, []any for an array, json.Number for every
// number.
//
// Every failure is a bare *Error, never wrapped, so callers can classify it:
// a non-2xx answer as arcErrorFrom does (plus Arc's own 404 for a route it
// does not serve, see NotServed, and its 403 text, see AdminRequired and
// LicenceRefused), a body over the 64 MiB cap as KindTooLarge, and a body
// that is not JSON as KindParse.
func (c *Client) GetJSON(ctx context.Context, path string, query url.Values) (any, error) {
	resp, err := c.opsGet(ctx, path, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body := io.LimitReader(resp.Body, maxArcResponseBytes+1)

	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(body, maxErrorBodyBytes))
		e := arcErrorFrom("GET "+path, resp.StatusCode, snippet)
		// Arc's router answers a route it does not serve with this exact
		// text, naming the path it received. Matched whole, so a proxy that
		// forwards a path prefix (Arc then names /prefix/api/...) still reads
		// as a wrong URL.
		e.notServed = resp.StatusCode == http.StatusNotFound && errorField(snippet) == "Cannot GET "+path
		if resp.StatusCode == http.StatusForbidden {
			e.refusal = errorField(snippet)
		}
		return nil, e
	}
	raw, err := io.ReadAll(body)
	if err != nil {
		return nil, transportError("GET "+path, err)
	}
	if len(raw) > maxArcResponseBytes {
		return nil, loggedError(KindTooLarge, fmt.Sprintf("GET %s: answer over %d bytes", path, maxArcResponseBytes))
	}
	var v any
	if err := decodeWhole(raw, &v); err != nil {
		return nil, loggedError(KindParse, fmt.Sprintf("GET %s: decoding the answer: %v", path, err))
	}
	return v, nil
}

// NotServed reports whether err is Arc's own 404 for a route it does not
// serve: an Arc older than the route, or one that registers it only when a
// feature is on. Any other 404 (a proxy's, a wrong base URL) is not.
func NotServed(err error) bool {
	var ae *Error
	return errors.As(err, &ae) && ae.notServed
}

// AdminRequired reports whether err is Arc's 403 for a token without the
// admin permission on an admin-only route (auth.RequirePermission's text).
func AdminRequired(err error) bool {
	var ae *Error
	return errors.As(err, &ae) && ae.Status == http.StatusForbidden && ae.refusal == "Permission denied: admin required"
}

// LicenceRefused reports whether err is Arc's 403 for a route whose
// Enterprise licence no longer covers it ("Tiered storage requires an
// enterprise license ..."): a licence that lapsed after startup.
func LicenceRefused(err error) bool {
	var ae *Error
	return errors.As(err, &ae) && ae.Status == http.StatusForbidden && strings.Contains(ae.refusal, "requires an enterprise license")
}

// maxProbeBodyBytes caps how much of a /health or /ready answer is read.
// Arc's answers are a few hundred bytes; anything near this is not Arc's.
const maxProbeBodyBytes = 1 << 20 // 1 MiB

// Probe sends a GET for one of Arc's public probe routes (/health, /ready)
// and returns whatever HTTP answer came back: the status, and the body when
// it is a JSON object (numbers exact), nil otherwise — a proxy's error page,
// say, which must not reach the model. Any status is an answer here, a 503
// from /ready included: the caller decides what it means.
//
// err is set only when no answer came back (a bare *Error of KindTimeout or
// KindNetwork, its text free of the URL), or when the body is larger than
// any answer of Arc's (KindTooLarge).
func (c *Client) Probe(ctx context.Context, path string) (status int, body map[string]any, err error) {
	resp, err := c.opsGet(ctx, path, nil)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyBytes+1))
	if err != nil {
		return 0, nil, transportError("GET "+path, err)
	}
	if len(raw) > maxProbeBodyBytes {
		e := loggedError(KindTooLarge, fmt.Sprintf("GET %s: answer over %d bytes", path, maxProbeBodyBytes))
		e.Status = resp.StatusCode
		return resp.StatusCode, nil, e
	}
	var v any
	if decodeWhole(raw, &v) == nil {
		body, _ = v.(map[string]any)
	}
	return resp.StatusCode, body, nil
}
