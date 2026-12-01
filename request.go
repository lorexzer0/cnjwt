package cnjwt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// HeaderIdempotencyKey is the header that carries the idempotency key the token binds.
const HeaderIdempotencyKey = "Idempotency-Key"

// EmptyBodySHA256 is the SHA-256 of the empty byte string: the body_sha256 of every GET.
const EmptyBodySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// Request is the HTTP request a token is bound to. The signer binds exactly these values,
// and NewHTTPRequest sends exactly these bytes, so what is signed is what is sent.
type Request struct {
	// Method is the upper-case HTTP method: GET, POST, PUT, PATCH or DELETE.
	Method string
	// Path is the full escaped path as sent on the wire, with its API prefix and without
	// a query string, e.g. "/internal/v1/storieon/domain-orders".
	Path string
	// IdempotencyKey is the Idempotency-Key header. A GET has none; every other method has one.
	IdempotencyKey string
	// Body is the exact body bytes. A GET has none.
	Body []byte
}

// BodySHA256 is the lower-case hex SHA-256 of body, as body_sha256 carries it.
func BodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

var methods = map[string]bool{
	http.MethodGet: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true,
}

func (r Request) validate() error {
	switch {
	case !methods[r.Method]:
		return refuse(ReasonRequest, "method not allowed")
	case r.Path == "" || r.Path[0] != '/' || strings.ContainsAny(r.Path, "?# \t\r\n"):
		return refuse(ReasonRequest, "path must be an escaped absolute path without query or fragment")
	case r.Method == http.MethodGet && len(r.Body) > 0:
		return refuse(ReasonRequest, "a GET has no body")
	case r.Method == http.MethodGet && r.IdempotencyKey != "":
		return refuse(ReasonRequest, "a GET has no idempotency key")
	case r.Method != http.MethodGet && r.IdempotencyKey == "":
		return refuse(ReasonRequest, "idempotency key required for "+r.Method)
	case strings.ContainsAny(r.IdempotencyKey, "\r\n"):
		return refuse(ReasonRequest, "idempotency key is not a header value")
	}
	return nil
}

func (r Request) binding() Binding {
	return Binding{
		HTTPMethod:     r.Method,
		HTTPPath:       r.Path,
		BodySHA256:     BodySHA256(r.Body),
		IdempotencyKey: r.IdempotencyKey,
	}
}

// NewHTTPRequest builds the outgoing request for req. origin is "scheme://host[:port]"
// without a path. The request carries req's exact body bytes and its Idempotency-Key,
// plus Content-Type application/json when there is a body. The caller adds the token
// header (and, toward CN, the M2M Authorization header).
func NewHTTPRequest(ctx context.Context, origin string, req Request) (*http.Request, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, refuse(ReasonRequest, "origin must be scheme://host without path, query or user")
	}
	var body io.Reader = http.NoBody
	if len(req.Body) > 0 {
		body = bytes.NewReader(req.Body)
	}
	out, err := http.NewRequestWithContext(ctx, req.Method, u.Scheme+"://"+u.Host+req.Path, body)
	if err != nil {
		return nil, refuseWrap(ReasonRequest, "request target", err)
	}
	if out.URL.EscapedPath() != req.Path || out.URL.RawQuery != "" {
		return nil, refuse(ReasonRequest, "path does not survive the round trip unchanged")
	}
	if req.IdempotencyKey != "" {
		out.Header.Set(HeaderIdempotencyKey, req.IdempotencyKey)
	}
	if len(req.Body) > 0 {
		out.Header.Set("Content-Type", "application/json")
	}
	return out, nil
}

// ReadRequest reads a received request into the Request its token must be bound to. It
// reads at most limit body bytes and puts the body back, so later handlers read the same
// bytes. A query string, a compressed body, a repeated Idempotency-Key and a body over
// limit are refused (spec 5.8: the internal endpoints take no query string, and the hash
// covers the received, uncompressed bytes).
func ReadRequest(r *http.Request, limit int64) (Request, error) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return Request{}, refuse(ReasonRequest, "query string not accepted")
	}
	if enc := r.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return Request{}, refuse(ReasonRequest, "compressed body not accepted")
	}
	keys := r.Header.Values(HeaderIdempotencyKey)
	if len(keys) > 1 {
		return Request{}, refuse(ReasonRequest, "repeated idempotency key")
	}
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, limit+1))
		_ = r.Body.Close()
		if err != nil {
			return Request{}, refuseWrap(ReasonRequest, "body unreadable", err)
		}
		if int64(len(body)) > limit {
			return Request{}, refuse(ReasonRequest, "body too large")
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	req := Request{Method: r.Method, Path: r.URL.EscapedPath(), Body: body}
	if len(keys) == 1 {
		req.IdempotencyKey = keys[0]
	}
	if err := req.validate(); err != nil {
		return Request{}, err
	}
	return req, nil
}
