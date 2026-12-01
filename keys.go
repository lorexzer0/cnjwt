package cnjwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// ErrUnknownKey is returned by a KeySource that has no key under the asked kid.
var ErrUnknownKey = errors.New("cnjwt: unknown key id")

// KeySource finds the public verification key of a kid. It returns ErrUnknownKey when
// the kid is not in the set; any other error means the set could not be read.
type KeySource interface {
	Key(ctx context.Context, kid string) (jose.JSONWebKey, error)
}

// algorithmOf is the one signature algorithm a key type is used with here.
func algorithmOf(key any) (jose.SignatureAlgorithm, bool) {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return jose.ES256, k.Curve == elliptic.P256()
	case *ecdsa.PrivateKey:
		return jose.ES256, k.Curve == elliptic.P256()
	case ed25519.PublicKey:
		return jose.EdDSA, len(k) == ed25519.PublicKeySize
	case ed25519.PrivateKey:
		return jose.EdDSA, len(k) == ed25519.PrivateKeySize
	default:
		return "", false
	}
}

// publicKey checks that k is a usable public signing key and returns it with its kid set.
func publicKey(k jose.JSONWebKey) (jose.JSONWebKey, error) {
	if !k.IsPublic() {
		return jose.JSONWebKey{}, errors.New("cnjwt: key set holds private key material")
	}
	if k.KeyID == "" {
		return jose.JSONWebKey{}, errors.New("cnjwt: key without kid")
	}
	if k.Use != "" && k.Use != "sig" {
		return jose.JSONWebKey{}, fmt.Errorf("cnjwt: key %q is not a signing key", k.KeyID)
	}
	alg, ok := algorithmOf(k.Key)
	if !ok {
		return jose.JSONWebKey{}, fmt.Errorf("cnjwt: key %q is neither P-256 nor Ed25519", k.KeyID)
	}
	if k.Algorithm != "" && k.Algorithm != string(alg) {
		return jose.JSONWebKey{}, fmt.Errorf("cnjwt: key %q is labelled %s, not %s", k.KeyID, k.Algorithm, alg)
	}
	k.Algorithm = string(alg)
	return k, nil
}

// StaticKeys is a fixed key set, e.g. from configuration.
type StaticKeys struct {
	keys map[string]jose.JSONWebKey
}

// NewStaticKeys makes a key set of public P-256 and Ed25519 keys with unique kids.
func NewStaticKeys(keys ...jose.JSONWebKey) (*StaticKeys, error) {
	s := &StaticKeys{keys: make(map[string]jose.JSONWebKey, len(keys))}
	for _, k := range keys {
		pk, err := publicKey(k)
		if err != nil {
			return nil, err
		}
		if _, dup := s.keys[pk.KeyID]; dup {
			return nil, fmt.Errorf("cnjwt: duplicate kid %q", pk.KeyID)
		}
		s.keys[pk.KeyID] = pk
	}
	return s, nil
}

// ParseJWKS reads a published JWK Set. Keys of other types or uses (an RSA key, an
// encryption key) are skipped, since they can never verify a token here. A set that
// holds any private key material is refused as a whole.
func ParseJWKS(data []byte) (*StaticKeys, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("cnjwt: key set: %w", err)
	}
	var keep []jose.JSONWebKey
	for _, raw := range set.Keys {
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(raw, &probe); err != nil {
			return nil, fmt.Errorf("cnjwt: key set: %w", err)
		}
		for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
			if _, ok := probe[private]; ok {
				return nil, errors.New("cnjwt: key set holds private key material")
			}
		}
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(raw); err != nil {
			continue // a key type go-jose cannot read is not one of ours
		}
		if _, ok := algorithmOf(k.Key); !ok || (k.Use != "" && k.Use != "sig") {
			continue
		}
		keep = append(keep, k)
	}
	return NewStaticKeys(keep...)
}

// Key implements KeySource.
func (s *StaticKeys) Key(_ context.Context, kid string) (jose.JSONWebKey, error) {
	k, ok := s.keys[kid]
	if !ok {
		return jose.JSONWebKey{}, ErrUnknownKey
	}
	return k, nil
}

// JWKS renders public keys as a JWK Set for publishing. It refuses private keys, so a
// signer's key cannot leak through it by mistake.
func JWKS(keys ...jose.JSONWebKey) ([]byte, error) {
	set := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(keys))}
	seen := map[string]bool{}
	for _, k := range keys {
		pk, err := publicKey(k)
		if err != nil {
			return nil, err
		}
		if seen[pk.KeyID] {
			return nil, fmt.Errorf("cnjwt: duplicate kid %q", pk.KeyID)
		}
		seen[pk.KeyID] = true
		pk.Use = "sig"
		set.Keys = append(set.Keys, pk)
	}
	return json.Marshal(set)
}

// RemoteKeys reads a JWK Set from one fixed URL. It caches the set, refreshes it after
// MaxAge, and fetches again for an unknown kid, but at most once per MinRefetch, so a
// stream of tokens with made-up kids cannot hammer the issuer. When a refresh fails the
// cached set keeps answering.
type RemoteKeys struct {
	url        string
	client     *http.Client
	minRefetch time.Duration
	maxAge     time.Duration
	now        func() time.Time

	mu          sync.Mutex
	keys        *StaticKeys
	fetchedAt   time.Time
	lastAttempt time.Time
}

// RemoteOption configures RemoteKeys.
type RemoteOption func(*RemoteKeys)

// WithMinRefetch sets the shortest gap between two fetches (default one minute).
func WithMinRefetch(d time.Duration) RemoteOption { return func(r *RemoteKeys) { r.minRefetch = d } }

// WithMaxAge sets how long a fetched set is used before a refresh (default one hour).
func WithMaxAge(d time.Duration) RemoteOption { return func(r *RemoteKeys) { r.maxAge = d } }

// WithRemoteClock replaces the clock, for tests.
func WithRemoteClock(now func() time.Time) RemoteOption { return func(r *RemoteKeys) { r.now = now } }

const maxJWKSBytes = 1 << 20

// NewRemoteKeys reads the key set at jwksURL, which must be https (http only on a
// loopback host, for tests). A nil client gets a 10-second timeout.
func NewRemoteKeys(jwksURL string, client *http.Client, opts ...RemoteOption) (*RemoteKeys, error) {
	u, err := url.Parse(jwksURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("cnjwt: key set URL is not absolute")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		return nil, errors.New("cnjwt: key set URL must be https")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	r := &RemoteKeys{url: jwksURL, client: client, minRefetch: time.Minute, maxAge: time.Hour, now: time.Now}
	for _, o := range opts {
		o(r)
	}
	return r, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Key implements KeySource.
func (r *RemoteKeys) Key(ctx context.Context, kid string) (jose.JSONWebKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.keys != nil && now.Sub(r.fetchedAt) < r.maxAge {
		if k, err := r.keys.Key(ctx, kid); err == nil {
			return k, nil
		}
	}
	if r.keys == nil || now.Sub(r.lastAttempt) >= r.minRefetch {
		r.lastAttempt = now
		keys, err := r.fetch(ctx)
		switch {
		case err == nil:
			r.keys, r.fetchedAt = keys, now
		case r.keys == nil:
			return jose.JSONWebKey{}, err
		}
	}
	return r.keys.Key(ctx, kid)
}

func (r *RemoteKeys) fetch(ctx context.Context) (*StaticKeys, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("cnjwt: key set request: %w", err)
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cnjwt: key set fetch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cnjwt: key set fetch: status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cnjwt: key set read: %w", err)
	}
	if len(data) > maxJWKSBytes {
		return nil, errors.New("cnjwt: key set larger than 1 MiB")
	}
	return ParseJWKS(data)
}
