package cnjwt

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Signer issues tokens of both profiles under one key and kid.
type Signer struct {
	kid      string
	alg      jose.SignatureAlgorithm
	key      any
	now      func() time.Time
	lifetime int64
}

// SignerOption configures a Signer.
type SignerOption func(*Signer) error

// WithClock replaces the clock, for tests and fixed vectors.
func WithClock(now func() time.Time) SignerOption {
	return func(s *Signer) error { s.now = now; return nil }
}

// WithLifetime sets exp - iat, 1 to 60 seconds (default 60).
func WithLifetime(d time.Duration) SignerOption {
	return func(s *Signer) error {
		secs := int64(d / time.Second)
		if d%time.Second != 0 || secs < 1 || secs > MaxLifetimeSeconds {
			return errors.New("cnjwt: lifetime must be 1 to 60 whole seconds")
		}
		s.lifetime = secs
		return nil
	}
}

// NewSigner makes a signer for a P-256 private key (ES256) or an Ed25519 private key
// (EdDSA). kid is the key's id in the published set.
func NewSigner(kid string, key any, opts ...SignerOption) (*Signer, error) {
	if kid == "" {
		return nil, errors.New("cnjwt: signer needs a kid")
	}
	alg, ok := algorithmOf(key)
	if !ok {
		return nil, errors.New("cnjwt: signer key must be a P-256 or Ed25519 private key")
	}
	if pk := (jose.JSONWebKey{Key: key}); pk.IsPublic() {
		return nil, errors.New("cnjwt: signer needs the private key")
	}
	s := &Signer{kid: kid, alg: alg, key: key, now: time.Now, lifetime: MaxLifetimeSeconds}
	for _, o := range opts {
		if err := o(s); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// PublicJWK is the signer's public key as it goes into the published key set.
func (s *Signer) PublicJWK() jose.JSONWebKey {
	k := jose.JSONWebKey{Key: s.key, KeyID: s.kid, Algorithm: string(s.alg), Use: "sig"}
	return k.Public()
}

// NewJTI returns 128 random bits, base64url encoded.
func NewJTI() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read does not fail on supported platforms
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Signer) stamp(t *Times, id *string) {
	now := s.now().Unix()
	*t = Times{IssuedAt: now, NotBefore: now, Expiry: now + s.lifetime}
	if *id == "" {
		*id = NewJTI()
	}
}

// SignActor issues the actor assertion for req. It sets aud, iat/nbf/exp, the request
// binding and, when c.ID is empty, a fresh jti; the rest of c must already be complete.
func (s *Signer) SignActor(c ActorClaims, req Request) (string, error) {
	if err := req.validate(); err != nil {
		return "", err
	}
	c.Audience = AudienceCN
	c.Binding = req.binding()
	s.stamp(&c.Times, &c.ID)
	if err := c.validate(); err != nil {
		return "", err
	}
	return s.sign(TypActor, c)
}

// SignRequest issues the request assertion for req, as SignActor does.
func (s *Signer) SignRequest(c RequestClaims, req Request) (string, error) {
	if err := req.validate(); err != nil {
		return "", err
	}
	c.Audience = AudienceStorieon
	c.Binding = req.binding()
	s.stamp(&c.Times, &c.ID)
	if err := c.validate(); err != nil {
		return "", err
	}
	return s.sign(TypRequest, c)
}

func (s *Signer) sign(typ string, claims any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("cnjwt: encode claims: %w", err)
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: s.alg, Key: jose.JSONWebKey{Key: s.key, KeyID: s.kid}},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)),
	)
	if err != nil {
		return "", fmt.Errorf("cnjwt: signer: %w", err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("cnjwt: sign: %w", err)
	}
	return obj.CompactSerialize()
}
