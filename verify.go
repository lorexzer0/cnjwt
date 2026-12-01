package cnjwt

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// MaxTokenBytes bounds a token before any parsing.
const MaxTokenBytes = 8192

// DefaultSkew is the clock difference tolerated between issuer and verifier.
const DefaultSkew = 30 * time.Second

var allowedAlgs = []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA}

// Verifier checks tokens from one issuer against its key set.
type Verifier struct {
	issuer string
	keys   KeySource
	skew   int64
	now    func() time.Time
	replay ReplayStore
}

// VerifierOption configures a Verifier.
type VerifierOption func(*Verifier)

// WithSkew sets the tolerated clock difference (default 30 s, whole seconds).
func WithSkew(d time.Duration) VerifierOption {
	return func(v *Verifier) { v.skew = int64(d / time.Second) }
}

// WithVerifyClock replaces the clock, for tests.
func WithVerifyClock(now func() time.Time) VerifierOption {
	return func(v *Verifier) { v.now = now }
}

// WithReplayStore spends each verified jti in store. Without one, the caller records the
// use itself (for example inside its idempotency transaction) from the claims' Use.
func WithReplayStore(store ReplayStore) VerifierOption {
	return func(v *Verifier) { v.replay = store }
}

// NewVerifier accepts tokens whose iss is issuer and whose kid is in keys.
func NewVerifier(issuer string, keys KeySource, opts ...VerifierOption) (*Verifier, error) {
	if issuer == "" || keys == nil {
		return nil, errors.New("cnjwt: verifier needs an issuer and a key source")
	}
	v := &Verifier{issuer: issuer, keys: keys, skew: int64(DefaultSkew / time.Second), now: time.Now}
	for _, o := range opts {
		o(v)
	}
	if v.skew < 0 {
		return nil, errors.New("cnjwt: negative skew")
	}
	return v, nil
}

// Skew is the tolerated clock difference in seconds; Use records are kept this long past exp.
func (v *Verifier) Skew() int64 { return v.skew }

// VerifyActor checks an actor assertion against the request it came with. With a replay
// store it also spends the jti; the outcome says whether this was its first use.
func (v *Verifier) VerifyActor(ctx context.Context, token string, req Request) (*ActorClaims, ReplayOutcome, error) {
	payload, err := v.open(ctx, token, &actorProfile)
	if err != nil {
		return nil, ReplayUnchecked, err
	}
	var c ActorClaims
	if err := decodeStrict(payload, &c); err != nil {
		return nil, ReplayUnchecked, err
	}
	if err := c.validate(); err != nil {
		return nil, ReplayUnchecked, err
	}
	if err := v.check(c.Issuer, c.Times, c.Binding, req); err != nil {
		return nil, ReplayUnchecked, err
	}
	out, err := v.spend(ctx, c.Use(v.skew))
	if err != nil {
		return nil, ReplayUnchecked, err
	}
	return &c, out, nil
}

// VerifyRequest checks a request assertion against the request it came with, as VerifyActor.
func (v *Verifier) VerifyRequest(ctx context.Context, token string, req Request) (*RequestClaims, ReplayOutcome, error) {
	payload, err := v.open(ctx, token, &requestProfile)
	if err != nil {
		return nil, ReplayUnchecked, err
	}
	var c RequestClaims
	if err := decodeStrict(payload, &c); err != nil {
		return nil, ReplayUnchecked, err
	}
	if err := c.validate(); err != nil {
		return nil, ReplayUnchecked, err
	}
	if err := v.check(c.Issuer, c.Times, c.Binding, req); err != nil {
		return nil, ReplayUnchecked, err
	}
	out, err := v.spend(ctx, c.Use(v.skew))
	if err != nil {
		return nil, ReplayUnchecked, err
	}
	return &c, out, nil
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// open checks the header and the signature and returns the payload, member-checked.
func (v *Verifier) open(ctx context.Context, token string, p *profile) ([]byte, error) {
	if len(token) > MaxTokenBytes {
		return nil, refuse(ReasonMalformed, "token too long")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[2] == "" {
		return nil, refuse(ReasonMalformed, "not a signed compact JWS")
	}
	rawHeader, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, refuseWrap(ReasonMalformed, "header encoding", err)
	}
	members, err := objectMembers(rawHeader)
	if err != nil {
		return nil, refuse(ReasonHeader, "header is not a JSON object")
	}
	for k := range members {
		if k != "alg" && k != "kid" && k != "typ" {
			return nil, refuse(ReasonHeader, "header parameter not accepted: "+k)
		}
	}
	var h header
	dec := json.NewDecoder(bytes.NewReader(rawHeader))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return nil, refuseWrap(ReasonHeader, "header has the wrong type", err)
	}
	if !strings.EqualFold(h.Typ, p.typ) {
		return nil, refuse(ReasonHeader, "typ must be "+p.typ)
	}
	if h.Kid == "" {
		return nil, refuse(ReasonHeader, "kid required")
	}
	alg := jose.SignatureAlgorithm(h.Alg)
	if alg != jose.ES256 && alg != jose.EdDSA {
		return nil, refuse(ReasonAlgorithm, "alg must be ES256 or EdDSA")
	}
	obj, err := jose.ParseSignedCompact(token, allowedAlgs)
	if err != nil {
		return nil, refuseWrap(ReasonMalformed, "compact JWS", err)
	}
	if len(obj.Signatures) != 1 || obj.Signatures[0].Header.Algorithm != h.Alg {
		return nil, refuse(ReasonMalformed, "one signature expected")
	}
	key, err := v.keys.Key(ctx, h.Kid)
	if errors.Is(err, ErrUnknownKey) {
		return nil, refuseWrap(ReasonUnknownKey, "kid not in the key set", err)
	}
	if err != nil {
		return nil, refuseWrap(ReasonKeysUnavailable, "key set", err)
	}
	if keyAlg, ok := algorithmOf(key.Key); !ok || keyAlg != alg {
		return nil, refuse(ReasonAlgorithm, "alg is not the key's algorithm")
	}
	payload, err := obj.Verify(key.Key)
	if err != nil {
		return nil, refuseWrap(ReasonSignature, "signature does not verify", err)
	}
	if err := p.checkMembers(payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// check compares issuer, time and request binding.
func (v *Verifier) check(iss string, t Times, b Binding, req Request) error {
	if iss != v.issuer {
		return refuse(ReasonIssuer, "iss is not the configured issuer")
	}
	now := v.now().Unix()
	if now >= t.Expiry+v.skew {
		return refuse(ReasonExpired, "")
	}
	if t.NotBefore > now+v.skew || t.IssuedAt > now+v.skew {
		return refuse(ReasonNotYetValid, "")
	}
	if err := req.validate(); err != nil {
		return err
	}
	want := req.binding()
	switch {
	case b.HTTPMethod != want.HTTPMethod:
		return refuse(ReasonBinding, "http_method differs from the request")
	case b.HTTPPath != want.HTTPPath:
		return refuse(ReasonBinding, "http_path differs from the request")
	case b.BodySHA256 != want.BodySHA256:
		return refuse(ReasonBinding, "body_sha256 differs from the request body")
	case b.IdempotencyKey != want.IdempotencyKey:
		return refuse(ReasonBinding, "idempotency_key differs from the Idempotency-Key header")
	}
	return nil
}

func (v *Verifier) spend(ctx context.Context, u Use) (ReplayOutcome, error) {
	if v.replay == nil {
		return ReplayUnchecked, nil
	}
	out, err := v.replay.Spend(ctx, u)
	if errors.Is(err, ErrReplayConflict) {
		return ReplayUnchecked, refuseWrap(ReasonReplay, "jti already used for another request", err)
	}
	if err != nil {
		return ReplayUnchecked, refuseWrap(ReasonReplayUnavailable, "replay store", err)
	}
	return out, nil
}
