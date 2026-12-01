package cnjwt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxLifetimeSeconds is the longest a token may live: exp is at most iat + 60 s (spec 5.8).
const MaxLifetimeSeconds = 60

// The token types, audiences and header of the two profiles.
const (
	TypActor           = "cn-actor+jwt"
	TypRequest         = "cn-request+jwt"
	AudienceCN         = "cn-api"
	AudienceStorieon   = "storieon-internal"
	HeaderActor        = "X-Storieon-Actor-Assertion"
	maxSiteRevisionLen = 80
)

// Binding holds the claims that tie a token to one HTTP request.
type Binding struct {
	HTTPMethod     string `json:"http_method"`
	HTTPPath       string `json:"http_path"`
	BodySHA256     string `json:"body_sha256"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

// Times holds the token's issue, start and expiry times in Unix seconds.
type Times struct {
	IssuedAt  int64 `json:"iat"`
	NotBefore int64 `json:"nbf"`
	Expiry    int64 `json:"exp"`
}

// Actor names the Storieon back-end service that acts (RFC 8693 "act").
type Actor struct {
	Issuer  string `json:"iss"`
	Subject string `json:"sub"`
}

// ActorClaims is the payload of an actor assertion (CN contract
// schemas/actor-assertion.schema.json). The signer fills Audience, the times, the
// binding and an empty ID.
type ActorClaims struct {
	Issuer               string `json:"iss"`
	Audience             string `json:"aud"`
	Subject              string `json:"sub"`
	AuthorizedParty      string `json:"azp"`
	Act                  Actor  `json:"act"`
	SiteID               string `json:"site_id"`
	SiteRevision         string `json:"site_revision"`
	AssignmentGeneration int64  `json:"assignment_generation"`
	AccessEpoch          int64  `json:"access_epoch"`
	MandateID            string `json:"mandate_id"`
	MandateRevision      int64  `json:"mandate_revision"`
	Scope                string `json:"scope"`
	ID                   string `json:"jti"`
	Times
	Binding
}

// RequestClaims is the payload of a request assertion, CN's bearer toward Storieon
// (schema/request-assertion.schema.json). Subject names the calling CN service. The
// signer fills Audience, the times, the binding and an empty ID.
type RequestClaims struct {
	Issuer   string `json:"iss"`
	Audience string `json:"aud"`
	Subject  string `json:"sub"`
	Scope    string `json:"scope"`
	ID       string `json:"jti"`
	Times
	Binding
}

// HasScopes reports whether the scope claim holds every one of want.
func (c *ActorClaims) HasScopes(want ...string) bool { return hasScopes(c.Scope, want) }

// HasScopes reports whether the scope claim holds every one of want.
func (c *RequestClaims) HasScopes(want ...string) bool { return hasScopes(c.Scope, want) }

// Use is the replay record of the verified token: issuer and jti, the request they were
// spent on, and how long the record must be kept.
func (c *ActorClaims) Use(skewSeconds int64) Use {
	return newUse(TypActor, c.Issuer, c.ID, c.Binding, c.Expiry+skewSeconds)
}

// Use is the replay record of the verified token: issuer and jti, the request they were
// spent on, and how long the record must be kept.
func (c *RequestClaims) Use(skewSeconds int64) Use {
	return newUse(TypRequest, c.Issuer, c.ID, c.Binding, c.Expiry+skewSeconds)
}

func hasScopes(scope string, want []string) bool {
	have := strings.Fields(scope)
	for _, w := range want {
		found := false
		for _, h := range have {
			if h == w {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// profile is what differs between the two token kinds.
type profile struct {
	typ      string
	audience string
	path     *regexp.Regexp
	required []string
	optional []string
}

var actorProfile = profile{
	typ:      TypActor,
	audience: AudienceCN,
	path:     regexp.MustCompile(`^/(api/v1|internal/v1/storieon)/[^?#]+$`),
	required: []string{
		"iss", "aud", "sub", "azp", "site_id", "mandate_id", "scope", "jti",
		"http_method", "http_path", "body_sha256", "assignment_generation", "access_epoch",
		"mandate_revision", "iat", "nbf", "exp", "site_revision", "act",
	},
	optional: []string{"idempotency_key"},
}

var requestProfile = profile{
	typ:      TypRequest,
	audience: AudienceStorieon,
	path:     regexp.MustCompile(`^/internal/cn/v1/[^?#]+$`),
	required: []string{
		"iss", "aud", "sub", "scope", "jti", "iat", "nbf", "exp",
		"http_method", "http_path", "body_sha256",
	},
	optional: []string{"idempotency_key"},
}

var hex64 = regexp.MustCompile(`^[a-f0-9]{64}$`)

// RFC 6749 3.3: scope-token = 1*( %x21 / %x23-5B / %x5D-7E ), single spaces between.
var scopeSyntax = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+( [\x21\x23-\x5B\x5D-\x7E]+)*$`)

// checkMembers refuses a payload with an unknown, duplicate, missing or null member,
// at the top level and inside "act".
func (p *profile) checkMembers(payload []byte) error {
	allowed := make(map[string]bool, len(p.required)+len(p.optional))
	for _, k := range p.required {
		allowed[k] = true
	}
	for _, k := range p.optional {
		allowed[k] = true
	}
	members, err := objectMembers(payload)
	if err != nil {
		return err
	}
	for k, raw := range members {
		if !allowed[k] {
			return refuse(ReasonClaims, "unknown claim "+strconv.Quote(k))
		}
		if bytes.Equal(raw, []byte("null")) {
			return refuse(ReasonClaims, "null claim "+k)
		}
	}
	for _, k := range p.required {
		if _, ok := members[k]; !ok {
			return refuse(ReasonClaims, "missing claim "+k)
		}
	}
	if act, ok := members["act"]; ok {
		inner, err := objectMembers(act)
		if err != nil {
			return refuse(ReasonClaims, "act is not an object")
		}
		for k, raw := range inner {
			if k != "iss" && k != "sub" {
				return refuse(ReasonClaims, "unknown claim act."+k)
			}
			if bytes.Equal(raw, []byte("null")) {
				return refuse(ReasonClaims, "null claim act."+k)
			}
		}
		for _, k := range []string{"iss", "sub"} {
			if _, ok := inner[k]; !ok {
				return refuse(ReasonClaims, "missing claim act."+k)
			}
		}
	}
	return nil
}

// objectMembers splits a JSON object into its members, refusing duplicates and
// anything after the object.
func objectMembers(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, refuse(ReasonClaims, "payload is not a JSON object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, refuseWrap(ReasonClaims, "payload is not valid JSON", err)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, refuse(ReasonClaims, "payload is not valid JSON")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, refuseWrap(ReasonClaims, "payload is not valid JSON", err)
		}
		if _, dup := out[key]; dup {
			return nil, refuse(ReasonClaims, "duplicate claim "+strconv.Quote(key))
		}
		out[key] = raw
	}
	if _, err := dec.Token(); err != nil {
		return nil, refuseWrap(ReasonClaims, "payload is not valid JSON", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, refuse(ReasonClaims, "data after the payload object")
	}
	return out, nil
}

// decodeStrict decodes the members-checked payload into v, refusing type mismatches
// (a string for a number, a fraction for an integer).
func decodeStrict(payload []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return refuseWrap(ReasonClaims, "claim has the wrong type", err)
	}
	return nil
}

func nonEmpty(fields map[string]string) error {
	for name, v := range fields {
		if v == "" {
			return refuse(ReasonClaims, "empty claim "+name)
		}
	}
	return nil
}

func (p *profile) checkTimes(t Times) error {
	if t.IssuedAt < 0 || t.NotBefore < 0 || t.Expiry < 0 {
		return refuse(ReasonClaims, "negative time")
	}
	if t.Expiry <= t.IssuedAt || t.Expiry-t.IssuedAt > MaxLifetimeSeconds {
		return refuse(ReasonLifetime, "exp must be within 60 s after iat")
	}
	if t.NotBefore >= t.Expiry {
		return refuse(ReasonClaims, "nbf must be before exp")
	}
	return nil
}

func (p *profile) checkBinding(b Binding) error {
	if !methods[b.HTTPMethod] {
		return refuse(ReasonClaims, "http_method not allowed")
	}
	if !p.path.MatchString(b.HTTPPath) {
		return refuse(ReasonClaims, "http_path outside this profile's prefix")
	}
	if !hex64.MatchString(b.BodySHA256) {
		return refuse(ReasonClaims, "body_sha256 is not lower-case hex SHA-256")
	}
	if b.HTTPMethod == http.MethodGet {
		if b.IdempotencyKey != "" {
			return refuse(ReasonClaims, "a GET carries no idempotency_key")
		}
		if b.BodySHA256 != EmptyBodySHA256 {
			return refuse(ReasonClaims, "a GET binds the empty body")
		}
	} else if b.IdempotencyKey == "" {
		return refuse(ReasonClaims, "idempotency_key required for "+b.HTTPMethod)
	}
	return nil
}

// validate checks everything the actor schema states, plus the 60 s lifetime.
func (c *ActorClaims) validate() error {
	if err := nonEmpty(map[string]string{
		"iss": c.Issuer, "sub": c.Subject, "azp": c.AuthorizedParty, "site_id": c.SiteID,
		"mandate_id": c.MandateID, "scope": c.Scope, "jti": c.ID, "act.sub": c.Act.Subject,
		"site_revision": c.SiteRevision,
	}); err != nil {
		return err
	}
	if c.Audience != AudienceCN {
		return refuse(ReasonAudience, "aud must be "+AudienceCN)
	}
	if u, err := url.Parse(c.Act.Issuer); err != nil || !u.IsAbs() {
		return refuse(ReasonClaims, "act.iss must be an absolute URI")
	}
	if utf8.RuneCountInString(c.SiteRevision) > maxSiteRevisionLen {
		return refuse(ReasonClaims, "site_revision longer than 80 characters")
	}
	if c.AssignmentGeneration < 0 || c.AccessEpoch < 0 || c.MandateRevision < 0 {
		return refuse(ReasonClaims, "negative generation, epoch or revision")
	}
	if !scopeSyntax.MatchString(c.Scope) {
		return refuse(ReasonClaims, "scope is not a space-separated list of scope tokens")
	}
	if err := actorProfile.checkTimes(c.Times); err != nil {
		return err
	}
	return actorProfile.checkBinding(c.Binding)
}

// validate checks everything the request schema states, plus the 60 s lifetime.
func (c *RequestClaims) validate() error {
	if err := nonEmpty(map[string]string{
		"iss": c.Issuer, "sub": c.Subject, "scope": c.Scope, "jti": c.ID,
	}); err != nil {
		return err
	}
	if c.Audience != AudienceStorieon {
		return refuse(ReasonAudience, "aud must be "+AudienceStorieon)
	}
	if !scopeSyntax.MatchString(c.Scope) {
		return refuse(ReasonClaims, "scope is not a space-separated list of scope tokens")
	}
	if err := requestProfile.checkTimes(c.Times); err != nil {
		return err
	}
	return requestProfile.checkBinding(c.Binding)
}

// Use is a spent jti: the replay store keeps it until Until (Unix seconds).
type Use struct {
	Issuer string
	ID     string
	// RequestHash identifies the request the jti was spent on. A repeat for the same
	// request may replay the earlier result; any other request is a replay (spec 5.8).
	RequestHash string
	Until       int64
}

func newUse(typ, issuer, id string, b Binding, until int64) Use {
	h := sha256.New()
	for _, part := range []string{typ, b.HTTPMethod, b.HTTPPath, b.BodySHA256, b.IdempotencyKey} {
		_, _ = h.Write([]byte(strconv.Itoa(len(part)) + ":" + part + ";"))
	}
	return Use{Issuer: issuer, ID: id, RequestHash: hex.EncodeToString(h.Sum(nil)), Until: until}
}
