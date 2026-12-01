package cnjwt

import (
	"errors"
)

// Reason is a stable code for a refused token or request, safe to log and audit: it never
// carries token content.
type Reason string

// The reasons a token or a request is refused.
const (
	ReasonMalformed         Reason = "malformed"          // not a compact JWS, too long, bad encoding
	ReasonHeader            Reason = "header"             // wrong typ, missing kid, forbidden parameter
	ReasonAlgorithm         Reason = "algorithm"          // alg outside ES256/EdDSA or not the key's
	ReasonUnknownKey        Reason = "unknown_key"        // kid not in the configured key set
	ReasonKeysUnavailable   Reason = "keys_unavailable"   // the key set could not be fetched (transient)
	ReasonSignature         Reason = "signature"          // the signature does not verify
	ReasonClaims            Reason = "claims"             // a claim is missing, unknown, null or malformed
	ReasonIssuer            Reason = "issuer"             // iss is not the configured issuer
	ReasonAudience          Reason = "audience"           // aud is not this profile's audience
	ReasonLifetime          Reason = "lifetime"           // exp is not within 60 s after iat
	ReasonExpired           Reason = "expired"            // exp has passed
	ReasonNotYetValid       Reason = "not_yet_valid"      // nbf or iat lies in the future
	ReasonBinding           Reason = "binding"            // method, path, body or key differ from the request
	ReasonRequest           Reason = "request"            // the HTTP request itself cannot be bound
	ReasonReplay            Reason = "replay"             // the jti was used for a different request
	ReasonReplayUnavailable Reason = "replay_unavailable" // the replay store failed (transient)
)

// RefusedError is returned for every refused token or request. Its message names the
// reason and the claim or parameter at fault, never a value taken from the token.
type RefusedError struct {
	Reason Reason
	Detail string
	err    error
}

func (e *RefusedError) Error() string {
	if e.Detail == "" {
		return "cnjwt: " + string(e.Reason)
	}
	return "cnjwt: " + string(e.Reason) + ": " + e.Detail
}

func (e *RefusedError) Unwrap() error { return e.err }

// Transient reports whether the refusal says nothing about the token itself (the key
// set or the replay store was unreachable), so the caller should answer 503, not 401.
func (e *RefusedError) Transient() bool {
	return e.Reason == ReasonKeysUnavailable || e.Reason == ReasonReplayUnavailable
}

// ReasonOf returns the reason of a RefusedError in err's chain, or "" when there is none.
func ReasonOf(err error) Reason {
	var r *RefusedError
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

func refuse(reason Reason, detail string) *RefusedError {
	return &RefusedError{Reason: reason, Detail: detail}
}

func refuseWrap(reason Reason, detail string, err error) *RefusedError {
	return &RefusedError{Reason: reason, Detail: detail, err: err}
}
