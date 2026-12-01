// Package cnjwt signs and verifies the short-lived, request-bound JWTs that pass between
// Storieon and CN-Panel. Both services import it, so the rules live in one place.
//
// Two profiles share one set of rules:
//
//   - The actor assertion (typ "cn-actor+jwt", audience "cn-api") goes in the
//     X-Storieon-Actor-Assertion header when Storieon calls CN's internal facade
//     (/internal/v1/storieon/...) or public API (/api/v1/...). It names the person,
//     the mini-site and the mandate the call acts for. Its payload follows CN's
//     contract schemas/actor-assertion.schema.json (CN-Panel spec 5.8).
//   - The request assertion (typ "cn-request+jwt", audience "storieon-internal") is
//     CN's bearer token when CN calls Storieon (/internal/cn/v1/...). Its payload follows
//     schema/request-assertion.schema.json in this module.
//
// Both kinds are bound to one HTTP request: the method, the exact escaped path
// (a query string is refused), the SHA-256 of the exact body bytes and, except for GET,
// the Idempotency-Key header. Neither lives more than 60 seconds. They are signed with
// ES256 or EdDSA under a configured kid. Only the alg, kid and typ header parameters are
// accepted, so jku, x5u, jwk, x5c, crit and alg "none" are refused. Claims are decoded
// strictly: an unknown, duplicate, missing or null member is refused.
//
// A jti is used once. The verifier reports a repeat through a ReplayStore when one is
// configured. CN can instead record the use inside its idempotency transaction (spec 5.8)
// with the Use value of the verified claims.
package cnjwt
