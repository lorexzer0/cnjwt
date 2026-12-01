# cnjwt

This module holds the signing and verification rules for the short-lived JWTs exchanged between Storieon and CN-Panel. Both services import it, so the rules exist once.

| Profile | typ | aud | Header | Direction |
| --- | --- | --- | --- | --- |
| Actor assertion | `cn-actor+jwt` | `cn-api` | `X-Storieon-Actor-Assertion` | Storieon → CN `/internal/v1/storieon/*`, `/api/v1/*` |
| Request assertion | `cn-request+jwt` | `storieon-internal` | `Authorization: Bearer` | CN → Storieon `/internal/cn/v1/*` |

The actor payload follows CN's contract `schemas/actor-assertion.schema.json` (CN-Panel spec 5.8). The request payload follows [schema/request-assertion.schema.json](schema/request-assertion.schema.json).

## Rules

- **Algorithms and header:** ES256 (P-256) or EdDSA (Ed25519) only. The header holds `alg`, `kid` and `typ` and nothing else, so `jku`, `x5u`, `jwk`, `x5c`, `crit` and `alg: none` are refused. The key comes from one configured key set, never from the token.
- **Lifetime and clock skew:** a token lives at most 60 s (`exp ≤ iat + 60`). Verification tolerates 30 s of clock skew.
- **Request binding:** each token is bound to one request:
  - the method;
  - the exact escaped path, including the API prefix (a query string is refused);
  - the SHA-256 of the exact body bytes, received uncompressed;
  - for anything but GET, the `Idempotency-Key` header.

  A GET has no body, binds the empty-body hash and has no idempotency key.
- **Strict claims:** a token with an unknown, duplicate, missing or null claim is refused. Integers must be whole numbers and strings must be strings. `site_revision` is 1–80 characters and stays a string. `scope` follows RFC 6749 syntax.
- **One use per jti:** `Verifier` with a `ReplayStore` spends each jti and answers `ReplayFirst`, `ReplayRepeat` (same request) or a `replay` refusal (another request). Without a store, the caller records `claims.Use(skew)` itself, for example in the same transaction as its idempotency record (spec 5.8).
- **Key sets:** `RemoteKeys` reads one fixed https URL. It refreshes hourly, and for an unknown kid it fetches again at most once a minute. When a refresh fails, it keeps using the cached set. A set with private key material is refused, and `JWKS()` will not publish one.
- **Errors:** every refusal is a `*RefusedError` with a stable `Reason`. A transient reason (`keys_unavailable`, `replay_unavailable`) means answer 503, any other means 401. Messages never carry claim values.

## Use

```go
// Storieon: sign, send.
signer, _ := cnjwt.NewSigner(kid, privateKey)
req := cnjwt.Request{Method: "POST", Path: "/internal/v1/storieon/domain-orders", IdempotencyKey: key, Body: body}
token, _ := signer.SignActor(claims, req)
httpReq, _ := cnjwt.NewHTTPRequest(ctx, "https://api.cn-panel.example", req)
httpReq.Header.Set(cnjwt.HeaderActor, token)

// CN: receive, verify.
keys, _ := cnjwt.NewRemoteKeys(storieonJWKSURL, nil)
verifier, _ := cnjwt.NewVerifier(storieonIssuer, keys)
req, err := cnjwt.ReadRequest(r, 1<<20)
claims, _, err := verifier.VerifyActor(ctx, r.Header.Get(cnjwt.HeaderActor), req)
```

## Test vectors

`testdata/` holds CN's contract examples (`actor-*.example.*`) and golden vectors made with a fixed Ed25519 key. Ed25519 signatures are deterministic, so `vector-actor-eddsa.jwt` and `vector-request-eddsa.jwt` are byte-exact; `vector-jwks.json` verifies them. The vector key is derived in `cnjwt_test.go` and is public, so never use it outside tests. After an intended change, regenerate the vectors with `go test -run TestGoldenVectors -update`.

## Checks

```sh
golangci-lint fmt ./... && golangci-lint run ./... && go test ./...
```
