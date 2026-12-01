package cnjwt_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/lorexzer0/cnjwt"
)

var update = flag.Bool("update", false, "rewrite the golden vectors in testdata")

const (
	storieonIssuer = "https://login.storieon.example"
	cnIssuer       = "https://auth.cn-panel.example"
	vectorKid      = "storieon-actor-vector-1"
)

// vectorKey is the fixed Ed25519 key of the golden vectors. Ed25519 signatures are
// deterministic, so the same claims always give the same token.
func vectorKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("cnjwt test vector key 1"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readJSON(t *testing.T, name string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(readFile(t, name), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func at(unix int64) func() time.Time { return func() time.Time { return time.Unix(unix, 0) } }

// exampleClaims is the CN contract's example payload as ActorClaims.
func exampleClaims(t *testing.T, name string) cnjwt.ActorClaims {
	t.Helper()
	var c cnjwt.ActorClaims
	if err := json.Unmarshal(readFile(t, name), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func examplePost(t *testing.T) cnjwt.Request {
	t.Helper()
	return cnjwt.Request{
		Method:         http.MethodPost,
		Path:           "/internal/v1/storieon/domain-orders",
		IdempotencyKey: "order_example_01",
		Body:           readFile(t, "actor-request-body.example.txt"),
	}
}

func exampleGet() cnjwt.Request {
	return cnjwt.Request{Method: http.MethodGet, Path: "/internal/v1/storieon/domain-orders/order_demo_01"}
}

func staticKeys(t *testing.T, keys ...jose.JSONWebKey) *cnjwt.StaticKeys {
	t.Helper()
	s, err := cnjwt.NewStaticKeys(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newSigner(t *testing.T, kid string, key any, opts ...cnjwt.SignerOption) *cnjwt.Signer {
	t.Helper()
	s, err := cnjwt.NewSigner(kid, key, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newVerifier(t *testing.T, issuer string, keys cnjwt.KeySource, opts ...cnjwt.VerifierOption) *cnjwt.Verifier {
	t.Helper()
	v, err := cnjwt.NewVerifier(issuer, keys, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func payloadOf(t *testing.T, token string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// The contract's example body hashes to the example's body_sha256, and a GET binds the
// empty body.
func TestContractBodyHashes(t *testing.T) {
	post := readJSON(t, "actor-assertion.example.json")
	if got := cnjwt.BodySHA256(readFile(t, "actor-request-body.example.txt")); got != post["body_sha256"] {
		t.Fatalf("body hash %s, example says %v", got, post["body_sha256"])
	}
	get := readJSON(t, "actor-assertion-get.example.json")
	if get["body_sha256"] != cnjwt.EmptyBodySHA256 || cnjwt.BodySHA256(nil) != cnjwt.EmptyBodySHA256 {
		t.Fatal("empty body hash differs from the contract")
	}
}

// Signing the contract's examples at their iat gives exactly the example payloads, and
// they verify.
func TestContractExamplesRoundTrip(t *testing.T) {
	cases := []struct {
		file string
		req  cnjwt.Request
	}{
		{"actor-assertion.example.json", examplePost(t)},
		{"actor-assertion-get.example.json", exampleGet()},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			want := readJSON(t, tc.file)
			c := exampleClaims(t, tc.file)
			iat := c.IssuedAt
			c.Times, c.Binding = cnjwt.Times{}, cnjwt.Binding{}
			s := newSigner(t, vectorKid, vectorKey(), cnjwt.WithClock(at(iat)))
			token, err := s.SignActor(c, tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if got := payloadOf(t, token); !reflect.DeepEqual(got, want) {
				t.Fatalf("payload\n got %v\nwant %v", got, want)
			}
			v := newVerifier(t, storieonIssuer, staticKeys(t, s.PublicJWK()), cnjwt.WithVerifyClock(at(iat+5)))
			got, out, err := v.VerifyActor(context.Background(), token, tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if out != cnjwt.ReplayUnchecked || got.SiteRevision != "8" || got.Act.Subject != "service_storieon_domain_bff" {
				t.Fatalf("unexpected result %v %+v", out, got)
			}
		})
	}
}

// The golden vectors: a fixed key and fixed claims give a byte-exact token, so any
// implementation can check itself against testdata/vector-*.
func TestGoldenVectors(t *testing.T) {
	c := exampleClaims(t, "actor-assertion.example.json")
	iat := c.IssuedAt
	c.Times, c.Binding = cnjwt.Times{}, cnjwt.Binding{}
	s := newSigner(t, vectorKid, vectorKey(), cnjwt.WithClock(at(iat)))
	actor, err := s.SignActor(c, examplePost(t))
	if err != nil {
		t.Fatal(err)
	}
	req := cnjwt.Request{
		Method: http.MethodPost, Path: "/internal/cn/v1/payments/intents",
		IdempotencyKey: "cn_order_demo_01:pay:1", Body: []byte(`{"order_id":"order_demo_01","amount":{"minor":1290000,"currency":"HUF"}}`),
	}
	request, err := s.SignRequest(cnjwt.RequestClaims{
		Issuer: storieonIssuer, Subject: "cn-panel", Scope: "payments:intent", ID: "request_vector_01",
	}, req)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := cnjwt.JWKS(s.PublicJWK())
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"vector-actor-eddsa.jwt":   []byte(actor + "\n"),
		"vector-request-eddsa.jwt": []byte(request + "\n"),
		"vector-request-body.json": req.Body,
		"vector-jwks.json":         append(jwks, '\n'),
	}
	for name, data := range files {
		if *update {
			if err := os.WriteFile("testdata/"+name, data, 0o600); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if got := readFile(t, name); !bytes.Equal(got, data) {
			t.Errorf("%s differs from the golden file (run go test -update after an intended change)", name)
		}
	}
	keys, err := cnjwt.ParseJWKS(readFile(t, "vector-jwks.json"))
	if err != nil {
		t.Fatal(err)
	}
	v := newVerifier(t, storieonIssuer, keys, cnjwt.WithVerifyClock(at(iat)))
	if _, _, err := v.VerifyActor(context.Background(), strings.TrimSpace(string(readFile(t, "vector-actor-eddsa.jwt"))), examplePost(t)); err != nil {
		t.Fatal(err)
	}
}

// ES256 works for both profiles, through the HTTP helpers.
func TestES256OverHTTP(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := newSigner(t, "cn-1", key)
	v := newVerifier(t, cnIssuer, staticKeys(t, s.PublicJWK()), cnjwt.WithReplayStore(cnjwt.NewMemoryReplayStore(nil)))

	var handlerBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := cnjwt.ReadRequest(r, 1<<16)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		c, out, err := v.VerifyRequest(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), req)
		if err != nil || out != cnjwt.ReplayFirst || !c.HasScopes("ledger:post") || c.HasScopes("payments:intent") {
			http.Error(w, "refused", http.StatusUnauthorized)
			return
		}
		handlerBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	body := []byte(`{"entries":[{"account":"reseller:p1","minor":1500}]}`)
	req := cnjwt.Request{Method: http.MethodPost, Path: "/internal/cn/v1/ledger/transactions", IdempotencyKey: "k1", Body: body}
	token, err := s.SignRequest(cnjwt.RequestClaims{Issuer: cnIssuer, Subject: "cn-panel", Scope: "ledger:post"}, req)
	if err != nil {
		t.Fatal(err)
	}
	send := func() int {
		hr, err := cnjwt.NewHTTPRequest(context.Background(), srv.URL, req)
		if err != nil {
			t.Fatal(err)
		}
		hr.Header.Set("Authorization", "Bearer "+token)
		resp, err := srv.Client().Do(hr)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := send(); code != http.StatusNoContent || !bytes.Equal(handlerBody, body) {
		t.Fatalf("first send %d, handler read %q", code, handlerBody)
	}
	if code := send(); code != http.StatusUnauthorized {
		t.Fatalf("a repeated jti answered %d", code)
	}
}

// rawToken signs any header and payload with key, so malformed tokens can be made.
func rawToken(key ed25519.PrivateKey, header, payload []byte) string {
	in := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return in + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(in)))
}

func mutate(t *testing.T, payload []byte, f func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRefusals(t *testing.T) {
	key := vectorKey()
	example := readFile(t, "actor-assertion.example.json")
	iat := exampleClaims(t, "actor-assertion.example.json").IssuedAt
	okHeader := []byte(`{"alg":"EdDSA","kid":"` + vectorKid + `","typ":"cn-actor+jwt"}`)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := staticKeys(t,
		jose.JSONWebKey{Key: key.Public(), KeyID: vectorKid},
		jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "ec-key"},
	)
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	del := func(k string) func(map[string]any) { return func(m map[string]any) { delete(m, k) } }

	cases := []struct {
		name   string
		token  string
		req    cnjwt.Request
		now    int64
		reason cnjwt.Reason
	}{
		{"valid", rawToken(key, okHeader, example), examplePost(t), iat, ""},
		{"inside skew after exp", rawToken(key, okHeader, example), examplePost(t), iat + 60 + 29, ""},
		{"expired", rawToken(key, okHeader, example), examplePost(t), iat + 60 + 30, cnjwt.ReasonExpired},
		{"not yet valid", rawToken(key, okHeader, example), examplePost(t), iat - 31, cnjwt.ReasonNotYetValid},
		{"garbage", "abc", examplePost(t), iat, cnjwt.ReasonMalformed},
		{"too long", strings.Repeat("a", cnjwt.MaxTokenBytes+1), examplePost(t), iat, cnjwt.ReasonMalformed},
		{"alg none", base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"x","typ":"cn-actor+jwt"}`)) + "." + base64.RawURLEncoding.EncodeToString(example) + ".", examplePost(t), iat, cnjwt.ReasonMalformed},
		{"alg HS256", rawToken(key, []byte(`{"alg":"HS256","kid":"`+vectorKid+`","typ":"cn-actor+jwt"}`), example), examplePost(t), iat, cnjwt.ReasonAlgorithm},
		{"alg of another key", rawToken(key, []byte(`{"alg":"EdDSA","kid":"ec-key","typ":"cn-actor+jwt"}`), example), examplePost(t), iat, cnjwt.ReasonAlgorithm},
		{"jku header", rawToken(key, []byte(`{"alg":"EdDSA","kid":"`+vectorKid+`","typ":"cn-actor+jwt","jku":"https://evil.example/jwks"}`), example), examplePost(t), iat, cnjwt.ReasonHeader},
		{"crit header", rawToken(key, []byte(`{"alg":"EdDSA","kid":"`+vectorKid+`","typ":"cn-actor+jwt","crit":["exp"]}`), example), examplePost(t), iat, cnjwt.ReasonHeader},
		{"duplicate header", rawToken(key, []byte(`{"alg":"EdDSA","kid":"`+vectorKid+`","typ":"cn-actor+jwt","typ":"JWT"}`), example), examplePost(t), iat, cnjwt.ReasonHeader},
		{"wrong typ", rawToken(key, []byte(`{"alg":"EdDSA","kid":"`+vectorKid+`","typ":"cn-request+jwt"}`), example), examplePost(t), iat, cnjwt.ReasonHeader},
		{"no kid", rawToken(key, []byte(`{"alg":"EdDSA","typ":"cn-actor+jwt"}`), example), examplePost(t), iat, cnjwt.ReasonHeader},
		{"unknown kid", rawToken(key, []byte(`{"alg":"EdDSA","kid":"other","typ":"cn-actor+jwt"}`), example), examplePost(t), iat, cnjwt.ReasonUnknownKey},
		{"bad signature", rawToken(ed25519.NewKeyFromSeed(make([]byte, 32)), okHeader, example), examplePost(t), iat, cnjwt.ReasonSignature},
		{"unknown claim", rawToken(key, okHeader, mutate(t, example, set("tenant_id", "t1"))), examplePost(t), iat, cnjwt.ReasonClaims},
		{"unknown act claim", rawToken(key, okHeader, mutate(t, example, set("act", map[string]any{"iss": storieonIssuer, "sub": "s", "x": 1}))), examplePost(t), iat, cnjwt.ReasonClaims},
		{"duplicate claim", rawToken(key, okHeader, bytes.Replace(example, []byte(`"site_id": "site_demo_01",`), []byte(`"site_id": "site_demo_01", "site_id": "site_other",`), 1)), examplePost(t), iat, cnjwt.ReasonClaims},
		{"missing claim", rawToken(key, okHeader, mutate(t, example, del("access_epoch"))), examplePost(t), iat, cnjwt.ReasonClaims},
		{"null claim", rawToken(key, okHeader, mutate(t, example, set("access_epoch", nil))), examplePost(t), iat, cnjwt.ReasonClaims},
		{"fractional integer", rawToken(key, okHeader, mutate(t, example, set("access_epoch", 4.5))), examplePost(t), iat, cnjwt.ReasonClaims},
		{"numeric site_revision", rawToken(key, okHeader, mutate(t, example, set("site_revision", 8))), examplePost(t), iat, cnjwt.ReasonClaims},
		{"negative epoch", rawToken(key, okHeader, mutate(t, example, set("access_epoch", -1))), examplePost(t), iat, cnjwt.ReasonClaims},
		{"site_revision too long", rawToken(key, okHeader, mutate(t, example, set("site_revision", strings.Repeat("é", 81)))), examplePost(t), iat, cnjwt.ReasonClaims},
		{"bad scope syntax", rawToken(key, okHeader, mutate(t, example, set("scope", "domains:register  sites:bind"))), examplePost(t), iat, cnjwt.ReasonClaims},
		{"lifetime 61 s", rawToken(key, okHeader, mutate(t, example, set("exp", iat+61))), examplePost(t), iat, cnjwt.ReasonLifetime},
		{"wrong audience", rawToken(key, okHeader, mutate(t, example, set("aud", "storieon-internal"))), examplePost(t), iat, cnjwt.ReasonAudience},
		{"wrong issuer", rawToken(key, okHeader, mutate(t, example, set("iss", "https://other.example"))), examplePost(t), iat, cnjwt.ReasonIssuer},
		{"path outside prefix", rawToken(key, okHeader, mutate(t, example, set("http_path", "/internal/cn/v1/x"))), examplePost(t), iat, cnjwt.ReasonClaims},
		{"other method", rawToken(key, okHeader, example), cnjwt.Request{Method: http.MethodPut, Path: examplePost(t).Path, IdempotencyKey: "order_example_01", Body: examplePost(t).Body}, iat, cnjwt.ReasonBinding},
		{"other path", rawToken(key, okHeader, example), cnjwt.Request{Method: http.MethodPost, Path: "/internal/v1/storieon/domain-quotes", IdempotencyKey: "order_example_01", Body: examplePost(t).Body}, iat, cnjwt.ReasonBinding},
		{"reformatted body", rawToken(key, okHeader, example), cnjwt.Request{Method: http.MethodPost, Path: examplePost(t).Path, IdempotencyKey: "order_example_01", Body: append(examplePost(t).Body, '\n')}, iat, cnjwt.ReasonBinding},
		{"other idempotency key", rawToken(key, okHeader, example), cnjwt.Request{Method: http.MethodPost, Path: examplePost(t).Path, IdempotencyKey: "order_example_02", Body: examplePost(t).Body}, iat, cnjwt.ReasonBinding},
		{"post without idempotency claim", rawToken(key, okHeader, mutate(t, example, del("idempotency_key"))), examplePost(t), iat, cnjwt.ReasonClaims},
		{"get with idempotency claim", rawToken(key, okHeader, mutate(t, readFile(t, "actor-assertion-get.example.json"), set("idempotency_key", "k"))), exampleGet(), iat, cnjwt.ReasonClaims},
		{"get binding a body", rawToken(key, okHeader, mutate(t, readFile(t, "actor-assertion-get.example.json"), set("body_sha256", strings.Repeat("a", 64)))), exampleGet(), iat, cnjwt.ReasonClaims},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := newVerifier(t, storieonIssuer, keys, cnjwt.WithVerifyClock(at(tc.now)))
			_, _, err := v.VerifyActor(context.Background(), tc.token, tc.req)
			if got := cnjwt.ReasonOf(err); got != tc.reason {
				t.Fatalf("reason %q, want %q (%v)", got, tc.reason, err)
			}
			if err != nil && tc.reason != "" && strings.Contains(err.Error(), "site_demo_01") {
				t.Fatalf("error message carries a claim value: %v", err)
			}
		})
	}
}

func TestReplay(t *testing.T) {
	key := vectorKey()
	c := exampleClaims(t, "actor-assertion.example.json")
	iat := c.IssuedAt
	c.Times, c.Binding = cnjwt.Times{}, cnjwt.Binding{}
	s := newSigner(t, vectorKid, key, cnjwt.WithClock(at(iat)))
	token, err := s.SignActor(c, examplePost(t))
	if err != nil {
		t.Fatal(err)
	}
	store := cnjwt.NewMemoryReplayStore(at(iat))
	v := newVerifier(t, storieonIssuer, staticKeys(t, s.PublicJWK()), cnjwt.WithVerifyClock(at(iat)), cnjwt.WithReplayStore(store))
	ctx := context.Background()
	if _, out, err := v.VerifyActor(ctx, token, examplePost(t)); err != nil || out != cnjwt.ReplayFirst {
		t.Fatalf("first use: %v %v", out, err)
	}
	if _, out, err := v.VerifyActor(ctx, token, examplePost(t)); err != nil || out != cnjwt.ReplayRepeat {
		t.Fatalf("same request again: %v %v", out, err)
	}
	// The same jti signed into another request.
	other := examplePost(t)
	other.IdempotencyKey = "order_example_02"
	token2, err := s.SignActor(c, other)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.VerifyActor(ctx, token2, other); cnjwt.ReasonOf(err) != cnjwt.ReasonReplay {
		t.Fatalf("jti on another request: %v", err)
	}
	failing := newVerifier(t, storieonIssuer, staticKeys(t, s.PublicJWK()), cnjwt.WithVerifyClock(at(iat)), cnjwt.WithReplayStore(brokenStore{}))
	_, _, err = failing.VerifyActor(ctx, token, examplePost(t))
	var refused *cnjwt.RefusedError
	if !errors.As(err, &refused) || !refused.Transient() {
		t.Fatalf("a failing store must give a transient refusal: %v", err)
	}
}

type brokenStore struct{}

func (brokenStore) Spend(context.Context, cnjwt.Use) (cnjwt.ReplayOutcome, error) {
	return cnjwt.ReplayUnchecked, errors.New("redis down")
}

func TestRemoteKeys(t *testing.T) {
	key := vectorKey()
	jwks, err := cnjwt.JWKS(jose.JSONWebKey{Key: key.Public(), KeyID: vectorKid})
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write(jwks)
	}))
	defer srv.Close()
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	r, err := cnjwt.NewRemoteKeys(srv.URL, srv.Client(), cnjwt.WithRemoteClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := r.Key(ctx, vectorKid); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if _, err := r.Key(ctx, "made-up"); !errors.Is(err, cnjwt.ErrUnknownKey) {
			t.Fatalf("unknown kid: %v", err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("%d fetches within a minute, want 1", hits.Load())
	}
	now = now.Add(61 * time.Second)
	_, _ = r.Key(ctx, "made-up")
	if hits.Load() != 2 {
		t.Fatalf("%d fetches after a minute, want 2", hits.Load())
	}
	down.Store(true)
	now = now.Add(2 * time.Hour)
	if _, err := r.Key(ctx, vectorKid); err != nil {
		t.Fatalf("a failed refresh must keep the cached set: %v", err)
	}

	if _, err := cnjwt.NewRemoteKeys("http://keys.example/jwks", nil); err == nil {
		t.Fatal("plain http to a non-loopback host accepted")
	}
	cold, err := cnjwt.NewRemoteKeys(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	v := newVerifier(t, storieonIssuer, cold)
	_, _, err = v.VerifyActor(ctx, rawToken(key, []byte(`{"alg":"EdDSA","kid":"`+vectorKid+`","typ":"cn-actor+jwt"}`), readFile(t, "actor-assertion.example.json")), examplePost(t))
	if cnjwt.ReasonOf(err) != cnjwt.ReasonKeysUnavailable {
		t.Fatalf("unreachable key set: %v", err)
	}
}

func TestKeySetsRefusePrivateKeys(t *testing.T) {
	key := vectorKey()
	private, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: "k"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cnjwt.ParseJWKS(private); err == nil {
		t.Fatal("a key set with a private key was accepted")
	}
	if _, err := cnjwt.JWKS(jose.JSONWebKey{Key: key, KeyID: "k"}); err == nil {
		t.Fatal("JWKS published a private key")
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mixed, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &rsaKey.PublicKey, KeyID: "rsa", Use: "sig"},
		{Key: key.Public(), KeyID: "ed"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	set, err := cnjwt.ParseJWKS(mixed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := set.Key(context.Background(), "rsa"); !errors.Is(err, cnjwt.ErrUnknownKey) {
		t.Fatal("an RSA key was kept")
	}
	if _, err := set.Key(context.Background(), "ed"); err != nil {
		t.Fatal(err)
	}
}

func TestSignerRules(t *testing.T) {
	key := vectorKey()
	if _, err := cnjwt.NewSigner("k", key.Public()); err == nil {
		t.Fatal("a public key was accepted for signing")
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cnjwt.NewSigner("k", rsaKey); err == nil {
		t.Fatal("an RSA key was accepted")
	}
	if _, err := cnjwt.NewSigner("k", key, cnjwt.WithLifetime(61*time.Second)); err == nil {
		t.Fatal("a 61 s lifetime was accepted")
	}
	s := newSigner(t, "k", key, cnjwt.WithLifetime(30*time.Second))
	c := exampleClaims(t, "actor-assertion.example.json")
	c.ID = ""
	token, err := s.SignActor(c, examplePost(t))
	if err != nil {
		t.Fatal(err)
	}
	p := payloadOf(t, token)
	if p["exp"].(float64)-p["iat"].(float64) != 30 || len(p["jti"].(string)) != 22 {
		t.Fatalf("lifetime or jti wrong: %v", p)
	}
	if _, err := s.SignActor(c, cnjwt.Request{Method: http.MethodPost, Path: examplePost(t).Path}); cnjwt.ReasonOf(err) != cnjwt.ReasonRequest {
		t.Fatalf("a POST without idempotency key was signed: %v", err)
	}
	c.SiteID = ""
	if _, err := s.SignActor(c, examplePost(t)); cnjwt.ReasonOf(err) != cnjwt.ReasonClaims {
		t.Fatalf("incomplete claims were signed: %v", err)
	}
}

func TestReadRequestRefusals(t *testing.T) {
	cases := map[string]func() *http.Request{
		"query string": func() *http.Request {
			return httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/internal/cn/v1/x?a=1", http.NoBody)
		},
		"compressed": func() *http.Request {
			r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/internal/cn/v1/x", strings.NewReader("{}"))
			r.Header.Set("Content-Encoding", "gzip")
			r.Header.Set(cnjwt.HeaderIdempotencyKey, "k")
			return r
		},
		"two keys": func() *http.Request {
			r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/internal/cn/v1/x", strings.NewReader("{}"))
			r.Header.Add(cnjwt.HeaderIdempotencyKey, "a")
			r.Header.Add(cnjwt.HeaderIdempotencyKey, "b")
			return r
		},
		"too large": func() *http.Request {
			r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/internal/cn/v1/x", strings.NewReader(strings.Repeat("x", 17)))
			r.Header.Set(cnjwt.HeaderIdempotencyKey, "k")
			return r
		},
		"post without key": func() *http.Request {
			return httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/internal/cn/v1/x", strings.NewReader("{}"))
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := cnjwt.ReadRequest(mk(), 16); cnjwt.ReasonOf(err) != cnjwt.ReasonRequest {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
}
