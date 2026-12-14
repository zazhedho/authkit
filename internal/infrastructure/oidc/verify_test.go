package oidc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testIssuer = "https://issuer.example/"

type testFixture struct {
	provider  Provider
	verifier  *Verifier
	transport *fakeTransport
	rsaKey    *rsa.PrivateKey
	ecKey     *ecdsa.PrivateKey
}

type fakeTransport struct {
	mu                sync.Mutex
	discoveryBody     []byte
	discoveryStatus   int
	discoveryRedirect string
	jwksBody          []byte
	jwksStatus        int
	cacheControl      string
	blockDiscovery    <-chan struct{}
	discoveryEntered  chan struct{}
	discoveryOnce     sync.Once
	discoveryCalls    int
	jwksCalls         int
	httpCalls         int
	deadlines         []bool
}

func newTestFixture(t *testing.T, provider Provider) *testFixture {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	transport := &fakeTransport{
		discoveryStatus: http.StatusOK,
		jwksStatus:      http.StatusOK,
		cacheControl:    "public, max-age=3600",
		jwksBody:        makeJWKS(rsaJWK("rsa-1", &rsaKey.PublicKey, "RS256", "sig"), ecJWK(t, "ec-1", &ecKey.PublicKey, "ES256", "sig")),
	}
	transport.discoveryBody = makeDiscovery(provider.Issuer, "https://keys.other.example/jwks")
	verifier, err := NewVerifier(provider, &http.Client{Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	return &testFixture{provider: provider, verifier: verifier, transport: transport, rsaKey: rsaKey, ecKey: ecKey}
}

func defaultProvider() Provider {
	return Provider{Issuer: testIssuer, ClientIDs: []string{"client-1"}, Algs: []string{"RS256", "ES256"}}
}

func (f *fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	deadline, ok := req.Context().Deadline()
	f.deadlines = append(f.deadlines, ok && time.Until(deadline) > 0)
	if req.URL.Scheme != "https" {
		f.httpCalls++
		f.mu.Unlock()
		return testResponse(req, http.StatusOK, nil, nil), nil
	}
	if strings.HasSuffix(req.URL.Path, "/.well-known/openid-configuration") {
		f.discoveryCalls++
		body := append([]byte(nil), f.discoveryBody...)
		status := f.discoveryStatus
		redirect := f.discoveryRedirect
		block := f.blockDiscovery
		entered := f.discoveryEntered
		f.mu.Unlock()
		if block != nil {
			f.discoveryOnce.Do(func() { close(entered) })
			select {
			case <-block:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		}
		if redirect != "" {
			return testResponse(req, http.StatusFound, http.Header{"Location": []string{redirect}}, nil), nil
		}
		return testResponse(req, status, nil, body), nil
	}
	if req.URL.Path == "/jwks" {
		f.jwksCalls++
		body := append([]byte(nil), f.jwksBody...)
		status := f.jwksStatus
		cacheControl := f.cacheControl
		f.mu.Unlock()
		return testResponse(req, status, http.Header{"Cache-Control": []string{cacheControl}}, body), nil
	}
	f.mu.Unlock()
	return testResponse(req, http.StatusNotFound, nil, nil), nil
}

func testResponse(req *http.Request, status int, headers http.Header, body []byte) *http.Response {
	if headers == nil {
		headers = make(http.Header)
	}
	return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(bytes.NewReader(body)), Request: req}
}

func (f *fakeTransport) counts() (int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.discoveryCalls, f.jwksCalls, f.httpCalls
}

func makeDiscovery(issuer, jwksURI string) []byte {
	body, _ := json.Marshal(map[string]string{"issuer": issuer, "jwks_uri": jwksURI})
	return body
}

func makeJWKS(keys ...map[string]string) []byte {
	body, _ := json.Marshal(map[string]any{"keys": keys})
	return body
}

func rsaJWK(kid string, key *rsa.PublicKey, alg, use string) map[string]string {
	return map[string]string{
		"kid": kid,
		"kty": "RSA",
		"alg": alg,
		"use": use,
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
}

func ecJWK(t *testing.T, kid string, key *ecdsa.PublicKey, alg, use string) map[string]string {
	t.Helper()
	point, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"kid": kid,
		"kty": "EC",
		"crv": "P-256",
		"alg": alg,
		"use": use,
		"x":   base64.RawURLEncoding.EncodeToString(point[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(point[33:]),
	}
}

func (f *testFixture) claims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss":            f.provider.Issuer,
		"aud":            "client-1",
		"sub":            "subject-1",
		"nonce":          "nonce-1",
		"iat":            time.Now().Add(-time.Minute).Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
		"email":          " Jane@Example.COM ",
		"email_verified": true,
		"name":           "Jane",
		"picture":        "https://example.test/jane.png",
		"auth_time":      time.Now().Add(-2 * time.Hour).Unix(),
	}
}

func (f *testFixture) token(t *testing.T, method jwt.SigningMethod, signer any, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	tok.Header["kid"] = kid
	signed, err := tok.SignedString(signer)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func (f *testFixture) rsaToken(t *testing.T, mutate func(jwt.MapClaims)) string {
	t.Helper()
	claims := f.claims()
	if mutate != nil {
		mutate(claims)
	}
	return f.token(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
}

func TestNewVerifierRejectsInvalidProvider(t *testing.T) {
	cases := map[string]func(*Provider){
		"empty issuer":       func(p *Provider) { p.Issuer = "" },
		"http issuer":        func(p *Provider) { p.Issuer = "http://issuer.example" },
		"issuer query":       func(p *Provider) { p.Issuer = "https://issuer.example?tenant=1" },
		"issuer fragment":    func(p *Provider) { p.Issuer = "https://issuer.example#tenant" },
		"empty client ids":   func(p *Provider) { p.ClientIDs = nil },
		"blank client id":    func(p *Provider) { p.ClientIDs = []string{" "} },
		"none algorithm":     func(p *Provider) { p.Algs = []string{"none"} },
		"hmac algorithm":     func(p *Provider) { p.Algs = []string{"HS256"} },
		"mixed unsupported":  func(p *Provider) { p.Algs = []string{"RS256", "HS256"} },
		"unsupported casing": func(p *Provider) { p.Algs = []string{"rs256"} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			provider := defaultProvider()
			mutate(&provider)
			verifier, err := NewVerifier(provider, nil)
			if verifier != nil || !errors.Is(err, ErrNotConfigured) {
				t.Fatalf("verifier=%v err=%v, want ErrNotConfigured", verifier, err)
			}
		})
	}
}

func TestNewVerifierDefaultsToRS256(t *testing.T) {
	provider := defaultProvider()
	provider.Algs = nil
	f := newTestFixture(t, provider)
	if len(f.verifier.provider.Algs) != 1 || f.verifier.provider.Algs[0] != "RS256" {
		t.Fatalf("algs=%v, want [RS256]", f.verifier.provider.Algs)
	}
	if _, err := f.verifier.Verify(context.Background(), f.token(t, jwt.SigningMethodES256, f.ecKey, "ec-1", f.claims()), "nonce-1"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("ES256 with default algorithms: %v", err)
	}
}

func TestDiscoveryUsesIssuerPathAndExactIssuer(t *testing.T) {
	provider := defaultProvider()
	provider.Issuer = "https://issuer.example/tenant/"
	f := newTestFixture(t, provider)
	if _, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1"); err != nil {
		t.Fatal(err)
	}
	f.transport.mu.Lock()
	defer f.transport.mu.Unlock()
	if f.transport.discoveryCalls != 1 {
		t.Fatalf("discovery calls=%d, want 1", f.transport.discoveryCalls)
	}
}

func TestGoogleLegacyIssuerClaimIsAcceptedOnlyForCanonicalConfiguredIssuer(t *testing.T) {
	cases := []struct {
		name     string
		issuer   string
		wantPass bool
	}{
		{name: "canonical Google issuer", issuer: "https://accounts.google.com", wantPass: true},
		{name: "other issuer", issuer: testIssuer},
		{name: "Google issuer with trailing slash", issuer: "https://accounts.google.com/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			provider := Provider{Issuer: tc.issuer, ClientIDs: []string{"client-1"}, Algs: []string{"RS256"}}
			f := newTestFixture(t, provider)
			identity, err := f.verifier.Verify(context.Background(), f.rsaToken(t, func(claims jwt.MapClaims) {
				claims["iss"] = "accounts.google.com"
			}), "nonce-1")
			if tc.wantPass {
				if err != nil {
					t.Fatal(err)
				}
				if identity.Issuer != provider.Issuer {
					t.Fatalf("identity issuer = %q, want configured issuer %q", identity.Issuer, provider.Issuer)
				}
				return
			}
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("err = %v, want ErrInvalidToken", err)
			}
		})
	}
}

func TestGoogleDiscoveryIssuerStillMatchesExactly(t *testing.T) {
	provider := Provider{Issuer: "https://accounts.google.com", ClientIDs: []string{"client-1"}, Algs: []string{"RS256"}}
	f := newTestFixture(t, provider)
	f.transport.discoveryBody = makeDiscovery("accounts.google.com", "https://keys.other.example/jwks")
	_, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1")
	if !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("err = %v, want ErrKeysUnavailable", err)
	}
}

func TestDiscoveryIssuerMismatchIsKeysUnavailable(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	f.transport.discoveryBody = makeDiscovery("https://attacker.example/", "https://keys.other.example/jwks")
	_, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1")
	if !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("err=%v, want ErrKeysUnavailable", err)
	}
}

func TestDiscoveryFailureIsKeysUnavailable(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	f.transport.discoveryStatus = http.StatusServiceUnavailable
	_, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1")
	if !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("err=%v, want ErrKeysUnavailable", err)
	}
}

func TestDiscoveryRejectsHTTPJWKSURI(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	f.transport.discoveryBody = makeDiscovery(testIssuer, "http://keys.other.example/jwks")
	_, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1")
	if !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("err=%v, want ErrKeysUnavailable", err)
	}
}

func TestDiscoveryRedirectCannotDowngradeToHTTP(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	f.transport.discoveryRedirect = "http://issuer.example/openid-configuration"
	_, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1")
	if !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("err=%v, want ErrKeysUnavailable", err)
	}
	_, _, httpCalls := f.transport.counts()
	if httpCalls != 0 {
		t.Fatalf("HTTP requests=%d, want 0", httpCalls)
	}
}

func TestCustomRedirectCannotDowngradeToHTTP(t *testing.T) {
	provider := defaultProvider()
	transport := &fakeTransport{
		discoveryStatus: http.StatusOK,
		jwksStatus:      http.StatusOK,
		jwksBody:        makeJWKS(),
	}
	transport.discoveryBody = makeDiscovery(provider.Issuer, "https://keys.other.example/jwks")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	transport.jwksBody = makeJWKS(rsaJWK("rsa-1", &key.PublicKey, "RS256", "sig"))
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			req.URL.Scheme = "http"
			return nil
		},
	}
	verifier, err := NewVerifier(provider, client)
	if err != nil {
		t.Fatal(err)
	}
	transport.discoveryRedirect = "https://issuer.example/openid-configuration"
	claims := jwt.MapClaims{"iss": provider.Issuer, "aud": "client-1", "sub": "subject-1", "nonce": "nonce-1", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "rsa-1"
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	_, err = verifier.Verify(context.Background(), signed, "nonce-1")
	if !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("err=%v, want ErrKeysUnavailable", err)
	}
	_, _, httpCalls := transport.counts()
	if httpCalls != 0 {
		t.Fatalf("HTTP requests=%d, want 0", httpCalls)
	}
}

func TestDiscoveryAndJWKSRequestsHaveTimeout(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	if _, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1"); err != nil {
		t.Fatal(err)
	}
	f.transport.mu.Lock()
	defer f.transport.mu.Unlock()
	if len(f.transport.deadlines) != 2 || !f.transport.deadlines[0] || !f.transport.deadlines[1] {
		t.Fatalf("request deadlines=%v, want deadline on discovery and JWKS", f.transport.deadlines)
	}
}

type verifyAlgorithmCase struct {
	name   string
	method jwt.SigningMethod
	signer any
	kid    string
}

func TestVerifiesRS256AndES256WithRemoteJWKSHost(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	for _, tc := range []verifyAlgorithmCase{
		{"RS256", jwt.SigningMethodRS256, f.rsaKey, "rsa-1"},
		{"ES256", jwt.SigningMethodES256, f.ecKey, "ec-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertVerifiedAlgorithmIdentity(t, f, tc)
		})
	}
}

func assertVerifiedAlgorithmIdentity(t *testing.T, f *testFixture, tc verifyAlgorithmCase) {
	t.Helper()
	claims := f.claims()
	issuedAt := time.Unix(claims["iat"].(int64), 0)
	expiresAt := time.Unix(claims["exp"].(int64), 0)
	identity, err := f.verifier.Verify(context.Background(), f.token(t, tc.method, tc.signer, tc.kid, claims), "nonce-1")
	if err != nil {
		t.Fatal(err)
	}
	if identity.Issuer != f.provider.Issuer || identity.Subject != "subject-1" || identity.Audience != "client-1" {
		t.Fatalf("identity=%+v", identity)
	}
	if identity.Email != "jane@example.com" || !identity.EmailVerified {
		t.Fatalf("email identity=%+v", identity)
	}
	if !identity.IssuedAt.Equal(issuedAt) {
		t.Fatalf("issued at=%v", identity.IssuedAt)
	}
	if !identity.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("expires at=%v, want %v", identity.ExpiresAt, expiresAt)
	}
	if identity.AuthTime.IsZero() || identity.Name != "Jane" || identity.Picture == "" {
		t.Fatalf("optional identity fields=%+v", identity)
	}
}

func TestDateClaimsAllowAtMostSixtySecondsClockSkew(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	for _, tc := range []struct {
		name   string
		mutate func(jwt.MapClaims)
		valid  bool
	}{
		{"iat 30 seconds ahead", func(c jwt.MapClaims) { c["iat"] = time.Now().Add(30 * time.Second).Unix() }, true},
		{"iat 2 minutes ahead", func(c jwt.MapClaims) { c["iat"] = time.Now().Add(2 * time.Minute).Unix() }, false},
		{"nbf 30 seconds ahead", func(c jwt.MapClaims) { c["nbf"] = time.Now().Add(30 * time.Second).Unix() }, true},
		{"nbf 2 minutes ahead", func(c jwt.MapClaims) { c["nbf"] = time.Now().Add(2 * time.Minute).Unix() }, false},
		{"exp 30 seconds ago", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-30 * time.Second).Unix() }, true},
		{"exp 2 minutes ago", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-2 * time.Minute).Unix() }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.verifier.Verify(context.Background(), f.rsaToken(t, tc.mutate), "nonce-1")
			if tc.valid && err != nil {
				t.Fatalf("within clock skew: %v", err)
			}
			if !tc.valid && !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("err=%v, want ErrInvalidToken", err)
			}
		})
	}
}

func TestTokenFailuresCollapseToErrInvalidToken(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	cases := []struct {
		name          string
		mutate        func(jwt.MapClaims)
		suppliedNonce string
	}{
		{"wrong issuer", func(c jwt.MapClaims) { c["iss"] = "https://evil.example" }, "nonce-1"},
		{"wrong audience", func(c jwt.MapClaims) { c["aud"] = "other-client" }, "nonce-1"},
		{"multiple audiences require azp", func(c jwt.MapClaims) { c["aud"] = []string{"client-1", "other"}; delete(c, "azp") }, "nonce-1"},
		{"azp must be allowed", func(c jwt.MapClaims) { c["aud"] = []string{"client-1", "other"}; c["azp"] = "other" }, "nonce-1"},
		{"expired", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-2 * time.Minute).Unix() }, "nonce-1"},
		{"missing exp", func(c jwt.MapClaims) { delete(c, "exp") }, "nonce-1"},
		{"future nbf", func(c jwt.MapClaims) { c["nbf"] = time.Now().Add(2 * time.Minute).Unix() }, "nonce-1"},
		{"future iat", func(c jwt.MapClaims) { c["iat"] = time.Now().Add(2 * time.Minute).Unix() }, "nonce-1"},
		{"missing iat", func(c jwt.MapClaims) { delete(c, "iat") }, "nonce-1"},
		{"missing subject", func(c jwt.MapClaims) { delete(c, "sub") }, "nonce-1"},
		{"subject over 255 bytes", func(c jwt.MapClaims) { c["sub"] = strings.Repeat("s", 256) }, "nonce-1"},
		{"missing nonce", func(c jwt.MapClaims) { delete(c, "nonce") }, "nonce-1"},
		{"wrong nonce", func(c jwt.MapClaims) { c["nonce"] = "different" }, "nonce-1"},
		{"empty supplied nonce", nil, ""},
		{"malformed email", func(c jwt.MapClaims) { c["email"] = "not an address" }, "nonce-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.verifier.Verify(context.Background(), f.rsaToken(t, tc.mutate), tc.suppliedNonce)
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("err=%v, want ErrInvalidToken", err)
			}
			if strings.Contains(err.Error(), "nonce-1") || strings.Contains(err.Error(), "subject-1") {
				t.Fatalf("error exposed token claim: %v", err)
			}
		})
	}
}

func TestTokenAlgorithmAndSignatureFailures(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	claims := f.claims()
	if _, err := f.verifier.Verify(context.Background(), f.token(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "rsa-1", claims), "nonce-1"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("none algorithm: %v", err)
	}
	if _, err := f.verifier.Verify(context.Background(), f.token(t, jwt.SigningMethodHS256, f.rsaKey.N.Bytes(), "rsa-1", claims), "nonce-1"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("HS256 with RSA public bytes: %v", err)
	}
	if _, err := f.verifier.Verify(context.Background(), f.token(t, jwt.SigningMethodRS256, f.rsaKey, "ec-1", claims), "nonce-1"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("RS256 header with EC key: %v", err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.verifier.Verify(context.Background(), f.token(t, jwt.SigningMethodRS256, other, "rsa-1", claims), "nonce-1"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("bad signature: %v", err)
	}
}

func TestMultiAudienceRequiresAllowedAZP(t *testing.T) {
	provider := defaultProvider()
	provider.ClientIDs = []string{"client-1", "client-2"}
	f := newTestFixture(t, provider)
	token := f.rsaToken(t, func(c jwt.MapClaims) {
		c["aud"] = []string{"client-1", "other"}
		c["azp"] = "client-2"
	})
	if _, err := f.verifier.Verify(context.Background(), token, "nonce-1"); err != nil {
		t.Fatalf("allowed azp: %v", err)
	}
}

func TestHostedDomainUsesOnlyHDClaim(t *testing.T) {
	provider := defaultProvider()
	provider.HostedDomain = "example.com"
	f := newTestFixture(t, provider)
	cases := []struct {
		name  string
		hd    any
		valid bool
	}{
		{"missing hd despite email domain", nil, false},
		{"wrong hd", "other.example", false},
		{"matching hd", "example.com", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := f.rsaToken(t, func(c jwt.MapClaims) {
				if tc.hd == nil {
					delete(c, "hd")
				} else {
					c["hd"] = tc.hd
				}
			})
			_, err := f.verifier.Verify(context.Background(), token, "nonce-1")
			if tc.valid && err != nil {
				t.Fatalf("matching hd rejected: %v", err)
			}
			if !tc.valid && !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("err=%v, want ErrInvalidToken", err)
			}
		})
	}
}

func TestEmailNormalizationAndVerificationValues(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	cases := []struct {
		name     string
		value    any
		verified bool
	}{
		{"boolean true", true, true},
		{"string true", "true", true},
		{"uppercase string false", "TRUE", false},
		{"boolean false", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			identity, err := f.verifier.Verify(context.Background(), f.rsaToken(t, func(c jwt.MapClaims) { c["email_verified"] = tc.value }), "nonce-1")
			if err != nil {
				t.Fatal(err)
			}
			if identity.Email != "jane@example.com" || identity.EmailVerified != tc.verified {
				t.Fatalf("email=%q verified=%v", identity.Email, identity.EmailVerified)
			}
		})
	}
}

func TestMissingEmailIsValid(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	identity, err := f.verifier.Verify(context.Background(), f.rsaToken(t, func(c jwt.MapClaims) {
		delete(c, "email")
		delete(c, "email_verified")
	}), "nonce-1")
	if err != nil {
		t.Fatal(err)
	}
	if identity.Email != "" || identity.EmailVerified {
		t.Fatalf("email identity=%+v", identity)
	}
}

func TestUnknownKIDRefetchIsLimited(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	if _, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1"); err != nil {
		t.Fatal(err)
	}
	f.verifier.mu.Lock()
	f.verifier.fetchedAt = time.Now().Add(-time.Minute)
	f.verifier.mu.Unlock()
	unknown := f.token(t, jwt.SigningMethodRS256, f.rsaKey, "unknown", f.claims())
	for range 5 {
		if _, err := f.verifier.Verify(context.Background(), unknown, "nonce-1"); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("unknown kid err=%v, want ErrInvalidToken", err)
		}
	}
	discoveryCalls, jwksCalls, _ := f.transport.counts()
	if discoveryCalls != 1 || jwksCalls != 2 {
		t.Fatalf("discovery=%d jwks=%d, want cached discovery and one rate-limited JWKS refetch", discoveryCalls, jwksCalls)
	}
}

func TestDiscoveryCacheLifetimeTracksJWKSRefresh(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	if _, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1"); err != nil {
		t.Fatal(err)
	}
	f.transport.mu.Lock()
	f.transport.cacheControl = "max-age=120"
	f.transport.mu.Unlock()
	f.verifier.mu.Lock()
	f.verifier.fetchedAt = time.Now().Add(-time.Minute)
	f.verifier.mu.Unlock()
	unknown := f.token(t, jwt.SigningMethodRS256, f.rsaKey, "unknown", f.claims())
	if _, err := f.verifier.Verify(context.Background(), unknown, "nonce-1"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown kid err=%v, want ErrInvalidToken", err)
	}
	f.verifier.mu.Lock()
	remaining := f.verifier.discoveryExpiresAt.Sub(f.verifier.expiresAt)
	f.verifier.mu.Unlock()
	if remaining < -time.Millisecond || remaining > time.Millisecond {
		t.Fatalf("discovery and JWKS expiration differ by %v", remaining)
	}
}

func TestMalformedJWKSIsKeysUnavailable(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	f.transport.jwksBody = []byte(`{}`)
	_, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1")
	if !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("err=%v, want ErrKeysUnavailable", err)
	}
}

func TestJWKSOutageKeepsServingKnownKey(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	token := f.rsaToken(t, nil)
	if _, err := f.verifier.Verify(context.Background(), token, "nonce-1"); err != nil {
		t.Fatal(err)
	}
	f.transport.mu.Lock()
	f.transport.jwksStatus = http.StatusServiceUnavailable
	f.transport.mu.Unlock()
	f.verifier.mu.Lock()
	f.verifier.expiresAt = time.Now().Add(-time.Second)
	f.verifier.mu.Unlock()
	if _, err := f.verifier.Verify(context.Background(), token, "nonce-1"); err != nil {
		t.Fatalf("known key during outage: %v", err)
	}
	if _, err := f.verifier.Verify(context.Background(), token, "nonce-1"); err != nil {
		t.Fatalf("known key during backoff: %v", err)
	}
	_, jwksCalls, _ := f.transport.counts()
	if jwksCalls != 2 {
		t.Fatalf("JWKS calls=%d, want initial fetch and one failed refresh", jwksCalls)
	}
}

func TestJWKSFailureBacksOffAsServerError(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	f.transport.mu.Lock()
	f.transport.jwksStatus = http.StatusServiceUnavailable
	f.transport.mu.Unlock()
	for range 5 {
		_, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1")
		if !errors.Is(err, ErrKeysUnavailable) {
			t.Fatalf("err=%v, want ErrKeysUnavailable", err)
		}
	}
	discoveryCalls, jwksCalls, _ := f.transport.counts()
	if discoveryCalls != 1 || jwksCalls != 1 {
		t.Fatalf("discovery=%d jwks=%d, want one fetch during backoff", discoveryCalls, jwksCalls)
	}
}

func TestConcurrentVerifiesShareOneFetch(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	release := make(chan struct{})
	f.transport.mu.Lock()
	f.transport.blockDiscovery = release
	f.transport.discoveryEntered = make(chan struct{})
	entered := f.transport.discoveryEntered
	f.transport.mu.Unlock()
	token := f.rsaToken(t, nil)
	const count = 12
	start := make(chan struct{})
	var ready sync.WaitGroup
	var done sync.WaitGroup
	var failures atomic.Int32
	for range count {
		ready.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			if _, err := f.verifier.Verify(context.Background(), token, "nonce-1"); err != nil {
				failures.Add(1)
			}
		}()
	}
	ready.Wait()
	close(start)
	<-entered
	time.Sleep(40 * time.Millisecond)
	close(release)
	done.Wait()
	if failures.Load() != 0 {
		t.Fatalf("verify failures=%d", failures.Load())
	}
	discoveryCalls, jwksCalls, _ := f.transport.counts()
	if discoveryCalls != 1 || jwksCalls != 1 {
		t.Fatalf("discovery=%d jwks=%d, want 1 each", discoveryCalls, jwksCalls)
	}
}

func TestFetchOutlivesCanceledLeaderContext(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	release := make(chan struct{})
	f.transport.mu.Lock()
	f.transport.blockDiscovery = release
	f.transport.discoveryEntered = make(chan struct{})
	entered := f.transport.discoveryEntered
	f.transport.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	token := f.rsaToken(t, nil)
	go func() {
		_, err := f.verifier.Verify(ctx, token, "nonce-1")
		result <- err
	}()
	<-entered
	cancel()
	time.Sleep(20 * time.Millisecond)
	close(release)
	if err := <-result; err != nil {
		t.Fatalf("fetch canceled with its leader: %v", err)
	}
	if _, err := f.verifier.Verify(context.Background(), token, "nonce-1"); err != nil {
		t.Fatalf("cached key after leader cancellation: %v", err)
	}
	_, jwksCalls, _ := f.transport.counts()
	if jwksCalls != 1 {
		t.Fatalf("JWKS calls=%d, want one shared fetch", jwksCalls)
	}
}

func TestCacheControlMaxAgeIsClamped(t *testing.T) {
	cases := []struct {
		cacheControl string
		want         time.Duration
	}{
		{"max-age=0", time.Minute},
		{"max-age=120", 2 * time.Minute},
		{"max-age=999999", 24 * time.Hour},
		{"no-cache", time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.cacheControl, func(t *testing.T) {
			f := newTestFixture(t, defaultProvider())
			f.transport.cacheControl = tc.cacheControl
			if _, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1"); err != nil {
				t.Fatal(err)
			}
			f.verifier.mu.Lock()
			got := f.verifier.expiresAt.Sub(f.verifier.fetchedAt)
			f.verifier.mu.Unlock()
			if got != tc.want {
				t.Fatalf("cache lifetime=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestDiscoveryAndJWKSBodiesAreCapped(t *testing.T) {
	for _, source := range []string{"discovery", "jwks"} {
		t.Run(source, func(t *testing.T) {
			f := newTestFixture(t, defaultProvider())
			if source == "discovery" {
				f.transport.discoveryBody = append(makeDiscovery(testIssuer, "https://keys.other.example/jwks"), bytes.Repeat([]byte(" "), (1<<20)+1)...)
			} else {
				f.transport.jwksBody = append(f.transport.jwksBody, bytes.Repeat([]byte(" "), (1<<20)+1)...)
			}
			_, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1")
			if !errors.Is(err, ErrKeysUnavailable) {
				t.Fatalf("err=%v, want ErrKeysUnavailable", err)
			}
		})
	}
}

func TestJWKSIgnoresUnsupportedKeys(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	f.transport.jwksBody = makeJWKS(
		rsaJWK("enc", &f.rsaKey.PublicKey, "RS256", "enc"),
		map[string]string{"kid": "other-kty", "kty": "OCT", "k": "AA"},
		map[string]string{"kid": "other-curve", "kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"},
		rsaJWK("rsa-1", &f.rsaKey.PublicKey, "RS256", "sig"),
	)
	if _, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1"); err != nil {
		t.Fatal(err)
	}
}

func TestJWKSIgnoresRSAKeysBelow2048Bits(t *testing.T) {
	// #nosec G403 -- this deliberately weak key verifies parser rejection.
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	f := newTestFixture(t, defaultProvider())
	item := jsonWebKey{
		Kid: "weak-rsa", Kty: "RSA", Alg: "RS256", Use: "sig",
		N: base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
	if _, ok := f.verifier.parseKey(item); ok {
		t.Fatal("1024-bit RSA key was accepted")
	}
}

func TestVerifierDoesNotMutateProviderSlices(t *testing.T) {
	provider := defaultProvider()
	f := newTestFixture(t, provider)
	provider.ClientIDs[0] = "changed"
	provider.Algs[0] = "none"
	if _, err := f.verifier.Verify(context.Background(), f.rsaToken(t, nil), "nonce-1"); err != nil {
		t.Fatalf("provider mutation affected verifier: %v", err)
	}
}

func TestEmailParsingUsesParsedAddress(t *testing.T) {
	f := newTestFixture(t, defaultProvider())
	identity, err := f.verifier.Verify(context.Background(), f.rsaToken(t, func(c jwt.MapClaims) {
		c["email"] = " Jane Doe <Jane@Example.COM> "
	}), "nonce-1")
	if err != nil {
		t.Fatal(err)
	}
	addr, err := mail.ParseAddress("Jane Doe <Jane@Example.COM>")
	if err != nil || identity.Email != strings.ToLower(addr.Address) {
		t.Fatalf("email=%q parsed=%v err=%v", identity.Email, addr, err)
	}
}
