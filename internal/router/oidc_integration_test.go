package router

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/golang-jwt/jwt/v5"

	"github.com/zazhedho/authkit/internal/config"
	"github.com/zazhedho/authkit/internal/infrastructure/token"
	"github.com/zazhedho/authkit/internal/testutil"
)

func TestAssembledOIDCLogin(t *testing.T) {
	key, provider := newAssembledOIDCProvider(t)
	defer provider.Close()
	previousClient := oidcHTTPClient
	oidcHTTPClient = func() *http.Client { return provider.Client() }
	t.Cleanup(func() { oidcHTTPClient = previousClient })
	mr, redisClient := newMiniRedis(t)
	mfaKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	linkByEmail := false
	core, driver := newCore(t, func(cfg *config.Config) {
		cfg.OIDC = []config.OIDCProvider{{Name: "work-id", Issuer: provider.URL, ClientIDs: []string{"client-a"}, LinkByEmail: &linkByEmail}}
		cfg.Redis = redisClient
		cfg.MFA = config.MFAConfig{Enabled: true, Issuer: "authkit-test", Keys: map[string]string{"active": mfaKey}, CurrentKeyID: "active"}
		cfg.Flags.PublicRegistration = "test.public_registration"
	})
	driver.AddUser(testutil.User{ID: "local-user", Name: "Local User", Email: "existing@example.test", Role: "viewer"})
	engine := mountedEngine(t, core)
	assertOIDCLocalAccountConflict(t, engine, key, provider)
	userID, firstIssuedAt := assertOIDCRegistrationAndReplay(t, engine, core.Tokens, key, provider)
	assertOIDCLinkedLogin(t, engine, core.Tokens, key, provider, userID, firstIssuedAt)
	driver.AddUser(testutil.User{ID: userID, Name: "Jane Doe", Email: "jane@example.test", Role: "viewer", MFAEnabled: true})
	assertOIDCMFAChallenge(t, engine, mr, key, provider, firstIssuedAt)
	assertOIDCRegistrationDisabled(t, engine, driver, key, provider, firstIssuedAt)
	assertOIDCLoginWithoutRedis(t, key, provider, firstIssuedAt)
}

func newAssembledOIDCProvider(t *testing.T) (*rsa.PrivateKey, *httptest.Server) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var provider *httptest.Server
	provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": provider.URL, "jwks_uri": provider.URL + "/jwks"})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kid": "test-key", "kty": "RSA", "alg": "RS256", "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	return key, provider
}

func assertOIDCLocalAccountConflict(t *testing.T, engine http.Handler, key *rsa.PrivateKey, provider *httptest.Server) {
	t.Helper()
	idToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-local", "existing@example.test", "nonce-local", time.Now().Add(-time.Second).Truncate(time.Second))
	response, _ := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(idToken, "nonce-local"))
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "Account already exists. Sign in with your existing method.") {
		t.Fatalf("existing local account login: %d %s", response.Code, response.Body.String())
	}
}

func assertOIDCRegistrationAndReplay(t *testing.T, engine http.Handler, tokens *token.Tokens, key *rsa.PrivateKey, provider *httptest.Server) (string, time.Time) {
	t.Helper()
	issuedAt := time.Now().Add(-2 * time.Second).Truncate(time.Second)
	idToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-1", "jane@example.test", "nonce-1", issuedAt)
	first, body := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(idToken, "nonce-1"))
	if first.Code != http.StatusOK || dataField(t, body, "is_new_user") != true || dataField(t, body, "provider") != "work-id" {
		t.Fatalf("first login: %d %s", first.Code, first.Body.String())
	}
	claims, err := tokens.Claims(dataField(t, body, "access_token").(string))
	if err != nil {
		t.Fatal(err)
	}
	userID, _ := claims["user_id"].(string)
	if userID == "" {
		t.Fatalf("access token has no user_id: %v", claims)
	}
	replayed, _ := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(idToken, "nonce-1"))
	if replayed.Code != http.StatusUnauthorized || !strings.Contains(replayed.Body.String(), "Invalid OIDC token.") {
		t.Fatalf("replayed token: %d %s", replayed.Code, replayed.Body.String())
	}
	return userID, issuedAt
}

func assertOIDCLinkedLogin(t *testing.T, engine http.Handler, tokens *token.Tokens, key *rsa.PrivateKey, provider *httptest.Server, userID string, issuedAt time.Time) {
	t.Helper()
	linkedAt := issuedAt.Add(time.Second)
	idToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-1", "jane@example.test", "nonce-2", linkedAt)
	response, body := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(idToken, "nonce-2"))
	if response.Code != http.StatusOK || dataField(t, body, "is_new_user") != false {
		t.Fatalf("linked login: %d %s", response.Code, response.Body.String())
	}
	claims, err := tokens.Claims(dataField(t, body, "access_token").(string))
	if err != nil || claims["user_id"] != userID {
		t.Fatalf("linked user = %v, err = %v; want %s", claims, err, userID)
	}
	wrongToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-1", "jane@example.test", "nonce-wrong", linkedAt.Add(time.Second))
	wrongNonce, _ := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(wrongToken, "wrong"))
	if wrongNonce.Code != http.StatusUnauthorized {
		t.Fatalf("wrong nonce status = %d, want 401: %s", wrongNonce.Code, wrongNonce.Body.String())
	}
}

func assertOIDCMFAChallenge(t *testing.T, engine http.Handler, redis *miniredis.Miniredis, key *rsa.PrivateKey, provider *httptest.Server, issuedAt time.Time) {
	t.Helper()
	sessionsBefore := oidcSessionKeyCount(redis)
	idToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-1", "jane@example.test", "nonce-mfa", issuedAt.Add(3*time.Second))
	response, body := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(idToken, "nonce-mfa"))
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "mfa_required") {
		t.Fatalf("MFA login: %d %s", response.Code, response.Body.String())
	}
	data := body["data"].(map[string]any)
	if data["access_token"] != nil || data["refresh_token"] != nil || data["mfa_token"] == nil {
		t.Fatalf("MFA response data = %v", data)
	}
	if got := oidcSessionKeyCount(redis); got != sessionsBefore {
		t.Fatalf("MFA login changed session keys: %d -> %d", sessionsBefore, got)
	}
}

func oidcSessionKeyCount(redis *miniredis.Miniredis) int {
	count := 0
	for _, key := range redis.Keys() {
		if strings.HasPrefix(key, "session:") {
			count++
		}
	}
	return count
}

func assertOIDCRegistrationDisabled(t *testing.T, engine http.Handler, driver *testutil.Driver, key *rsa.PrivateKey, provider *httptest.Server, issuedAt time.Time) {
	t.Helper()
	driver.SetConfig("test.public_registration", "false")
	idToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-2", "new@example.test", "nonce-3", issuedAt.Add(4*time.Second))
	response, _ := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(idToken, "nonce-3"))
	if response.Code != http.StatusForbidden {
		t.Fatalf("disabled registration status = %d, want 403: %s", response.Code, response.Body.String())
	}
}

func assertOIDCLoginWithoutRedis(t *testing.T, key *rsa.PrivateKey, provider *httptest.Server, issuedAt time.Time) {
	t.Helper()
	core, _ := newCore(t, func(cfg *config.Config) {
		cfg.OIDC = []config.OIDCProvider{{Name: "work-id", Issuer: provider.URL, ClientIDs: []string{"client-a"}}}
	})
	idToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-no-redis", "no-redis@example.test", "nonce-no-redis", issuedAt.Add(5*time.Second))
	response, _ := doJSON(mountedEngine(t, core), http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(idToken, "nonce-no-redis"))
	if response.Code != http.StatusOK {
		t.Fatalf("OIDC without Redis status=%d body=%s", response.Code, response.Body.String())
	}
}

func assembledOIDCTokenAt(t *testing.T, key *rsa.PrivateKey, issuer, subject, email, nonce string, issuedAt time.Time) string {
	t.Helper()
	claims := jwt.MapClaims{
		"iss": issuer, "aud": "client-a", "sub": subject, "nonce": nonce,
		"iat": issuedAt.Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		"auth_time": time.Now().Add(-time.Hour).Unix(), "email": email, "email_verified": true,
		"name": "Jane Doe",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "test-key"
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func oidcLoginBody(token, nonce string) string {
	data, _ := json.Marshal(map[string]string{"id_token": token, "nonce": nonce})
	return string(data)
}
