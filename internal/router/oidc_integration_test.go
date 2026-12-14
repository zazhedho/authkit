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

	"github.com/golang-jwt/jwt/v5"

	"github.com/zazhedho/authkit/internal/config"
	"github.com/zazhedho/authkit/internal/testutil"
)

func TestAssembledOIDCLogin(t *testing.T) {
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
	engine := mountedEngine(t, core)
	driver.AddUser(testutil.User{ID: "local-user", Name: "Local User", Email: "existing@example.test", Role: "viewer"})
	localToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-local", "existing@example.test", "nonce-local", time.Now().Add(-time.Second).Truncate(time.Second))
	localLogin, _ := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(localToken, "nonce-local"))
	if localLogin.Code != http.StatusConflict || !strings.Contains(localLogin.Body.String(), "Account already exists. Sign in with your existing method.") {
		t.Fatalf("existing local account login: %d %s", localLogin.Code, localLogin.Body.String())
	}

	firstIssuedAt := time.Now().Add(-2 * time.Second).Truncate(time.Second)
	firstToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-1", "jane@example.test", "nonce-1", firstIssuedAt)
	first, firstBody := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(firstToken, "nonce-1"))
	if first.Code != http.StatusOK || dataField(t, firstBody, "is_new_user") != true || dataField(t, firstBody, "provider") != "work-id" {
		t.Fatalf("first login: %d %s", first.Code, first.Body.String())
	}
	access := dataField(t, firstBody, "access_token").(string)
	claims, err := core.Tokens.Claims(access)
	if err != nil {
		t.Fatal(err)
	}
	userID, _ := claims["user_id"].(string)
	if userID == "" {
		t.Fatalf("access token has no user_id: %v", claims)
	}

	replayed, _ := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(firstToken, "nonce-1"))
	if replayed.Code != http.StatusUnauthorized || !strings.Contains(replayed.Body.String(), "Invalid OIDC token.") {
		t.Fatalf("replayed token: %d %s", replayed.Code, replayed.Body.String())
	}
	secondIssuedAt := firstIssuedAt.Add(time.Second)
	secondToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-1", "jane@example.test", "nonce-2", secondIssuedAt)
	second, secondBody := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(secondToken, "nonce-2"))
	if second.Code != http.StatusOK || dataField(t, secondBody, "is_new_user") != false {
		t.Fatalf("linked login: %d %s", second.Code, second.Body.String())
	}
	secondClaims, err := core.Tokens.Claims(dataField(t, secondBody, "access_token").(string))
	if err != nil || secondClaims["user_id"] != userID {
		t.Fatalf("linked user = %v, err = %v; want %s", secondClaims, err, userID)
	}

	wrongNonceToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-1", "jane@example.test", "nonce-wrong", secondIssuedAt.Add(time.Second))
	wrongNonce, _ := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(wrongNonceToken, "wrong"))
	if wrongNonce.Code != http.StatusUnauthorized {
		t.Fatalf("wrong nonce status = %d, want 401: %s", wrongNonce.Code, wrongNonce.Body.String())
	}

	sessionKeys := func() int {
		n := 0
		for _, redisKey := range mr.Keys() {
			if strings.HasPrefix(redisKey, "session:") {
				n++
			}
		}
		return n
	}
	sessionsBefore := sessionKeys()
	driver.AddUser(testutil.User{ID: userID, Name: "Jane Doe", Email: "jane@example.test", Role: "viewer", MFAEnabled: true})
	mfaToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-1", "jane@example.test", "nonce-mfa", secondIssuedAt.Add(2*time.Second))
	mfaRec, mfaBody := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(mfaToken, "nonce-mfa"))
	if mfaRec.Code != http.StatusForbidden || !strings.Contains(mfaRec.Body.String(), "mfa_required") {
		t.Fatalf("MFA login: %d %s", mfaRec.Code, mfaRec.Body.String())
	}
	mfaData := mfaBody["data"].(map[string]any)
	if mfaData["access_token"] != nil || mfaData["refresh_token"] != nil || mfaData["mfa_token"] == nil {
		t.Fatalf("MFA response data = %v", mfaData)
	}
	if got := sessionKeys(); got != sessionsBefore {
		t.Fatalf("MFA login changed session keys: %d -> %d", sessionsBefore, got)
	}
	driver.SetConfig("test.public_registration", "false")
	newIdentity := assembledOIDCTokenAt(t, key, provider.URL, "sub-2", "new@example.test", "nonce-3", secondIssuedAt.Add(3*time.Second))
	disabled, _ := doJSON(engine, http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(newIdentity, "nonce-3"))
	if disabled.Code != http.StatusForbidden {
		t.Fatalf("disabled registration status = %d, want 403: %s", disabled.Code, disabled.Body.String())
	}

	withoutRedis, _ := newCore(t, func(cfg *config.Config) {
		cfg.OIDC = []config.OIDCProvider{{Name: "work-id", Issuer: provider.URL, ClientIDs: []string{"client-a"}}}
	})
	noRedisToken := assembledOIDCTokenAt(t, key, provider.URL, "sub-no-redis", "no-redis@example.test", "nonce-no-redis", secondIssuedAt.Add(4*time.Second))
	noRedisLogin, _ := doJSON(mountedEngine(t, withoutRedis), http.MethodPost, "/api/user/oidc/work-id/login", "", oidcLoginBody(noRedisToken, "nonce-no-redis"))
	if noRedisLogin.Code != http.StatusOK {
		t.Fatalf("OIDC without Redis status=%d body=%s", noRedisLogin.Code, noRedisLogin.Body.String())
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
