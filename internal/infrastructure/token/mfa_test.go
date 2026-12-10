package token

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestMFATokenPurposeAndClaims(t *testing.T) {
	tokens := newTestTokens(t)
	authTime := time.Now().Add(-time.Minute).Truncate(time.Second)
	raw, err := tokens.GenerateMFAToken("user-1", []string{"pwd"}, authTime)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := tokens.ParseMFAToken(raw)
	if err != nil {
		t.Fatal(err)
	}
	if claims["user_id"] != "user-1" || claims["token_type"] != "mfa" || claims["auth_time"] != float64(authTime.Unix()) || claims["jti"] == "" {
		t.Fatal("invalid MFA claims")
	}
	amr, ok := claims["amr"].([]any)
	if !ok || len(amr) != 1 || amr[0] != "pwd" {
		t.Fatal("invalid amr")
	}
	assertExpiresAround(t, time.Unix(int64(claims["exp"].(float64)), 0), 5*time.Minute)
	access, _ := tokens.Generate("user-1", "", "", time.Time{})
	refresh, _ := tokens.GenerateRefresh("user-1", "", "", time.Time{})
	for _, other := range []string{access, refresh, raw + "x"} {
		if _, err := tokens.ParseMFAToken(other); err == nil {
			t.Fatal("accepted invalid token")
		}
	}
	if _, err := tokens.ExpiresAt(raw); err == nil {
		t.Fatal("MFA token accepted by logout expiry parser")
	}
}

func TestMFATokenRejectsMalformedClaims(t *testing.T) {
	tokens := newTestTokens(t)
	claims := jwt.MapClaims{"iss": "test-app", "aud": "test-app", "token_type": "mfa", "exp": time.Now().Add(time.Minute).Unix()}
	raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(testJWTKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tokens.ParseMFAToken(raw); err == nil {
		t.Fatal("accepted incomplete challenge")
	}
}

func TestMFATokenRejectsExpiredAndWrongAlgorithms(t *testing.T) {
	tokens := newTestTokens(t)
	raw, err := tokens.GenerateMFAToken("user", nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, err := new(jwt.Parser).ParseUnverified(raw, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	claims := parsed.Claims.(jwt.MapClaims)
	claims["exp"] = time.Now().Add(-time.Second).Unix()
	expired, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(testJWTKey))
	if err != nil {
		t.Fatal(err)
	}
	claims["exp"] = time.Now().Add(time.Minute).Unix()
	hs384, err := jwt.NewWithClaims(jwt.SigningMethodHS384, claims).SignedString([]byte(testJWTKey))
	if err != nil {
		t.Fatal(err)
	}
	none, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{expired, hs384, none} {
		if _, err := tokens.ParseMFAToken(bad); err == nil {
			t.Fatal("accepted invalid token")
		}
	}
}

func TestParseMFATokenRequiresTheMFAType(t *testing.T) {
	tokens := newTestTokens(t)
	now := time.Now()
	for _, kind := range []string{"access", "refresh", ""} {
		raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"user_id": "user-1", "token_type": kind, "jti": "0123456789abcdef0123456789abcdef",
			"iat": now.Unix(), "iat_ms": now.UnixMilli(), "exp": now.Add(time.Minute).Unix(),
			"iss": tokens.appName, "aud": tokens.appName, "amr": []string{"pwd"}, "auth_time": now.Unix(),
		}).SignedString(tokens.key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tokens.ParseMFAToken(raw); err == nil {
			t.Fatalf("a fully formed %q token was accepted as an MFA token", kind)
		}
	}
}
