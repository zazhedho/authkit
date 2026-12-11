package router

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
	"github.com/zazhedho/authkit/internal/infrastructure/oidc"
)

type unavailableOIDCTransport struct{}

func (unavailableOIDCTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("provider unavailable")
}

func TestOIDCAdapterRejectsUnknownProvider(t *testing.T) {
	adapter := &oidcLoginAdapter{verifiers: map[string]*oidc.Verifier{}}
	_, _, err := adapter.LoginWithOIDCToken(context.Background(), "private", "token", "nonce", dtouser.LoginMetadata{}, true)
	if !errors.Is(err, domainuser.ErrOIDCProviderUnknown) {
		t.Fatalf("error = %v, want ErrOIDCProviderUnknown", err)
	}
}

func TestOIDCAdapterMapsVerifierErrors(t *testing.T) {
	provider := oidc.Provider{Name: "work-id", Issuer: "https://issuer.example", ClientIDs: []string{"client-a"}}
	verifier, err := oidc.NewVerifier(provider, &http.Client{Transport: unavailableOIDCTransport{}})
	if err != nil {
		t.Fatal(err)
	}
	adapter := &oidcLoginAdapter{verifiers: map[string]*oidc.Verifier{"work-id": verifier}}
	if _, _, err := adapter.LoginWithOIDCToken(context.Background(), "work-id", "not-a-token", "nonce", dtouser.LoginMetadata{}, true); !errors.Is(err, domainuser.ErrOIDCTokenInvalid) {
		t.Fatalf("invalid token error = %v, want ErrOIDCTokenInvalid", err)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": provider.Issuer, "aud": "client-a", "sub": "user-1", "nonce": "nonce", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
	token.Header["kid"] = "key-1"
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := adapter.LoginWithOIDCToken(context.Background(), "work-id", signed, "nonce", dtouser.LoginMetadata{}, true); !errors.Is(err, domainuser.ErrOIDCUnavailable) {
		t.Fatalf("key fetch error = %v, want ErrOIDCUnavailable", err)
	}
}

func TestServiceIdentityFromOIDCFallsBackToIssuedAt(t *testing.T) {
	issuedAt := time.Now().Add(-time.Hour).Truncate(time.Second)
	got := serviceIdentityFromOIDC(oidc.Identity{Issuer: "https://issuer.example", Subject: "sub-1", IssuedAt: issuedAt, Audience: "client-a"})
	if got.Issuer != "https://issuer.example" || got.Subject != "sub-1" || got.Audience != "client-a" || !got.AuthTime.Equal(issuedAt) {
		t.Fatalf("mapped identity = %+v", got)
	}
	authTime := issuedAt.Add(-time.Hour)
	got = serviceIdentityFromOIDC(oidc.Identity{IssuedAt: issuedAt, AuthTime: authTime})
	if !got.AuthTime.Equal(authTime) {
		t.Fatalf("AuthTime = %v, want %v", got.AuthTime, authTime)
	}
	if !errors.Is(mapOIDCVerifierError(oidc.ErrNotConfigured), domainuser.ErrOIDCNotConfigured) {
		t.Fatal("ErrNotConfigured must map to ErrOIDCNotConfigured")
	}
}
