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

type oidcVerifierTestDouble struct {
	identity oidc.Identity
	err      error
	trace    *[]string
}

func (v oidcVerifierTestDouble) Verify(context.Context, string, string) (oidc.Identity, error) {
	if v.trace != nil {
		*v.trace = append(*v.trace, "verify")
	}
	return v.identity, v.err
}

type oidcReplayStoreTestDouble struct {
	used      bool
	err       error
	trace     *[]string
	provider  string
	token     string
	expiresAt time.Time
}

func (s *oidcReplayStoreTestDouble) Consume(_ context.Context, provider, token string, expiresAt time.Time) (bool, error) {
	if s.trace != nil {
		*s.trace = append(*s.trace, "consume")
	}
	s.provider, s.token, s.expiresAt = provider, token, expiresAt
	return s.used, s.err
}

func TestOIDCAdapterRejectsUnknownProvider(t *testing.T) {
	adapter := &oidcLoginAdapter{verifiers: map[string]oidcVerifier{}}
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
	adapter := &oidcLoginAdapter{verifiers: map[string]oidcVerifier{"work-id": verifier}}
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

func TestOIDCAdapterConsumesAfterVerificationAndFailsClosed(t *testing.T) {
	expiresAt := time.Now().Add(time.Hour).Truncate(time.Second)
	var trace []string
	store := &oidcReplayStoreTestDouble{err: errors.New("Redis unavailable"), trace: &trace}
	verifier := oidcVerifierTestDouble{identity: oidc.Identity{ExpiresAt: expiresAt}, trace: &trace}
	adapter := &oidcLoginAdapter{
		verifiers:   map[string]oidcVerifier{"work-id": verifier},
		replayStore: store,
	}
	_, _, err := adapter.LoginWithOIDCToken(context.Background(), "work-id", "signed-token", "client-nonce", dtouser.LoginMetadata{}, true)
	if !errors.Is(err, domainuser.ErrOIDCUnavailable) {
		t.Fatalf("store error=%v, want ErrOIDCUnavailable", err)
	}
	if len(trace) != 2 || trace[0] != "verify" || trace[1] != "consume" || store.provider != "work-id" || store.token != "signed-token" || !store.expiresAt.Equal(expiresAt) {
		t.Fatalf("trace=%v store=%+v", trace, store)
	}

	trace = nil
	store.err = nil
	store.used = false
	_, _, err = adapter.LoginWithOIDCToken(context.Background(), "work-id", "signed-token", "client-nonce", dtouser.LoginMetadata{}, true)
	if !errors.Is(err, domainuser.ErrOIDCTokenInvalid) {
		t.Fatalf("replay error=%v, want ErrOIDCTokenInvalid", err)
	}

	trace = nil
	verifier.err = oidc.ErrInvalidToken
	adapter.verifiers["work-id"] = verifier
	store.used = false
	_, _, err = adapter.LoginWithOIDCToken(context.Background(), "work-id", "bad-token", "client-nonce", dtouser.LoginMetadata{}, true)
	if !errors.Is(err, domainuser.ErrOIDCTokenInvalid) || len(trace) != 1 || trace[0] != "verify" {
		t.Fatalf("invalid verifier result=%v trace=%v", err, trace)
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
