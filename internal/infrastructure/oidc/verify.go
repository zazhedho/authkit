package oidc

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	ErrInvalidToken    = errors.New("oidc: invalid token")
	ErrKeysUnavailable = errors.New("oidc: signing keys unavailable")
	ErrNotConfigured   = errors.New("oidc: provider is not configured")
)

const (
	fetchTimeout = 10 * time.Second
	clockSkew    = 60 * time.Second
)

type Provider struct {
	Name         string
	Issuer       string
	ClientIDs    []string
	Algs         []string
	HostedDomain string
}

type Identity struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Picture       string
	IssuedAt      time.Time
	ExpiresAt     time.Time
	AuthTime      time.Time
	Audience      string
}

type Verifier struct {
	provider Provider
	client   *http.Client

	mu                 sync.Mutex
	keys               map[string][]signingKey
	jwksURI            string
	discoveryExpiresAt time.Time
	fetchedAt          time.Time
	expiresAt          time.Time
	failedAt           time.Time
	flight             *keyFlight
}

func NewVerifier(provider Provider, client *http.Client) (*Verifier, error) {
	issuer, err := url.Parse(provider.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.ForceQuery || strings.Contains(provider.Issuer, "#") {
		return nil, ErrNotConfigured
	}
	if len(provider.ClientIDs) == 0 {
		return nil, ErrNotConfigured
	}
	provider.ClientIDs = append([]string(nil), provider.ClientIDs...)
	for _, clientID := range provider.ClientIDs {
		if strings.TrimSpace(clientID) == "" {
			return nil, ErrNotConfigured
		}
	}
	if len(provider.Algs) == 0 {
		provider.Algs = []string{"RS256"}
	} else {
		provider.Algs = append([]string(nil), provider.Algs...)
		for _, alg := range provider.Algs {
			if alg != "RS256" && alg != "ES256" {
				return nil, ErrNotConfigured
			}
		}
	}
	if client == nil {
		client = &http.Client{}
	}
	clientCopy := *client
	previousRedirect := clientCopy.CheckRedirect
	clientCopy.Timeout = fetchTimeout
	clientCopy.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("oidc: insecure redirect")
		}
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		if previousRedirect != nil {
			if err := previousRedirect(req, via); err != nil {
				return err
			}
			if req.URL.Scheme != "https" {
				return errors.New("oidc: insecure redirect")
			}
		}
		return nil
	}
	return &Verifier{provider: provider, client: &clientCopy}, nil
}

func (v *Verifier) Verify(ctx context.Context, idToken, nonce string) (Identity, error) {
	if v == nil || ctx == nil || idToken == "" || nonce == "" {
		return Identity{}, ErrInvalidToken
	}
	claims := jwt.MapClaims{}
	var keyErr error
	token, err := jwt.ParseWithClaims(idToken, claims, func(token *jwt.Token) (any, error) {
		alg := token.Method.Alg()
		if !contains(v.provider.Algs, alg) {
			return nil, ErrInvalidToken
		}
		kid, ok := token.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, ErrInvalidToken
		}
		key, err := v.key(ctx, kid, alg)
		keyErr = err
		return key, err
	}, jwt.WithValidMethods(v.provider.Algs), jwt.WithoutClaimsValidation())
	if err != nil || token == nil || !token.Valid {
		if errors.Is(keyErr, ErrKeysUnavailable) {
			return Identity{}, ErrKeysUnavailable
		}
		return Identity{}, ErrInvalidToken
	}
	identity, ok := v.identity(claims, nonce, time.Now())
	if !ok {
		return Identity{}, ErrInvalidToken
	}
	return identity, nil
}

func (v *Verifier) identity(claims jwt.MapClaims, nonce string, now time.Time) (Identity, bool) {
	issuer, ok := claims["iss"].(string)
	if !ok {
		return Identity{}, false
	}
	if issuer == "accounts.google.com" && v.provider.Issuer == "https://accounts.google.com" {
		issuer = v.provider.Issuer
	} else if issuer != v.provider.Issuer {
		return Identity{}, false
	}
	audiences, err := claims.GetAudience()
	if err != nil || len(audiences) == 0 {
		return Identity{}, false
	}
	matched := false
	for _, audience := range audiences {
		matched = matched || contains(v.provider.ClientIDs, audience)
	}
	if !matched {
		return Identity{}, false
	}
	if len(audiences) > 1 {
		azp, ok := claims["azp"].(string)
		if !ok || !contains(v.provider.ClientIDs, azp) {
			return Identity{}, false
		}
	}
	subject, ok := claims["sub"].(string)
	if !ok || subject == "" || len(subject) > 255 {
		return Identity{}, false
	}
	tokenNonce, ok := claims["nonce"].(string)
	if !ok || subtle.ConstantTimeCompare([]byte(tokenNonce), []byte(nonce)) != 1 {
		return Identity{}, false
	}
	if v.provider.HostedDomain != "" {
		hostedDomain, ok := claims["hd"].(string)
		if !ok || hostedDomain != v.provider.HostedDomain {
			return Identity{}, false
		}
	}
	expiresAt, err := claims.GetExpirationTime()
	if err != nil || expiresAt == nil || !now.Before(expiresAt.Add(clockSkew)) {
		return Identity{}, false
	}
	issuedAt, err := claims.GetIssuedAt()
	if err != nil || issuedAt == nil || issuedAt.After(now.Add(clockSkew)) {
		return Identity{}, false
	}
	notBefore, err := claims.GetNotBefore()
	if err != nil || notBefore != nil && notBefore.After(now.Add(clockSkew)) {
		return Identity{}, false
	}
	authTime := time.Time{}
	if raw, exists := claims["auth_time"]; exists {
		parsed, err := (jwt.MapClaims{"iat": raw}).GetIssuedAt()
		if err != nil || parsed == nil {
			return Identity{}, false
		}
		authTime = parsed.Time
	}
	email, ok := normalizedEmail(claims)
	if !ok {
		return Identity{}, false
	}
	return Identity{
		Issuer:        issuer,
		Subject:       subject,
		Email:         email,
		EmailVerified: verifiedEmail(claims["email_verified"]),
		Name:          stringClaim(claims, "name"),
		Picture:       stringClaim(claims, "picture"),
		IssuedAt:      issuedAt.Time,
		ExpiresAt:     expiresAt.Time,
		AuthTime:      authTime,
		Audience:      audiences[0],
	}, true
}

func normalizedEmail(claims jwt.MapClaims) (string, bool) {
	raw, exists := claims["email"]
	if !exists || raw == nil {
		return "", true
	}
	email, ok := raw.(string)
	if !ok {
		return "", false
	}
	email = strings.TrimSpace(email)
	if email == "" {
		return "", true
	}
	address, err := mail.ParseAddress(email)
	if err != nil {
		return "", false
	}
	return strings.ToLower(address.Address), true
}

func verifiedEmail(value any) bool {
	switch verified := value.(type) {
	case bool:
		return verified
	case string:
		return verified == "true"
	default:
		return false
	}
}

func stringClaim(claims jwt.MapClaims, name string) string {
	value, _ := claims[name].(string)
	return value
}

func contains(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}
