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
	provider, err := prepareProvider(provider)
	if err != nil {
		return nil, err
	}
	return &Verifier{provider: provider, client: secureClient(client)}, nil
}

func prepareProvider(provider Provider) (Provider, error) {
	issuer, err := url.Parse(provider.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.ForceQuery || strings.Contains(provider.Issuer, "#") {
		return Provider{}, ErrNotConfigured
	}
	if len(provider.ClientIDs) == 0 {
		return Provider{}, ErrNotConfigured
	}
	provider.ClientIDs = append([]string(nil), provider.ClientIDs...)
	for _, clientID := range provider.ClientIDs {
		if strings.TrimSpace(clientID) == "" {
			return Provider{}, ErrNotConfigured
		}
	}
	if len(provider.Algs) == 0 {
		provider.Algs = []string{"RS256"}
	} else {
		provider.Algs = append([]string(nil), provider.Algs...)
		for _, alg := range provider.Algs {
			if alg != "RS256" && alg != "ES256" {
				return Provider{}, ErrNotConfigured
			}
		}
	}
	return provider, nil
}

func secureClient(client *http.Client) *http.Client {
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
	return &clientCopy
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
	issuer, ok := identityIssuer(claims, v.provider.Issuer)
	if !ok {
		return Identity{}, false
	}
	audiences, ok := identityAudiences(claims, v.provider.ClientIDs)
	if !ok {
		return Identity{}, false
	}
	subject, ok := identitySubject(claims)
	if !ok || !identityNonceMatches(claims, nonce) || !identityHostedDomainMatches(claims, v.provider.HostedDomain) {
		return Identity{}, false
	}
	expiresAt, issuedAt, ok := identityTimes(claims, now)
	if !ok {
		return Identity{}, false
	}
	authTime, ok := identityAuthTime(claims)
	if !ok {
		return Identity{}, false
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

func identityIssuer(claims jwt.MapClaims, expected string) (string, bool) {
	issuer, ok := claims["iss"].(string)
	if !ok {
		return "", false
	}
	if issuer == "accounts.google.com" && expected == "https://accounts.google.com" {
		return expected, true
	}
	return issuer, issuer == expected
}

func identityAudiences(claims jwt.MapClaims, clientIDs []string) ([]string, bool) {
	audiences, err := claims.GetAudience()
	if err != nil || len(audiences) == 0 {
		return nil, false
	}
	matched := false
	for _, audience := range audiences {
		matched = matched || contains(clientIDs, audience)
	}
	if !matched {
		return nil, false
	}
	if len(audiences) > 1 {
		azp, ok := claims["azp"].(string)
		if !ok || !contains(clientIDs, azp) {
			return nil, false
		}
	}
	return audiences, true
}

func identitySubject(claims jwt.MapClaims) (string, bool) {
	subject, ok := claims["sub"].(string)
	return subject, ok && subject != "" && len(subject) <= 255
}

func identityNonceMatches(claims jwt.MapClaims, nonce string) bool {
	tokenNonce, ok := claims["nonce"].(string)
	return ok && subtle.ConstantTimeCompare([]byte(tokenNonce), []byte(nonce)) == 1
}

func identityHostedDomainMatches(claims jwt.MapClaims, expected string) bool {
	if expected == "" {
		return true
	}
	hostedDomain, ok := claims["hd"].(string)
	return ok && hostedDomain == expected
}

func identityTimes(claims jwt.MapClaims, now time.Time) (*jwt.NumericDate, *jwt.NumericDate, bool) {
	expiresAt, err := claims.GetExpirationTime()
	if err != nil || expiresAt == nil || !now.Before(expiresAt.Add(clockSkew)) {
		return nil, nil, false
	}
	issuedAt, err := claims.GetIssuedAt()
	if err != nil || issuedAt == nil || issuedAt.After(now.Add(clockSkew)) {
		return nil, nil, false
	}
	notBefore, err := claims.GetNotBefore()
	if err != nil || notBefore != nil && notBefore.After(now.Add(clockSkew)) {
		return nil, nil, false
	}
	return expiresAt, issuedAt, true
}

func identityAuthTime(claims jwt.MapClaims) (time.Time, bool) {
	raw, exists := claims["auth_time"]
	if !exists {
		return time.Time{}, true
	}
	parsed, err := (jwt.MapClaims{"iat": raw}).GetIssuedAt()
	if err != nil || parsed == nil {
		return time.Time{}, false
	}
	return parsed.Time, true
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
