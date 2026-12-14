package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var errUnexpectedResponse = errors.New("oidc: unexpected response")

const (
	maxResponseSize = 1 << 20
	minKeyTTL       = time.Minute
	maxKeyTTL       = 24 * time.Hour
	defaultKeyTTL   = time.Hour
	minKeyRefetch   = time.Minute
	fetchBackoff    = 30 * time.Second
)

type signingKey struct {
	alg string
	key any
}

type keyFlight struct {
	done chan struct{}
	err  error
}

type discoveryDocument struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

type jwksDocument struct {
	Keys []jsonWebKey `json:"keys"`
}

type jsonWebKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (v *Verifier) key(ctx context.Context, kid, alg string) (any, error) {
	if ctx == nil {
		return nil, ErrInvalidToken
	}
	v.mu.Lock()
	now := time.Now()
	key, known := selectKey(v.keys[kid], alg)
	fresh := !v.fetchedAt.IsZero() && now.Before(v.expiresAt)
	if known && fresh {
		v.mu.Unlock()
		return key, nil
	}
	if !known && fresh && now.Sub(v.fetchedAt) < minKeyRefetch {
		v.mu.Unlock()
		return nil, ErrInvalidToken
	}
	if !v.failedAt.IsZero() && now.Sub(v.failedAt) < fetchBackoff && v.flight == nil {
		v.mu.Unlock()
		if known {
			return key, nil
		}
		return nil, ErrKeysUnavailable
	}
	f := v.flight
	leader := false
	if f == nil {
		f = &keyFlight{done: make(chan struct{})}
		v.flight = f
		leader = true
	}
	v.mu.Unlock()
	if leader {
		v.runFetch(ctx, f)
	} else {
		select {
		case <-f.done:
		case <-ctx.Done():
			return nil, ErrInvalidToken
		}
	}
	v.mu.Lock()
	key, known = selectKey(v.keys[kid], alg)
	v.mu.Unlock()
	if known {
		return key, nil
	}
	if f.err != nil {
		return nil, ErrKeysUnavailable
	}
	return nil, ErrInvalidToken
}

func (v *Verifier) runFetch(ctx context.Context, f *keyFlight) {
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	keys, jwksURI, ttl, discoveryExpiresAt, err := v.fetch(fetchCtx)
	cancel()
	v.mu.Lock()
	if err != nil {
		v.failedAt = time.Now()
		f.err = ErrKeysUnavailable
	} else {
		now := time.Now()
		v.keys = keys
		v.jwksURI = jwksURI
		v.discoveryExpiresAt = discoveryExpiresAt
		v.fetchedAt = now
		v.expiresAt = now.Add(ttl)
		v.failedAt = time.Time{}
	}
	v.flight = nil
	v.mu.Unlock()
	close(f.done)
}

func (v *Verifier) fetch(ctx context.Context) (map[string][]signingKey, string, time.Duration, time.Time, error) {
	v.mu.Lock()
	jwksURI := v.jwksURI
	discoveryExpiresAt := v.discoveryExpiresAt
	v.mu.Unlock()
	refreshDiscovery := jwksURI == "" || !time.Now().Before(discoveryExpiresAt)
	if refreshDiscovery {
		discoveryURL := strings.TrimRight(v.provider.Issuer, "/") + "/.well-known/openid-configuration"
		discoveryResponse, err := v.get(ctx, discoveryURL)
		if err != nil {
			return nil, "", 0, time.Time{}, ErrKeysUnavailable
		}
		var discovery discoveryDocument
		decodeErr := decodeLimited(discoveryResponse.Body, &discovery)
		_ = discoveryResponse.Body.Close()
		if decodeErr != nil || discovery.Issuer != v.provider.Issuer {
			return nil, "", 0, time.Time{}, ErrKeysUnavailable
		}
		jwksURL, err := httpsURL(discovery.JWKSURI)
		if err != nil {
			return nil, "", 0, time.Time{}, ErrKeysUnavailable
		}
		jwksURI = jwksURL.String()
	}
	jwksURL, err := httpsURL(jwksURI)
	if err != nil {
		return nil, "", 0, time.Time{}, ErrKeysUnavailable
	}
	jwksResponse, err := v.get(ctx, jwksURL.String())
	if err != nil {
		return nil, "", 0, time.Time{}, ErrKeysUnavailable
	}
	defer func() { _ = jwksResponse.Body.Close() }()
	var document jwksDocument
	if decodeLimited(jwksResponse.Body, &document) != nil || document.Keys == nil {
		return nil, "", 0, time.Time{}, ErrKeysUnavailable
	}
	keys := make(map[string][]signingKey, len(document.Keys))
	for _, item := range document.Keys {
		parsed, ok := v.parseKey(item)
		if ok {
			keys[item.Kid] = append(keys[item.Kid], parsed)
		}
	}
	ttl := cacheLifetime(jwksResponse.Header.Get("Cache-Control"))
	discoveryExpiresAt = time.Now().Add(ttl)
	return keys, jwksURL.String(), ttl, discoveryExpiresAt, nil
}

func (v *Verifier) get(ctx context.Context, endpoint string) (*http.Response, error) {
	u, err := httpsURL(endpoint)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	response, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK || response.Body == nil {
		if response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, errUnexpectedResponse
	}
	return response, nil
}

func decodeLimited(body io.Reader, target any) error {
	data, err := io.ReadAll(io.LimitReader(body, maxResponseSize+1))
	if err != nil || len(data) > maxResponseSize {
		return errUnexpectedResponse
	}
	if err := json.Unmarshal(data, target); err != nil {
		return errUnexpectedResponse
	}
	return nil
}

func httpsURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errUnexpectedResponse
	}
	return u, nil
}

func (v *Verifier) parseKey(item jsonWebKey) (signingKey, bool) {
	if item.Kid == "" || item.Use != "" && item.Use != "sig" {
		return signingKey{}, false
	}
	switch item.Kty {
	case "RSA":
		return v.parseRSAKey(item)
	case "EC":
		return v.parseECKey(item)
	default:
		return signingKey{}, false
	}
}

func (v *Verifier) parseRSAKey(item jsonWebKey) (signingKey, bool) {
	if !contains(v.provider.Algs, "RS256") || item.Alg != "" && item.Alg != "RS256" {
		return signingKey{}, false
	}
	modulus, errN := base64.RawURLEncoding.DecodeString(item.N)
	exponent, errE := base64.RawURLEncoding.DecodeString(item.E)
	if errN != nil || errE != nil || len(modulus) == 0 || len(exponent) == 0 {
		return signingKey{}, false
	}
	modulusInt := new(big.Int).SetBytes(modulus)
	if modulusInt.BitLen() < 2048 {
		return signingKey{}, false
	}
	exponentInt := new(big.Int).SetBytes(exponent)
	if !exponentInt.IsInt64() || exponentInt.Int64() < 3 || exponentInt.Int64()%2 == 0 {
		return signingKey{}, false
	}
	return signingKey{alg: "RS256", key: &rsa.PublicKey{N: modulusInt, E: int(exponentInt.Int64())}}, true
}

func (v *Verifier) parseECKey(item jsonWebKey) (signingKey, bool) {
	if !contains(v.provider.Algs, "ES256") || item.Crv != "P-256" || item.Alg != "" && item.Alg != "ES256" {
		return signingKey{}, false
	}
	xBytes, errX := base64.RawURLEncoding.DecodeString(item.X)
	yBytes, errY := base64.RawURLEncoding.DecodeString(item.Y)
	if errX != nil || errY != nil || len(xBytes) != 32 || len(yBytes) != 32 {
		return signingKey{}, false
	}
	point := make([]byte, 65)
	point[0] = 4
	copy(point[1:33], xBytes)
	copy(point[33:], yBytes)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return signingKey{}, false
	}
	return signingKey{alg: "ES256", key: key}, true
}

func selectKey(keys []signingKey, alg string) (any, bool) {
	for _, key := range keys {
		if key.alg == alg {
			return key.key, true
		}
	}
	return nil, false
}

func cacheLifetime(cacheControl string) time.Duration {
	for _, directive := range strings.Split(cacheControl, ",") {
		name, value, ok := strings.Cut(strings.TrimSpace(directive), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "max-age") {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"`)
		seconds, err := strconv.ParseInt(value, 10, 64)
		if err != nil || seconds < 0 {
			return defaultKeyTTL
		}
		if seconds < int64(minKeyTTL/time.Second) {
			return minKeyTTL
		}
		if seconds > int64(maxKeyTTL/time.Second) {
			return maxKeyTTL
		}
		return time.Duration(seconds) * time.Second
	}
	return defaultKeyTTL
}
