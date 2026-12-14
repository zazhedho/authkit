package token

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func (t *Tokens) GenerateMFAToken(userID string, amr []string, authTime time.Time) (string, error) {
	if t == nil {
		return "", ErrJWTKeyNotConfigured
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	now := time.Now()
	claims := jwt.MapClaims{"user_id": userID, "token_type": "mfa", "jti": hex.EncodeToString(id[:]), "iat": now.Unix(), "iat_ms": now.UnixMilli(), "exp": now.Add(5 * time.Minute).Unix(), "iss": t.appName, "aud": t.appName, "amr": append([]string{}, amr...), "auth_time": authTime.Unix()}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(t.key)
}

func (t *Tokens) ParseMFAToken(raw string) (map[string]any, error) {
	claims, err := t.Claims(raw)
	if err != nil || claims["token_type"] != "mfa" {
		return nil, errors.New("invalid MFA token")
	}
	user, userOK := claims["user_id"].(string)
	id, idOK := claims["jti"].(string)
	_, idErr := hex.DecodeString(id)
	issuedMS, msOK := claims["iat_ms"].(float64)
	issued, issuedOK := claims["iat"].(float64)
	_, authOK := claims["auth_time"].(float64)
	amr, amrOK := claims["amr"].([]any)
	if !userOK || strings.TrimSpace(user) == "" || !idOK || len(id) != 32 || idErr != nil || !msOK || issuedMS <= 0 || !issuedOK || int64(issuedMS)/1000 != int64(issued) || !authOK || !amrOK {
		return nil, errors.New("invalid MFA token")
	}
	for _, method := range amr {
		if _, ok := method.(string); !ok {
			return nil, errors.New("invalid MFA token")
		}
	}
	return claims, nil
}
