package mfa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // SHA-1 is the RFC 6238 default and the only algorithm authenticator apps honor
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

func Code(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step)) //nolint:gosec // Verify never passes a negative step
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1000000)
}

func Step(t time.Time) int64 {
	seconds := t.Unix()
	step := seconds / 30
	if seconds < 0 && seconds%30 != 0 {
		step--
	}
	return step
}

func Verify(secret []byte, code string, now time.Time) (int64, bool) {
	if now.Unix() < 0 || len(code) != 6 {
		return 0, false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return 0, false
		}
	}
	current := Step(now)
	var matched int
	var result int64
	for delta := int64(-1); delta <= 1; delta++ {
		candidate := current + delta
		if candidate < 0 {
			continue
		}
		equal := subtle.ConstantTimeCompare([]byte(Code(secret, candidate)), []byte(code))
		mask := int64(0) - int64(equal)
		result = (result & ^mask) | (candidate & mask)
		matched |= equal
	}
	return result, matched == 1
}

func GenerateSecret() ([]byte, error) {
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	return secret, nil
}

func EncodeSecret(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

func OTPAuthURI(issuer, account string, secret []byte) (string, error) {
	if issuer == "" || account == "" || strings.Contains(issuer, ":") || strings.Contains(account, ":") {
		return "", errors.New("invalid OTP label")
	}
	label := strings.ReplaceAll(url.QueryEscape(issuer), "+", "%20") + ":" + strings.ReplaceAll(url.QueryEscape(account), "+", "%20")
	query := url.Values{"secret": {EncodeSecret(secret)}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + label + "?" + query.Encode(), nil
}

type KeyRing struct {
	keys    map[string]cipher.AEAD
	current string
}

var errInvalidSealed = errors.New("invalid sealed value")

func NewKeyRing(keys map[string][]byte, currentID string) (*KeyRing, error) {
	ring := &KeyRing{keys: make(map[string]cipher.AEAD, len(keys)), current: currentID}
	seen := make(map[string]bool, len(keys))
	for id, key := range keys {
		if id == "" || strings.Contains(id, ":") || len(key) != 32 || seen[string(key)] {
			return nil, errors.New("invalid key ring")
		}
		seen[string(key)] = true
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, errors.New("invalid key ring")
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, errors.New("invalid key ring")
		}
		ring.keys[id] = gcm
	}
	if _, ok := ring.keys[currentID]; !ok {
		return nil, errors.New("invalid key ring")
	}
	return ring, nil
}

func keyAAD(id string, aad []byte) []byte {
	framed := make([]byte, 8+len(id)+len(aad))
	binary.BigEndian.PutUint64(framed, uint64(len(id)))
	copy(framed[8:], id)
	copy(framed[8+len(id):], aad)
	return framed
}

func (r *KeyRing) Seal(plaintext, aad []byte) (string, error) {
	gcm := r.keys[r.current]
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", errors.New("cannot seal value")
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, keyAAD(r.current, aad))
	return r.current + ":" + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (r *KeyRing) Open(sealed string, aad []byte) ([]byte, string, error) {
	id, encoded, ok := strings.Cut(sealed, ":")
	if !ok {
		return nil, "", errInvalidSealed
	}
	gcm, ok := r.keys[id]
	if !ok {
		return nil, "", errInvalidSealed
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != encoded || len(raw) < gcm.NonceSize()+gcm.Overhead() {
		return nil, "", errInvalidSealed
	}
	plaintext, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], keyAAD(id, aad))
	if err != nil {
		return nil, "", errInvalidSealed
	}
	return plaintext, id, nil
}

func (r *KeyRing) NeedsRotation(keyID string) bool { return keyID != r.current }

const backupAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

func GenerateBackupCodes(n int) ([]string, []string, error) {
	if n < 0 {
		return nil, nil, errors.New("invalid backup code count")
	}
	plain := make([]string, 0, n)
	hashes := make([]string, 0, n)
	seen := make(map[string]bool, n)
	for len(plain) < n {
		var random [10]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, nil, errors.New("cannot generate backup codes")
		}
		var code [11]byte
		for i, b := range random {
			index := i
			if i >= 5 {
				index++
			}
			code[index] = backupAlphabet[b&31]
		}
		code[5] = '-'
		value := string(code[:])
		if seen[value] {
			continue
		}
		seen[value] = true
		hash, _ := HashBackupCode(value)
		plain = append(plain, value)
		hashes = append(hashes, hash)
	}
	return plain, hashes, nil
}

func HashBackupCode(input string) (string, bool) {
	if len(input) == 11 && input[5] == '-' {
		input = input[:5] + input[6:]
	}
	if len(input) != 10 {
		return "", false
	}
	var normalized [10]byte
	for i := range input {
		c := input[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		switch c {
		case 'I', 'L':
			c = '1'
		case 'O':
			c = '0'
		}
		if !strings.ContainsRune(backupAlphabet, rune(c)) {
			return "", false
		}
		normalized[i] = c
	}
	sum := sha256.Sum256(normalized[:])
	return hex.EncodeToString(sum[:]), true
}

func MatchBackupCode(input, hash string) bool {
	actual, ok := HashBackupCode(input)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(hash)) == 1
}
