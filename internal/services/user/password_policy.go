package user

import (
	"bufio"
	"context"
	"crypto/sha1" // #nosec G505 -- HIBP range API requires SHA-1.
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/zazhedho/logus"
	"golang.org/x/text/cases"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

const (
	maxBreachResponseBytes = 1 << 20
	minPhoneMatchDigits    = 6
)

type PasswordContext struct{ Name, Username, Email, Phone string }

func personalContext(u domainuser.Users) PasswordContext {
	ctx := PasswordContext{Name: u.Name, Email: u.Email, Phone: u.Phone}
	if u.Username != nil {
		ctx.Username = *u.Username
	}
	return ctx
}

type passwordPolicy struct{ domainuser.PasswordPolicy }

func enabled(v *bool) bool { return v == nil || *v }
func (p passwordPolicy) Validate(ctx context.Context, password string, info PasswordContext) error {
	if len(password) > 72 {
		return domainuser.ErrPasswordTooLong
	}
	if err := p.validateLength(password); err != nil {
		return err
	}
	if err := p.validateComposition(password); err != nil {
		return err
	}
	if err := p.validatePersonalInfo(password, info); err != nil {
		return err
	}
	if err := p.validateSequences(password); err != nil {
		return err
	}
	if err := p.validateRepeatedDigits(password); err != nil {
		return err
	}
	return p.validateBreach(ctx, password)
}

func (p passwordPolicy) validateLength(password string) error {
	minLength, maxLength := p.MinLength, p.MaxLength
	if minLength <= 0 {
		minLength = 8
	}
	if maxLength <= 0 {
		maxLength = 64
	}
	length := utf8.RuneCountInString(password)
	if length < minLength {
		return weakPasswordError(fmt.Sprintf("password must be at least %d characters long", minLength))
	}
	if length > maxLength {
		return weakPasswordError(fmt.Sprintf("password must be at most %d characters long", maxLength))
	}
	return nil
}

func (p passwordPolicy) validateComposition(password string) error {
	if !enabled(p.RequireComposition) {
		return nil
	}
	switch {
	case !reLower.MatchString(password):
		return weakPasswordError("password must contain at least 1 lowercase letter (a-z)")
	case !reUpper.MatchString(password):
		return weakPasswordError("password must contain at least 1 uppercase letter (A-Z)")
	case !reNumber.MatchString(password):
		return weakPasswordError("password must contain at least 1 number (0-9)")
	case !reSymbol.MatchString(password):
		return weakPasswordError("password must contain at least 1 symbol (!@#$%^&*...)")
	}
	return nil
}

func (p passwordPolicy) validatePersonalInfo(password string, info PasswordContext) error {
	if enabled(p.DenyPersonalInfo) && containsPersonalInfo(password, info) {
		return weakPasswordError("password must not contain personal information")
	}
	return nil
}

func (p passwordPolicy) validateSequences(password string) error {
	if enabled(p.DenySequences) && containsSequence(password) {
		return weakPasswordError("password must not contain sequential characters")
	}
	return nil
}

func (p passwordPolicy) validateRepeatedDigits(password string) error {
	limit := 2
	if p.MaxRepeatedDigits != nil {
		limit = *p.MaxRepeatedDigits
	}
	if limit > 0 && repeatedDigits(password, limit) {
		return weakPasswordError("password contains too many repeated digits")
	}
	return nil
}

func (p passwordPolicy) validateBreach(ctx context.Context, password string) error {
	if enabled(p.BreachCheck) {
		checker := p.Checker
		if checker == nil {
			checker = hibpChecker{client: &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, endpoint: "https://api.pwnedpasswords.com/range/"}
		}
		breached, err := checker.Check(ctx, password)
		if err != nil {
			logus.Logf(logus.LevelError, "password breach check failed")
			if p.BreachFailClosed {
				return weakPasswordError("password breach check unavailable")
			}
		} else if breached {
			return weakPasswordError("password has appeared in a data breach")
		}
	}
	return nil
}
func containsPersonalInfo(password string, info PasswordContext) bool {
	fold := cases.Fold()
	password = fold.String(password)
	name := strings.TrimSpace(info.Name)
	if utf8.RuneCountInString(name) >= 3 && strings.Contains(password, fold.String(name)) {
		return true
	}
	if username := strings.TrimSpace(info.Username); utf8.RuneCountInString(username) >= 3 && strings.Contains(password, fold.String(username)) {
		return true
	}
	parts := strings.FieldsFunc(info.Name, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	local, _, _ := strings.Cut(info.Email, "@")
	parts = append(parts, local)
	for _, part := range parts {
		if utf8.RuneCountInString(part) >= 3 && strings.Contains(password, fold.String(part)) {
			return true
		}
	}
	phone := strings.Map(func(r rune) rune {
		if unicode.IsDigit(r) {
			return r
		}
		return -1
	}, info.Phone)
	return containsPhone(password, phone) || containsPhone(password, strings.TrimPrefix(domainuser.NormalizePhoneTo62(phone), "+"))
}

func containsPhone(password, digits string) bool {
	return len(digits) >= minPhoneMatchDigits && strings.Contains(password, digits)
}
func containsSequence(password string) bool {
	r := []rune(strings.ToLower(password))
	for i := 2; i < len(r); i++ {
		a, b, c := r[i-2], r[i-1], r[i]
		same := a >= '0' && c <= '9' && b >= '0' && b <= '9' && c >= '0' && a <= '9' || a >= 'a' && a <= 'z' && b >= 'a' && b <= 'z' && c >= 'a' && c <= 'z'
		if same && ((b == a+1 && c == b+1) || (b == a-1 && c == b-1)) {
			return true
		}
	}
	return false
}
func repeatedDigits(password string, limit int) bool {
	var prev rune
	count := 0
	for _, r := range password {
		if r >= '0' && r <= '9' {
			if r == prev {
				count++
			} else {
				count = 1
			}
			if count > limit {
				return true
			}
		} else {
			count = 0
		}
		prev = r
	}
	return false
}

type hibpChecker struct {
	client   *http.Client
	endpoint string
}

func (h hibpChecker) Check(ctx context.Context, password string) (bool, error) {
	// #nosec G401 -- HIBP range API requires SHA-1.
	sum := sha1.Sum([]byte(password)) // NOSONAR go:S4790 SHA-1 is required by the HIBP range API and only a 5-char prefix leaves the process
	hash := strings.ToUpper(hex.EncodeToString(sum[:]))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.endpoint+hash[:5], nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Add-Padding", "true")
	res, err := h.client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return false, fmt.Errorf("breach service returned status %d", res.StatusCode)
	}
	scanner := bufio.NewScanner(io.LimitReader(res.Body, maxBreachResponseBytes+1))
	found := false
	for scanner.Scan() {
		found = true
		suffix, count, ok := strings.Cut(scanner.Text(), ":")
		if !ok || len(suffix) != 35 {
			return false, fmt.Errorf("invalid breach service response")
		}
		if _, err := hex.DecodeString("0" + suffix); err != nil {
			return false, fmt.Errorf("invalid breach service response")
		}
		n, err := strconv.ParseUint(strings.TrimSpace(count), 10, 64)
		if err != nil {
			return false, fmt.Errorf("invalid breach service response")
		}
		if strings.EqualFold(suffix, hash[5:]) && n > 0 {
			return true, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return false, err
	}
	if !found {
		return false, fmt.Errorf("empty breach service response")
	}
	return false, nil
}
