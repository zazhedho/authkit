package config

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	"github.com/zazhedho/authkit/internal/infrastructure/token"
)

// minSecretLength is the shortest OTP.Secret or Reset.Secret Validate accepts.
const minSecretLength = 32

var oidcProviderNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Validate checks a Config as New would: defaults are applied to a copy first,
// so it works on a raw Config. OTP.Secret and Reset.Secret are required only
// when both Redis and a mailer are set; otherwise those services are inert.
func (c Config) Validate() error {
	c = WithDefaults(c)
	if err := validateOIDCProviders(c); err != nil {
		return err
	}
	if err := c.validateVerification(); err != nil {
		return err
	}
	if err := c.validateDatabase(); err != nil {
		return err
	}
	if err := c.validateAppName(); err != nil {
		return err
	}
	if err := c.validateJWTKey(); err != nil {
		return err
	}
	if err := c.validateDefaultRole(); err != nil {
		return err
	}
	if err := c.validateRequiredSecrets(); err != nil {
		return err
	}
	if err := c.validateSecretLengths(); err != nil {
		return err
	}
	return c.validateMFA()
}

func (c Config) validateVerification() error {
	switch c.Verification.Method {
	case "code":
	case "link":
		if strings.TrimSpace(c.Verification.URL) == "" {
			return errors.New("authkit: Verification.URL is required for link verification")
		}
	default:
		return errors.New("authkit: unknown Verification.Method")
	}
	return nil
}

func (c Config) validateDatabase() error {
	if c.DB == nil {
		return errors.New("authkit: DB is required")
	}
	return nil
}

func (c Config) validateAppName() error {
	if strings.TrimSpace(c.AppName) == "" {
		return errors.New("authkit: AppName is required")
	}
	return nil
}

func (c Config) validateJWTKey() error {
	if _, err := token.New(token.Config{Key: c.JWTKey, AppName: c.AppName}); err != nil {
		return fmt.Errorf("authkit: JWTKey: %w", err)
	}
	return nil
}

func (c Config) validateDefaultRole() error {
	switch role := strings.ToLower(strings.TrimSpace(c.DefaultRole)); role {
	case domainuser.RoleSuperAdmin, domainuser.RoleAdmin:
		return fmt.Errorf("authkit: DefaultRole must not be a privileged role (%q): public registrations would receive it", role)
	}
	return nil
}

func (c Config) validateRequiredSecrets() error {
	if c.Redis != nil && OTPSender(c) != nil && strings.TrimSpace(c.OTP.Secret) == "" {
		return errors.New("authkit: OTP.Secret is required when Redis and a Mailer are set")
	}
	if c.Redis != nil && ResetSender(c) != nil && strings.TrimSpace(c.Reset.Secret) == "" {
		return errors.New("authkit: Reset.Secret is required when Redis and a Mailer are set")
	}
	return nil
}

func (c Config) validateSecretLengths() error {
	// A secret that is set must be long enough to key an HMAC, even when the
	// features that use it are off today.
	if secret := strings.TrimSpace(c.OTP.Secret); secret != "" && len(secret) < minSecretLength {
		return fmt.Errorf("authkit: OTP.Secret must be at least %d characters", minSecretLength)
	}
	if secret := strings.TrimSpace(c.Reset.Secret); secret != "" && len(secret) < minSecretLength {
		return fmt.Errorf("authkit: Reset.Secret must be at least %d characters", minSecretLength)
	}
	return nil
}

func (c Config) validateMFA() error {
	if !c.MFA.Enabled {
		return nil
	}
	if strings.TrimSpace(c.MFA.Issuer) == "" {
		return errors.New("authkit: MFA.Issuer is required")
	}
	if c.Redis == nil {
		return errors.New("authkit: MFA requires Redis")
	}
	if OTPSender(c) == nil && ResetSender(c) == nil {
		return errors.New("authkit: MFA requires a mailer")
	}
	if _, ok := c.Mailer.(interface {
		SendSecurityNotice(context.Context, string, string, string) error
	}); !ok {
		return errors.New("authkit: MFA requires a Mailer that implements SecurityNoticeMailer")
	}
	return c.validateMFAKeys()
}

func (c Config) validateMFAKeys() error {
	if len(c.MFA.Keys) == 0 {
		return errors.New("authkit: MFA.Keys is required")
	}
	if _, ok := c.MFA.Keys[c.MFA.CurrentKeyID]; !ok || c.MFA.CurrentKeyID == "" {
		return errors.New("authkit: MFA.CurrentKeyID must select a key")
	}
	seen := make(map[string]bool, len(c.MFA.Keys))
	for id, encoded := range c.MFA.Keys {
		key, err := base64.StdEncoding.DecodeString(encoded)
		if id == "" || strings.Contains(id, ":") || err != nil || len(key) != 32 || seen[string(key)] {
			return errors.New("authkit: MFA.Keys contains an invalid or duplicate key")
		}
		seen[string(key)] = true
	}
	return nil
}

func validateOIDCProviders(c Config) error {
	seen := make(map[string]struct{}, len(c.OIDC))
	for _, provider := range c.OIDC {
		if !oidcProviderNamePattern.MatchString(provider.Name) {
			return fmt.Errorf("authkit: OIDC provider name %q is invalid", provider.Name)
		}
		if _, duplicate := seen[provider.Name]; duplicate {
			return fmt.Errorf("authkit: duplicate OIDC provider name %q", provider.Name)
		}
		seen[provider.Name] = struct{}{}
		if err := validateOIDCProvider(provider); err != nil {
			return err
		}
	}
	return validateGoogleClientIDs(c.GoogleClientIDs, seen)
}

func validateOIDCProvider(provider OIDCProvider) error {
	issuer, err := url.Parse(provider.Issuer)
	if err != nil || strings.TrimSpace(provider.Issuer) != provider.Issuer || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" || strings.Contains(provider.Issuer, "#") {
		return fmt.Errorf("authkit: OIDC provider %q issuer must be an HTTPS URL without userinfo, query or fragment", provider.Name)
	}
	if !hasNonBlankClientID(provider.ClientIDs) {
		return fmt.Errorf("authkit: OIDC provider %q requires at least one non-blank client ID", provider.Name)
	}
	for _, alg := range provider.Algs {
		if alg != "RS256" && alg != "ES256" {
			return fmt.Errorf("authkit: OIDC provider %q algorithm %q is not supported", provider.Name, alg)
		}
	}
	return nil
}

func validateGoogleClientIDs(clientIDs []string, providers map[string]struct{}) error {
	if len(clientIDs) > 0 {
		if _, explicit := providers["google"]; explicit {
			return errors.New("authkit: OIDC provider google conflicts with GoogleClientIDs")
		}
		if !hasNonBlankClientID(clientIDs) {
			return errors.New("authkit: GoogleClientIDs requires at least one non-blank client ID")
		}
	}
	return nil
}

func hasNonBlankClientID(clientIDs []string) bool {
	for _, clientID := range clientIDs {
		if strings.TrimSpace(clientID) != "" {
			return true
		}
	}
	return false
}

func ResolvedOIDCProviders(c Config) ([]OIDCProvider, error) {
	if err := validateOIDCProviders(c); err != nil {
		return nil, err
	}
	providers := make([]OIDCProvider, 0, len(c.OIDC)+1)
	appendProvider := func(provider OIDCProvider) {
		clientIDs := make([]string, 0, len(provider.ClientIDs))
		for _, id := range provider.ClientIDs {
			if strings.TrimSpace(id) != "" {
				clientIDs = append(clientIDs, id)
			}
		}
		provider.ClientIDs = clientIDs
		provider.Algs = append([]string(nil), provider.Algs...)
		if len(provider.Algs) == 0 {
			provider.Algs = []string{"RS256"}
		}
		providers = append(providers, provider)
	}
	for _, provider := range c.OIDC {
		provider.ClientIDs = append([]string(nil), provider.ClientIDs...)
		appendProvider(provider)
	}
	if len(c.GoogleClientIDs) > 0 {
		appendProvider(OIDCProvider{
			Name:      "google",
			Issuer:    "https://accounts.google.com",
			ClientIDs: append([]string(nil), c.GoogleClientIDs...),
			Algs:      []string{"RS256"},
		})
	}
	return providers, nil
}
