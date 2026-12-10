package user

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
	serviceshared "github.com/zazhedho/authkit/internal/services/shared"
)

// GoogleIdentity is what a verified Google ID token says about the account.
type GoogleIdentity struct {
	IssuedAt      time.Time
	Audience      string
	Email         string
	EmailVerified string
	Name          string
	Picture       string
	Subject       string
}

type googleTokenInfo = GoogleIdentity

// GoogleVerifier checks an ID token against the allowed client ids. It returns
// domainuser.ErrGoogleTokenInvalid, ErrGoogleEmailMissing or
// ErrGoogleNotConfigured for the matching failures.
type GoogleVerifier func(ctx context.Context, idToken string, clientIDs []string) (GoogleIdentity, error)

// googleIDTokenVerifier is the default until the root package injects the real
// verifier; tests replace it.
var googleIDTokenVerifier GoogleVerifier = func(context.Context, string, []string) (GoogleIdentity, error) {
	return GoogleIdentity{}, domainuser.ErrGoogleNotConfigured
}

func (s *Service) googleVerifier() GoogleVerifier {
	if s.GoogleVerifier != nil {
		return s.GoogleVerifier
	}
	return googleIDTokenVerifier
}

func (s *Service) LoginWithGoogle(ctx context.Context, req dtouser.GoogleLogin, metadata dtouser.LoginMetadata, allowRegistration bool) (domainuser.Users, bool, error) {
	identity, err := s.googleVerifier()(ctx, req.IDToken, s.GoogleClientIDs)
	if err != nil {
		return domainuser.Users{}, false, err
	}
	if metadata.AuthTime != nil {
		*metadata.AuthTime = identity.IssuedAt
	}
	subject := strings.TrimSpace(identity.Subject)
	if subject == "" {
		return domainuser.Users{}, false, domainuser.ErrGoogleTokenInvalid
	}

	// The subject identifies the Google account for good; the email can change.
	linked, err := s.UserRepo.GetByGoogleSubject(ctx, subject)
	if err != nil && !errors.Is(err, domainuser.ErrNotFound) {
		return domainuser.Users{}, false, err
	}
	if err == nil && linked.ID != "" {
		return s.finishGoogleLogin(ctx, linked, identity, metadata, nil, false)
	}

	email := domainuser.SanitizeEmail(identity.Email)
	if email == "" {
		return domainuser.Users{}, false, domainuser.ErrGoogleEmailMissing
	}

	existing, err := s.UserRepo.GetByEmail(ctx, email)
	if err != nil && !errors.Is(err, domainuser.ErrNotFound) {
		return domainuser.Users{}, false, err
	}
	if err == nil && existing.ID != "" {
		return s.linkGoogleAccount(ctx, existing, identity, subject, metadata)
	}
	if !allowRegistration {
		return domainuser.Users{}, false, domainuser.ErrPublicRegistrationDisabled
	}
	if !s.googleRegistrationAllowed(ctx, email) {
		return domainuser.Users{}, false, domainuser.ErrPublicRegistrationDisabled
	}
	return s.registerGoogleUser(ctx, identity, email, subject, metadata)
}

func (s *Service) googleRegistrationAllowed(ctx context.Context, email string) (allowed bool) {
	if s.BeforeRegister == nil {
		return true
	}
	defer func() {
		if recover() != nil {
			allowed = false
		}
	}()
	return s.BeforeRegister(ctx, email) == nil
}

// linkGoogleAccount attaches the Google subject to the user who already owns
// the email.
func (s *Service) linkGoogleAccount(ctx context.Context, existing domainuser.Users, identity GoogleIdentity, subject string, metadata dtouser.LoginMetadata) (domainuser.Users, bool, error) {
	if existing.GoogleSubject != nil && *existing.GoogleSubject != subject {
		return domainuser.Users{}, false, domainuser.ErrGoogleTokenInvalid
	}
	extra := map[string]any{"google_subject": subject}
	// An account whose email was never verified may have been created by
	// someone who does not own the address. Linking takes it over, so
	// whatever credentials and sessions it had must stop working.
	unverified := existing.EmailVerifiedAt == nil
	if unverified {
		randomHash, err := s.randomPasswordHash()
		if err != nil {
			return domainuser.Users{}, false, err
		}
		extra["password"] = randomHash
		extra["password_changed_at"] = time.Now()
	}
	user, created, err := s.finishGoogleLogin(ctx, existing, identity, metadata, extra, unverified)
	if err != nil {
		return domainuser.Users{}, false, err
	}
	if unverified {
		if err := s.afterRevocation(ctx, user.ID); err != nil {
			return domainuser.Users{}, false, fmt.Errorf("revoke sessions after google link: %w", err)
		}
	}
	return user, created, nil
}

// registerGoogleUser creates a verified account for a first-time Google login.
func (s *Service) registerGoogleUser(ctx context.Context, identity GoogleIdentity, email, subject string, metadata dtouser.LoginMetadata) (domainuser.Users, bool, error) {
	roleName := s.defaultRole()
	roleID, ok := findRoleIDByName(ctx, s.RoleRepo, roleName)
	if !ok {
		return domainuser.Users{}, false, fmt.Errorf("role %s is not configured", roleName)
	}

	hashedPwd, err := s.randomPasswordHash()
	if err != nil {
		return domainuser.Users{}, false, err
	}

	name := strings.TrimSpace(identity.Name)
	if name == "" {
		name = strings.Split(email, "@")[0]
	}

	user := domainuser.Users{
		ID:                 s.newID(),
		Name:               serviceshared.TitleCase(name),
		Email:              email,
		Phone:              "",
		Password:           hashedPwd,
		Role:               roleName,
		RoleID:             roleID,
		EmailVerifiedAt:    new(time.Now()),
		LastLoginAt:        new(time.Now()),
		LastLoginIP:        metadata.IP,
		LastLoginUserAgent: metadata.UserAgent,
		PasswordChangedAt:  new(time.Now()),
		GoogleSubject:      &subject,
		LoginProvider:      "google",
		AvatarURL:          strings.TrimSpace(identity.Picture),
		Metadata:           map[string]any{},
		CreatedAt:          time.Now(),
	}

	if err := s.UserRepo.Store(ctx, user); err != nil {
		return domainuser.Users{}, false, err
	}
	if s.Events != nil {
		s.Events.Emit(ctx, domainuser.Register, user.ID)
	}

	return user, true, nil
}

// finishGoogleLogin writes the login columns. With revoke the same statement
// voids older tokens and the user carries the cut-off in TokensValidAfter.
func (s *Service) finishGoogleLogin(ctx context.Context, user domainuser.Users, identity googleTokenInfo, metadata dtouser.LoginMetadata, extra map[string]any, revoke bool) (domainuser.Users, bool, error) {
	now := time.Now()
	fields := map[string]any{
		"last_login_at":         now,
		"last_login_ip":         metadata.IP,
		"last_login_user_agent": metadata.UserAgent,
		"login_provider":        "google",
	}
	if user.EmailVerifiedAt == nil && identity.EmailVerified == "true" && domainuser.SanitizeEmail(user.Email) != "" && domainuser.SanitizeEmail(user.Email) == domainuser.SanitizeEmail(identity.Email) {
		fields["email_verified_at"] = now
		user.EmailVerifiedAt = &now
	}
	if picture := strings.TrimSpace(identity.Picture); picture != "" {
		fields["avatar_url"] = picture
		user.AvatarURL = picture
	}
	for k, v := range extra {
		fields[k] = v
	}
	if revoke {
		cutoff, err := s.UserRepo.UpdateFieldsRevoking(ctx, user.ID, fields)
		if err != nil {
			return domainuser.Users{}, false, err
		}
		user.TokensValidAfter = &cutoff
	} else if err := s.UserRepo.UpdateFields(ctx, user.ID, fields); err != nil {
		return domainuser.Users{}, false, err
	}
	user.LastLoginAt, user.LastLoginIP, user.LastLoginUserAgent, user.LoginProvider = &now, metadata.IP, metadata.UserAgent, "google"
	if subject, ok := fields["google_subject"].(string); ok {
		user.GoogleSubject = &subject
	}
	return user, false, nil
}

// randomPasswordHash is the hash of a random secret nobody knows, for accounts
// that sign in with Google.
func (s *Service) randomPasswordHash() (string, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return "", err
	}
	return hashPassword(hex.EncodeToString(seed))
}
