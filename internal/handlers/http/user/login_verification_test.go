package user

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

func TestLoginRequiresVerifiedEmail(t *testing.T) {
	for _, identifier := range []string{"jane@example.com", "628123456789"} {
		t.Run(identifier, func(t *testing.T) {
			h := newUserHandlerForTest()
			sessions := &sessionServiceUserHandlerTestDouble{}
			h.SessionSvc = sessions
			h.AppConfigService = &appConfigServiceUserTestDouble{enabled: true}
			h.Settings.RequireVerifiedEmail = true
			ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/login", `{"identifier":"`+identifier+`","password":"valid-password"}`, nil)
			h.Login(ctx)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "email_not_verified") || strings.Contains(rec.Body.String(), "access_token") || strings.Contains(rec.Body.String(), "refresh_token") || len(rec.Result().Cookies()) != 0 || sessions.sessionID != "" {
				t.Fatalf("status=%d body=%s cookies=%v", rec.Code, rec.Body.String(), rec.Result().Cookies())
			}
		})
	}
}

func TestLoginVerificationOptionsAndWrongPassword(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		required, enabled, verified, wrong bool
		want                               int
	}{
		{"option off", false, true, false, false, http.StatusOK},
		{"feature off", true, false, false, false, http.StatusOK},
		{"verified", true, true, true, false, http.StatusOK},
		{"wrong password", true, true, false, true, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newUserHandlerForTest()
			h.Settings.RequireVerifiedEmail = tc.required
			h.AppConfigService = &appConfigServiceUserTestDouble{enabled: tc.enabled}
			s := h.Service.(*userServiceTestDouble)
			if tc.verified {
				now := time.Now()
				s.user.EmailVerifiedAt = &now
			}
			if tc.wrong {
				s.loginErr = domainuser.ErrInvalidCredentials
			}
			ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/login", `{"identifier":"jane@example.com","password":"example-password"}`, nil)
			h.Login(ctx)
			if rec.Code != tc.want || (tc.wrong && strings.Contains(rec.Body.String(), "email_not_verified")) {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestRefreshRejectsTokenBeforeEmailChange(t *testing.T) {
	h := newUserHandlerForTest()
	s := h.Service.(*userServiceTestDouble)
	token, err := h.Tokens.GenerateRefresh(s.user.ID, s.user.Name, s.user.Role, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().Add(time.Second)
	s.user.TokensValidAfter = &cutoff
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/refresh", `{"refresh_token":"`+token+`"}`, nil)
	h.RefreshToken(ctx)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "revoked") || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestGoogleLoginWithVerifiedEmailIgnoresLocalRequirement(t *testing.T) {
	h := newUserHandlerForTest()
	h.Settings.RequireVerifiedEmail = true
	h.AppConfigService = &appConfigServiceUserTestDouble{enabled: true}
	now := time.Now()
	h.Service.(*userServiceTestDouble).user.EmailVerifiedAt = &now
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/google/login", `{"id_token":"example","nonce":"n-1"}`, nil)
	h.GoogleLogin(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestWrongPasswordDoesNotConsultVerificationConfig(t *testing.T) {
	h := newUserHandlerForTest()
	h.Settings.RequireVerifiedEmail = true
	h.AppConfigService = &appConfigServiceUserTestDouble{err: errors.New("config unavailable")}
	h.Service.(*userServiceTestDouble).loginErr = domainuser.ErrInvalidCredentials
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/login", `{"identifier":"jane@example.com","password":"wrong"}`, nil)
	h.Login(ctx)
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "email_not_verified") {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}
