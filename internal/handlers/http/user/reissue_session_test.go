package user

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
	domainsession "github.com/zazhedho/authkit/internal/domain/session"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
	"github.com/zazhedho/authkit/internal/infrastructure/token"
)

type reissueHandlerService struct {
	Service
	user   domainuser.Users
	cutoff time.Time
}

func (s *reissueHandlerService) GetUserByID(context.Context, string) (domainuser.Users, error) {
	return s.user, nil
}

func (s *reissueHandlerService) ChangePassword(context.Context, string, dtouser.ChangePassword) (time.Time, error) {
	return s.cutoff, nil
}

type reissueHandlerSessions struct {
	SessionService
	current        *domainsession.Session
	createdAAL     int
	created        *domainsession.Session
	createdAccess  string
	rotatedAccess  string
	rotatedRefresh string
}

func (s *reissueHandlerSessions) GetSessionByToken(context.Context, string) (*domainsession.Session, error) {
	return s.current, nil
}

func (s *reissueHandlerSessions) DestroyOtherSessions(context.Context, string, string) error {
	return nil
}

func (s *reissueHandlerSessions) RotateSessionTokens(_ context.Context, _ string, access, refresh string, _ time.Time) error {
	s.rotatedAccess, s.rotatedRefresh = access, refresh
	return nil
}

func (s *reissueHandlerSessions) DestroyAllUserSessions(context.Context, string) error {
	return nil
}

func (s *reissueHandlerSessions) CreateSession(_ context.Context, _ *domainuser.Users, access, _ string, _ domainsession.RequestMeta, aal int) (*domainsession.Session, error) {
	s.createdAAL = aal
	s.createdAccess = access
	s.created = &domainsession.Session{SessionID: "new-session", AAL: aal}
	return s.created, nil
}

func TestChangePasswordPreservesCurrentSessionAALAndClaims(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name       string
		session    *domainsession.Session
		wantAAL    int
		wantRotate bool
	}{
		{
			name: "current AAL 2 session stays AAL 2",
			session: &domainsession.Session{
				SessionID: "current-session",
				LoginAt:   time.Now().Add(-time.Minute),
				AAL:       2,
			},
			wantAAL:    2,
			wantRotate: true,
		},
		{
			name: "recreated AAL 2 session stays AAL 2",
			session: &domainsession.Session{
				SessionID: "old-session",
				LoginAt:   time.Now().Add(-2 * time.Hour),
				AAL:       2,
			},
			wantAAL: 2,
		},
		{name: "no current session defaults to AAL 1", wantAAL: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().Truncate(time.Second)
			authTime := now.Add(-time.Minute)
			tokens, err := token.New(token.Config{
				Key:        strings.Repeat("k", 32),
				AppName:    "reissue-test",
				AccessTTL:  time.Hour,
				RefreshTTL: time.Hour,
			})
			if err != nil {
				t.Fatal(err)
			}
			claims := &token.AppClaims{AMR: []string{"pwd", "otp", "mfa"}, AuthTime: authTime.Unix()}
			if tc.wantAAL == 1 {
				claims = &token.AppClaims{AMR: []string{"pwd"}, AuthTime: authTime.Unix()}
			}
			access, err := tokens.GenerateWithClaims("user-1", "A User", "user", claims, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			sessions := &reissueHandlerSessions{current: tc.session}
			service := &reissueHandlerService{
				user:   domainuser.Users{ID: "user-1", Name: "A User", Role: "user"},
				cutoff: now,
			}
			handler := New(service, sessions, nil, nil, Options{
				Tokens: tokens,
				Settings: Settings{
					SessionMaxLifetime: time.Hour,
					AccessTTL:          time.Hour,
					RefreshTTL:         time.Hour,
				},
			})
			rec := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(rec)
			ctx.Request = httptest.NewRequest(http.MethodPut, "/user/change/password", strings.NewReader(`{"current_password":"old-password-123","new_password":"new-password-123"}`))
			ctx.Request.Header.Set("Content-Type", "application/json")
			ctx.Request = ctx.Request.WithContext(domainauth.WithContext(ctx.Request.Context(), domainauth.Scope{
				UserID: "user-1", Role: "user", AAL: tc.wantAAL, AuthTime: authTime,
			}))
			ctx.Set("token", access)
			handler.ChangePassword(ctx)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
			}

			if tc.wantRotate {
				if sessions.rotatedAccess == "" || sessions.rotatedRefresh == "" {
					t.Fatal("current session tokens were not rotated")
				}
				claims, err := tokens.Claims(sessions.rotatedAccess)
				if err != nil {
					t.Fatalf("read rotated claims: %v", err)
				}
				if got := claims["auth_time"].(float64); got != float64(authTime.Unix()) {
					t.Fatalf("auth_time = %v, want %d", got, authTime.Unix())
				}
				amr, ok := claims["amr"].([]any)
				if !ok || len(amr) != 3 || amr[2] != "mfa" {
					t.Fatalf("amr = %#v, want pwd, otp, mfa", claims["amr"])
				}
				return
			}
			if sessions.created == nil || sessions.createdAAL != tc.wantAAL {
				t.Fatalf("created session AAL = %d, want %d", sessions.createdAAL, tc.wantAAL)
			}
			newClaims, err := tokens.Claims(sessions.createdAccess)
			if err != nil {
				t.Fatalf("read created claims: %v", err)
			}
			if tc.wantAAL == 1 {
				amr, ok := newClaims["amr"].([]any)
				if !ok || len(amr) != 1 || amr[0] != "pwd" {
					t.Fatalf("new amr = %#v, want pwd", newClaims["amr"])
				}
				return
			}
			amr, ok := newClaims["amr"].([]any)
			if !ok || len(amr) != 3 || amr[2] != "mfa" {
				t.Fatalf("new amr = %#v, want pwd, otp, mfa", newClaims["amr"])
			}
		})
	}
}
