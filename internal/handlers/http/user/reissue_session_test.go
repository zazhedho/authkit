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

func (s *reissueHandlerSessions) RotateSessionTokens(_ context.Context, _, access, refresh string, _ time.Time) error {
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

type reissueSessionCase struct {
	name       string
	session    *domainsession.Session
	wantAAL    int
	wantRotate bool
}

type reissueSessionTestState struct {
	tokens   *token.Tokens
	sessions *reissueHandlerSessions
	handler  *Handler
	ctx      *gin.Context
	rec      *httptest.ResponseRecorder
	authTime time.Time
}

func TestChangePasswordPreservesCurrentSessionAALAndClaims(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []reissueSessionCase{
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
			runReissueSessionCase(t, tc)
		})
	}
}

func runReissueSessionCase(t *testing.T, tc reissueSessionCase) {
	t.Helper()
	state := newReissueSessionTestState(t, tc)
	state.handler.ChangePassword(state.ctx)
	if state.rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", state.rec.Code, http.StatusOK, state.rec.Body.String())
	}
	if tc.wantRotate {
		assertRotatedReissueSession(t, state)
		return
	}
	assertCreatedReissueSession(t, tc, state)
}

func newReissueSessionTestState(t *testing.T, tc reissueSessionCase) reissueSessionTestState {
	t.Helper()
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
	return reissueSessionTestState{tokens: tokens, sessions: sessions, handler: handler, ctx: ctx, rec: rec, authTime: authTime}
}

func assertRotatedReissueSession(t *testing.T, state reissueSessionTestState) {
	t.Helper()
	if state.sessions.rotatedAccess == "" || state.sessions.rotatedRefresh == "" {
		t.Fatal("current session tokens were not rotated")
	}
	claims, err := state.tokens.Claims(state.sessions.rotatedAccess)
	if err != nil {
		t.Fatalf("read rotated claims: %v", err)
	}
	if got := claims["auth_time"].(float64); got != float64(state.authTime.Unix()) {
		t.Fatalf("auth_time = %v, want %d", got, state.authTime.Unix())
	}
	assertMFAAMR(t, claims, 3, 2, "mfa", "amr = %#v, want pwd, otp, mfa")
}

func assertCreatedReissueSession(t *testing.T, tc reissueSessionCase, state reissueSessionTestState) {
	t.Helper()
	if state.sessions.created == nil || state.sessions.createdAAL != tc.wantAAL {
		t.Fatalf("created session AAL = %d, want %d", state.sessions.createdAAL, tc.wantAAL)
	}
	claims, err := state.tokens.Claims(state.sessions.createdAccess)
	if err != nil {
		t.Fatalf("read created claims: %v", err)
	}
	if tc.wantAAL == 1 {
		assertMFAAMR(t, claims, 1, 0, "pwd", "new amr = %#v, want pwd")
		return
	}
	assertMFAAMR(t, claims, 3, 2, "mfa", "new amr = %#v, want pwd, otp, mfa")
}

func assertMFAAMR(t *testing.T, claims map[string]any, wantLen, wantIndex int, wantValue, message string) {
	t.Helper()
	amr, ok := claims["amr"].([]any)
	if !ok || len(amr) != wantLen || amr[wantIndex] != wantValue {
		t.Fatalf(message, claims["amr"])
	}
}
