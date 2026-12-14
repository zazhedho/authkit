package user

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
	domainotp "github.com/zazhedho/authkit/internal/domain/otp"
	domainreset "github.com/zazhedho/authkit/internal/domain/reset"
	domainsession "github.com/zazhedho/authkit/internal/domain/session"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtoshared "github.com/zazhedho/authkit/internal/dto/shared"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
	"github.com/zazhedho/authkit/internal/handlers/http/middleware"
	"github.com/zazhedho/authkit/internal/infrastructure/token"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type userServiceTestDouble struct {
	googleAuthTime time.Time
	oidcAuthTime   time.Time
	oidcProvider   string
	oidcIDToken    string
	oidcNonce      string
	oidcCalls      int
	oidcAllowReg   bool
	oidcIsNewUser  bool
	loginToken     string
	user           domainuser.Users
	err            error
	googleErr      error
	oidcErr        error
	loginErr       error
	logoutToken    string
	logoutTokens   []string
	logoutErr      error
	revoked        bool
	revokedErr     error
}

func (s *userServiceTestDouble) RegisterUser(ctx context.Context, req dtouser.Register) (domainuser.Users, error) {
	if s.err != nil {
		return domainuser.Users{}, s.err
	}
	s.user.Name = req.Name
	s.user.Email = req.Email
	s.user.Phone = req.Phone
	return s.user, nil
}
func (s *userServiceTestDouble) AdminCreateUser(ctx context.Context, actor domainauth.Actor, req dtouser.AdminCreateUser) (domainuser.Users, error) {
	if s.err != nil {
		return domainuser.Users{}, s.err
	}
	s.user.Name = req.Name
	s.user.Email = req.Email
	s.user.Phone = req.Phone
	s.user.Role = req.Role
	return s.user, nil
}
func (s *userServiceTestDouble) LoginUser(ctx context.Context, req dtouser.Login, metadata dtouser.LoginMetadata) (string, error) {
	if s.loginErr != nil {
		return "", s.loginErr
	}
	if s.err != nil {
		return "", s.err
	}
	if metadata.RequireVerifiedEmail != nil && s.user.EmailVerifiedAt == nil {
		required, err := metadata.RequireVerifiedEmail()
		if err != nil {
			return "", err
		}
		if required {
			return "", domainuser.ErrEmailNotVerified
		}
	}
	if s.loginToken != "" {
		return s.loginToken, nil
	}
	return testHandlerTokens().Generate("user-1", "Jane", "user", time.Time{})
}
func (s *userServiceTestDouble) ValidatePassword(password string) error {
	if len(password) < 8 {
		return domainuser.ErrWeakPassword
	}
	return nil
}

func (s *userServiceTestDouble) LoginWithOIDCToken(ctx context.Context, provider, idToken, nonce string, metadata dtouser.LoginMetadata, allowRegistration bool) (domainuser.Users, bool, error) {
	s.oidcCalls++
	s.oidcProvider, s.oidcIDToken, s.oidcNonce, s.oidcAllowReg = provider, idToken, nonce, allowRegistration
	if s.oidcErr != nil {
		return domainuser.Users{}, false, s.oidcErr
	}
	if s.googleErr != nil {
		return domainuser.Users{}, false, s.googleErr
	}
	if s.err != nil {
		return domainuser.Users{}, false, s.err
	}
	if metadata.AuthTime != nil {
		*metadata.AuthTime = s.oidcAuthTime
		if metadata.AuthTime.IsZero() {
			*metadata.AuthTime = s.googleAuthTime
		}
	}
	return s.user, s.oidcIsNewUser, nil
}
func (s *userServiceTestDouble) LogoutUser(ctx context.Context, token string) error {
	s.logoutToken = token
	s.logoutTokens = append(s.logoutTokens, token)
	if s.logoutErr != nil {
		return s.logoutErr
	}
	return s.err
}
func (s *userServiceTestDouble) ImpersonateUser(ctx context.Context, actor domainauth.Actor, targetUserID, reason string, bind domainuser.ActorBinding) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	return "impersonation-token", nil
}
func (s *userServiceTestDouble) StopImpersonation(ctx context.Context, actor domainauth.Actor, issuedAtMS int64) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	return "restored-token", nil
}
func (s *userServiceTestDouble) GetUserByID(ctx context.Context, id string) (domainuser.Users, error) {
	if s.err != nil {
		return domainuser.Users{}, s.err
	}
	s.user.ID = id
	return s.user, nil
}
func (s *userServiceTestDouble) GetUserByEmail(ctx context.Context, email string) (domainuser.Users, error) {
	if s.err != nil {
		return domainuser.Users{}, s.err
	}
	if s.user.Email == email {
		return s.user, nil
	}
	return domainuser.Users{}, nil
}
func (s *userServiceTestDouble) GetUserByPhone(ctx context.Context, phone string) (domainuser.Users, error) {
	if s.err != nil {
		return domainuser.Users{}, s.err
	}
	return s.user, nil
}
func (s *userServiceTestDouble) GetUserByAuth(ctx context.Context, id string) (map[string]any, error) {
	if s.err != nil {
		return nil, s.err
	}
	return map[string]any{"id": id, "name": s.user.Name, "role": s.user.Role}, nil
}
func (s *userServiceTestDouble) GetUserForActor(ctx context.Context, actor domainauth.Actor, id string) (domainuser.Users, error) {
	return s.GetUserByID(ctx, id)
}
func (s *userServiceTestDouble) GetAllUsers(ctx context.Context, actor domainauth.Actor, req dtoshared.ListRequest) ([]domainuser.Users, int64, error) {
	if s.err != nil {
		return nil, 0, s.err
	}
	return []domainuser.Users{s.user}, 1, nil
}
func (s *userServiceTestDouble) Update(ctx context.Context, actor domainauth.Actor, id string, req dtouser.Update) (domainuser.Users, error) {
	if s.err != nil {
		return domainuser.Users{}, s.err
	}
	s.user.ID = id
	if req.Name != "" {
		s.user.Name = req.Name
	}
	if req.Email != "" {
		s.user.Email = req.Email
	}
	if req.Phone != "" {
		s.user.Phone = req.Phone
	}
	if req.Role != "" {
		s.user.Role = req.Role
	}
	return s.user, nil
}
func (s *userServiceTestDouble) ChangePassword(ctx context.Context, id string, req dtouser.ChangePassword) (time.Time, error) {
	if s.err != nil {
		return time.Time{}, s.err
	}
	return time.Now(), nil
}
func (s *userServiceTestDouble) ForgotPassword(ctx context.Context, req dtouser.ForgotPasswordRequest) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	return "reset-token", nil
}
func (s *userServiceTestDouble) ResetPassword(ctx context.Context, req dtouser.ResetPasswordRequest) error {
	return s.err
}
func (s *userServiceTestDouble) ResetPasswordByEmail(ctx context.Context, email, newPassword string) error {
	return s.err
}
func (s *userServiceTestDouble) Delete(ctx context.Context, actor domainauth.Actor, id string) error {
	return s.err
}
func (s *userServiceTestDouble) VerifyPassword(ctx context.Context, id, password string) error {
	return s.err
}
func (s *userServiceTestDouble) IsTokenRevoked(ctx context.Context, token string) (bool, error) {
	if s.revokedErr != nil {
		return false, s.revokedErr
	}
	return s.revoked, nil
}

type otpServiceUserHandlerTestDouble struct {
	sentEmail     string
	sentAppName   string
	verifiedEmail string
	err           error
}

func (m *otpServiceUserHandlerTestDouble) SendRegisterOTP(ctx context.Context, email, appName string) error {
	if m.err != nil {
		return m.err
	}
	m.sentEmail = email
	m.sentAppName = appName
	return nil
}
func (m *otpServiceUserHandlerTestDouble) VerifyRegisterOTP(ctx context.Context, email, code string) error {
	if m.err != nil {
		return m.err
	}
	m.verifiedEmail = email
	return nil
}

type sessionServiceUserHandlerTestDouble struct {
	aal             int
	destroyedID     string
	createdAccess   string
	createdRefresh  string
	sessionIDErr    error
	sessionID       string
	createErr       error
	refreshErr      error
	rotateErr       error
	destroyTokenErr error
	destroyAllErr   error
	destroyedUserID string
	rotatedAccess   string
	rotatedRefresh  string
	rotatedExpiry   time.Time
}

func (m *sessionServiceUserHandlerTestDouble) CreateSession(ctx context.Context, user *domainuser.Users, accessToken, refreshToken string, requestMeta domainsession.RequestMeta, aal int) (*domainsession.Session, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	m.sessionID = "session-1"
	m.createdRefresh = refreshToken
	m.createdAccess = accessToken
	return &domainsession.Session{SessionID: m.sessionID, UserID: user.ID, AccessToken: accessToken, RefreshToken: refreshToken, ExpiresAt: time.Now().Add(time.Hour)}, nil
}
func (m *sessionServiceUserHandlerTestDouble) GetUserSessions(ctx context.Context, userID, currentSessionID string) ([]*domainsession.Info, error) {
	return nil, nil
}
func (m *sessionServiceUserHandlerTestDouble) DestroySession(ctx context.Context, sessionID string) error {
	m.destroyedID = sessionID
	return nil
}
func (m *sessionServiceUserHandlerTestDouble) DestroySessionByToken(ctx context.Context, token string) error {
	if m.destroyTokenErr != nil {
		return m.destroyTokenErr
	}
	return nil
}
func (m *sessionServiceUserHandlerTestDouble) DestroyAllUserSessions(ctx context.Context, userID string) error {
	if m.destroyAllErr != nil {
		return m.destroyAllErr
	}
	m.destroyedUserID = userID
	return nil
}
func (m *sessionServiceUserHandlerTestDouble) DestroyOtherSessions(ctx context.Context, userID, currentSessionID string) error {
	return nil
}
func (m *sessionServiceUserHandlerTestDouble) GetSessionByToken(ctx context.Context, token string) (*domainsession.Session, error) {
	return &domainsession.Session{SessionID: "session-1"}, nil
}
func (m *sessionServiceUserHandlerTestDouble) GetSessionBySessionID(ctx context.Context, sessionID string) (*domainsession.Session, error) {
	if m.sessionIDErr != nil {
		return nil, m.sessionIDErr
	}
	return &domainsession.Session{SessionID: sessionID}, nil
}
func (m *sessionServiceUserHandlerTestDouble) GetSessionByRefreshToken(ctx context.Context, refreshToken string) (*domainsession.Session, error) {
	if m.refreshErr != nil {
		return nil, m.refreshErr
	}
	return &domainsession.Session{SessionID: "session-1", RefreshToken: refreshToken, AAL: m.aal}, nil
}
func (m *sessionServiceUserHandlerTestDouble) RotateSessionTokens(ctx context.Context, sessionID, accessToken, refreshToken string, expiresAt time.Time) error {
	if m.rotateErr != nil {
		return m.rotateErr
	}
	m.sessionID = sessionID
	m.rotatedAccess = accessToken
	m.rotatedRefresh = refreshToken
	m.rotatedExpiry = expiresAt
	return nil
}

type loginLimiterUserHandlerTestDouble struct {
	blocked         bool
	ttl             time.Duration
	isBlockedErr    error
	registerBlocked bool
	registerErr     error
	resetErr        error
	registeredKey   string
	registeredKeys  []string
	resetKey        string
	resetKeys       []string
}

func (m *loginLimiterUserHandlerTestDouble) IsBlocked(ctx context.Context, key string) (bool, time.Duration, error) {
	return m.blocked, m.ttl, m.isBlockedErr
}

func (m *loginLimiterUserHandlerTestDouble) RegisterFailure(ctx context.Context, key string) (bool, time.Duration, error) {
	m.registeredKey = key
	m.registeredKeys = append(m.registeredKeys, key)
	return m.registerBlocked, m.ttl, m.registerErr
}

func (m *loginLimiterUserHandlerTestDouble) Reset(ctx context.Context, key string) error {
	m.resetKey = key
	m.resetKeys = append(m.resetKeys, key)
	return m.resetErr
}

type resetServiceUserHandlerTestDouble struct {
	email    string
	err      error
	verified int
	restored []string
}

func (m *resetServiceUserHandlerTestDouble) RequestReset(ctx context.Context, email, appName string) error {
	return m.err
}

func (m *resetServiceUserHandlerTestDouble) RestoreReset(ctx context.Context, token, email string) error {
	m.restored = append(m.restored, token)
	return nil
}

func (m *resetServiceUserHandlerTestDouble) VerifyReset(ctx context.Context, token string) (string, error) {
	m.verified++
	if m.err != nil {
		return "", m.err
	}
	if m.email == "" {
		return "jane@example.com", nil
	}
	return m.email, nil
}

func newUserHandlerTestContext(t *testing.T, method, path, body string, scope *domainauth.Scope) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if scope != nil {
		req = req.WithContext(domainauth.WithContext(req.Context(), *scope))
	}
	ctx.Request = req
	return ctx, rec
}

func newUserHandlerForTest() *Handler {
	service := &userServiceTestDouble{user: domainuser.Users{
		ID:    "user-1",
		Name:  "Jane Doe",
		Email: "jane@example.com",
		Phone: "628123456789",
		Role:  "user",
	}}
	return New(service, nil, nil, nil, testHandlerOptions())
}

func assertUserHandlerStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("expected status %d, got %d body=%s", want, rec.Code, rec.Body.String())
	}
}

func TestNewUserHandlerWiresDependencies(t *testing.T) {
	service := &userServiceTestDouble{}
	handler := New(service, nil, nil, nil, testHandlerOptions())
	if handler.Service != service {
		t.Fatal("expected service to be assigned")
	}
}

func TestUserHandlerPublicAndAdminFlows(t *testing.T) {
	handler := newUserHandlerForTest()

	ctx, rec := newUserHandlerTestContext(t, http.MethodGet, "/register/status", "", nil)
	handler.GetRegisterStatus(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register", `{"name":"Jane Doe","email":"new@example.com","phone":"628123456789","password":"secret123"}`, nil)
	handler.Register(ctx)
	assertUserHandlerStatus(t, rec, http.StatusCreated)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/admin/users", `{"name":"Admin User","email":"admin@example.com","phone":"628123456780","password":"secret123","role":"admin"}`, nil)
	handler.AdminCreateUser(ctx)
	assertUserHandlerStatus(t, rec, http.StatusCreated)

	ctx, rec = newUserHandlerTestContext(t, http.MethodGet, "/users?page=1&limit=10&role=user", "", nil)
	handler.GetAllUsers(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
}

func TestGetAllUsersRejectsInvalidQueryAndReportsTheEffectiveLimit(t *testing.T) {
	handler := newUserHandlerForTest()

	ctx, rec := newUserHandlerTestContext(t, http.MethodGet, "/users?page=abc", "", nil)
	handler.GetAllUsers(ctx)
	assertUserHandlerStatus(t, rec, http.StatusBadRequest)

	ctx, rec = newUserHandlerTestContext(t, http.MethodGet, "/users?limit=-1", "", nil)
	handler.GetAllUsers(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
	var body struct {
		Limit int `json:"limit"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Limit != dtoshared.DefaultMaxLimit {
		t.Fatalf("users stay paged, so limit=-1 reports %d, got %d", dtoshared.DefaultMaxLimit, body.Limit)
	}
}

func TestUserHandlerGetRegisterStatusIncludesOTPConfig(t *testing.T) {
	handler := newUserHandlerForTest()
	handler.Settings.OTPCooldown = 45 * time.Second
	handler.AppConfigService = &appConfigServiceUserTestDouble{enabled: true}

	ctx, rec := newUserHandlerTestContext(t, http.MethodGet, "/register/status", "", nil)
	handler.GetRegisterStatus(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	var body struct {
		Data struct {
			Enabled     bool `json:"enabled"`
			OTPEnabled  bool `json:"otp_enabled"`
			OTPCooldown int  `json:"otp_cooldown"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if !body.Data.Enabled || !body.Data.OTPEnabled || body.Data.OTPCooldown != 45 {
		t.Fatalf("unexpected register status payload: %+v", body.Data)
	}
}

func TestUserHandlerAuthTokenFlows(t *testing.T) {
	handler := newUserHandlerForTest()
	sessionSvc := &sessionServiceUserHandlerTestDouble{}
	handler.SessionSvc = sessionSvc
	userSvc := handler.Service.(*userServiceTestDouble)

	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/login", `{"identifier":"jane@example.com","password":"secret123"}`, nil)
	handler.Login(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/google/login", `{"id_token":"google-token","nonce":"n-1"}`, nil)
	handler.GoogleLogin(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	user := domainuser.Users{ID: "user-1", Name: "Jane Doe", Email: "jane@example.com", Role: "user"}
	refreshToken, err := testHandlerTokens().GenerateRefresh(user.ID, user.Name, user.Role, time.Time{})
	if err != nil {
		t.Fatalf("generate refresh token: %v", err)
	}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+refreshToken+`"}`, nil)
	handler.RefreshToken(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
	if userSvc.logoutToken != "" {
		t.Fatalf("with sessions the session index is the one mechanism; nothing may be blacklisted, got %q", userSvc.logoutToken)
	}
	if sessionSvc.rotatedAccess == "" || sessionSvc.rotatedRefresh == "" || sessionSvc.rotatedExpiry.IsZero() {
		t.Fatalf("expected session tokens to be rotated, got access=%q refresh=%q expiry=%v", sessionSvc.rotatedAccess, sessionSvc.rotatedRefresh, sessionSvc.rotatedExpiry)
	}
}

func TestRefreshPreservesAuthenticationContext(t *testing.T) {
	handler := newUserHandlerForTest()
	sessions := &sessionServiceUserHandlerTestDouble{aal: 2}
	handler.SessionSvc = sessions
	authTime := time.Now().Add(-time.Hour).Unix()
	raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user_id": "user-1", "role": "user", "token_type": "refresh", "iss": "test-app", "aud": "test-app",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "auth_time": authTime, "amr": []string{"pwd", "otp", "mfa"},
	}).SignedString([]byte("test-secret-must-be-at-least-32-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+raw+`"}`, nil)
	handler.RefreshToken(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
	for _, rotated := range []string{sessions.rotatedAccess, sessions.rotatedRefresh} {
		claims, err := testHandlerTokens().Claims(rotated)
		if err != nil {
			t.Fatal(err)
		}
		if claims["auth_time"] != float64(authTime) || !reflect.DeepEqual(claims["amr"], []any{"pwd", "otp", "mfa"}) {
			t.Fatalf("authentication context changed: %v %v", claims["auth_time"], claims["amr"])
		}
	}
}

func TestRefreshRejectsSessionAssuranceMismatch(t *testing.T) {
	for _, tc := range []struct {
		name    string
		aal     int
		methods []string
	}{
		{"mfa token on aal 1", 1, []string{"pwd", "otp", "mfa"}},
		{"mfa claim without otp on aal 1", 1, []string{"pwd", "mfa"}},
		{"mfa token on legacy session", 0, []string{"pwd", "otp", "mfa"}},
		{"single factor token on aal 2", 2, []string{"pwd"}},
		{"invalid session aal", 3, []string{"pwd"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := newUserHandlerForTest()
			sessions := &sessionServiceUserHandlerTestDouble{aal: tc.aal}
			handler.SessionSvc = sessions
			raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
				"user_id": "user-1", "role": "user", "token_type": "refresh", "iss": "test-app", "aud": "test-app",
				"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "auth_time": time.Now().Unix(), "amr": tc.methods,
			}).SignedString([]byte("test-secret-must-be-at-least-32-bytes"))
			if err != nil {
				t.Fatal(err)
			}
			ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+raw+`"}`, nil)
			handler.RefreshToken(ctx)
			if rec.Code != http.StatusUnauthorized || sessions.rotatedAccess != "" || sessions.destroyedID != "session-1" {
				t.Fatalf("status=%d rotated=%q destroyed=%q", rec.Code, sessions.rotatedAccess, sessions.destroyedID)
			}
		})
	}
}

func TestRefreshLegacySessionAndTokenAreAAL1(t *testing.T) {
	handler := newUserHandlerForTest()
	sessions := &sessionServiceUserHandlerTestDouble{}
	handler.SessionSvc = sessions
	raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user_id": "user-1", "role": "user", "token_type": "refresh", "iss": "test-app", "aud": "test-app",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
	}).SignedString([]byte("test-secret-must-be-at-least-32-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+raw+`"}`, nil)
	handler.RefreshToken(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
	claims, err := testHandlerTokens().Claims(sessions.rotatedAccess)
	if err != nil {
		t.Fatal(err)
	}
	if got := domainauth.NewFromClaims(claims, nil).AAL; got != 1 {
		t.Fatalf("aal = %d", got)
	}
	if got := domainauth.NewFromClaims(claims, nil).AuthTime; !got.IsZero() {
		t.Fatalf("a refresh token without auth_time produced auth_time %v", got)
	}
}

func TestLoginRefreshSharesAccessAuthenticationTime(t *testing.T) {
	handler := newUserHandlerForTest()
	sessions := &sessionServiceUserHandlerTestDouble{}
	handler.SessionSvc = sessions
	authTime := time.Now().Add(-time.Minute).Unix()
	raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user_id": "user-1", "token_type": "access", "iss": "test-app", "aud": "test-app",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "auth_time": authTime, "amr": []string{"pwd"},
	}).SignedString([]byte("test-secret-must-be-at-least-32-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	handler.Service.(*userServiceTestDouble).loginToken = raw
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/login", `{"identifier":"jane@example.com","password":"secret123"}`, nil)
	handler.Login(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
	claims, err := testHandlerTokens().Claims(sessions.createdRefresh)
	if err != nil {
		t.Fatal(err)
	}
	if claims["auth_time"] != float64(authTime) {
		t.Fatalf("refresh authentication time changed: %v", claims["auth_time"])
	}
}

type delayedRefreshTokens struct{ *token.Tokens }

func (t delayedRefreshTokens) GenerateRefresh(userID, username, role string, after time.Time) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": userID, "token_type": "refresh", "iss": "test-app", "aud": "test-app", "exp": time.Now().Add(time.Hour).Unix(), "auth_time": 1, "amr": []string{"pwd"}}).SignedString([]byte("test-secret-must-be-at-least-32-bytes"))
}

func TestGoogleLoginTokensShareAuthenticationTime(t *testing.T) {
	handler := newUserHandlerForTest()
	authTime := time.Now().Add(-time.Hour).Truncate(time.Second)
	handler.Service.(*userServiceTestDouble).googleAuthTime = authTime
	handler.Tokens = delayedRefreshTokens{testHandlerTokens()}
	sessions := &sessionServiceUserHandlerTestDouble{}
	handler.SessionSvc = sessions
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/google/login", `{"id_token":"google-token","nonce":"n-1"}`, nil)
	handler.GoogleLogin(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
	access, err := testHandlerTokens().Claims(sessions.createdAccess)
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := testHandlerTokens().Claims(sessions.createdRefresh)
	if err != nil {
		t.Fatal(err)
	}
	if access["auth_time"] != refresh["auth_time"] {
		t.Fatal("authentication time differs")
	}
	if access["auth_time"] != float64(authTime.Unix()) {
		t.Errorf("Google auth_time = %v", access["auth_time"])
	}
	if domainauth.NewFromClaims(access, nil).AAL != 1 {
		t.Error("Google token must have AAL 1")
	}
	guardRecorder := httptest.NewRecorder()
	guardContext, _ := gin.CreateTestContext(guardRecorder)
	guardContext.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	guardContext.Request = guardContext.Request.WithContext(domainauth.WithContext(guardContext.Request.Context(), domainauth.NewFromClaims(access, nil)))
	middleware.RequireFresh(time.Minute)(guardContext)
	if guardRecorder.Code != http.StatusForbidden {
		t.Fatalf("stale Google token status = %d", guardRecorder.Code)
	}
	if _, ok := access["amr"]; ok {
		t.Errorf("Google access token claims an authentication method: %v", access["amr"])
	}
	if _, ok := refresh["amr"]; ok {
		t.Errorf("Google refresh token claims an authentication method: %v", refresh["amr"])
	}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+sessions.createdRefresh+`"}`, nil)
	handler.RefreshToken(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
	for _, raw := range []string{sessions.rotatedAccess, sessions.rotatedRefresh} {
		claims, err := testHandlerTokens().Claims(raw)
		if err != nil {
			t.Fatal(err)
		}
		if claims["auth_time"] != float64(authTime.Unix()) {
			t.Errorf("rotated auth_time = %v", claims["auth_time"])
		}
		if _, ok := claims["amr"]; ok {
			t.Errorf("rotated amr = %v", claims["amr"])
		}
	}
}

func TestUserHandlerRegisterOTPAndStopImpersonationFlows(t *testing.T) {
	otpService := &otpServiceUserHandlerTestDouble{}
	handler := newUserHandlerForTest()
	handler.AppConfigService = &appConfigServiceUserTestDouble{enabled: true}
	handler.OTPService = otpService

	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/register/otp/send", `{"email":"new@example.com"}`, nil)
	handler.SendRegisterOTP(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
	if otpService.sentEmail != "new@example.com" {
		t.Fatalf("expected normalized OTP email, got %q", otpService.sentEmail)
	}

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register", `{"name":"Jane Doe","email":"new@example.com","phone":"628123456789","password":"secret123","otp_code":"123456"}`, nil)
	handler.Register(ctx)
	assertUserHandlerStatus(t, rec, http.StatusCreated)
	if otpService.verifiedEmail != "new@example.com" {
		t.Fatalf("expected register OTP verification, got %q", otpService.verifiedEmail)
	}

	scope := domainauth.New("target-1", "Target User", "viewer", nil)
	scope.IsImpersonated = true
	scope.OriginalUserID = "admin-1"
	scope.OriginalUsername = "Admin User"
	scope.OriginalRole = "admin"
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/stop-impersonation", "", &scope)
	ctx.Set("token", "impersonation-token")
	handler.StopImpersonation(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
}

func TestUserHandlerReadUpdateAndDeleteFlows(t *testing.T) {
	handler := newUserHandlerForTest()
	userID := uuid.NewString()
	scope := domainauth.New(userID, "Jane Doe", "user", nil)

	ctx, rec := newUserHandlerTestContext(t, http.MethodGet, "/users/"+userID, "", nil)
	ctx.Params = gin.Params{{Key: "id", Value: userID}}
	handler.GetUserByID(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	ctx, rec = newUserHandlerTestContext(t, http.MethodGet, "/me", "", &scope)
	handler.GetUserByAuth(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPatch, "/me", `{"name":"Jane Updated"}`, &scope)
	handler.Update(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPatch, "/users/"+userID, `{"role":"admin"}`, nil)
	ctx.Params = gin.Params{{Key: "id", Value: userID}}
	handler.UpdateUserByID(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPatch, "/me/password", `{"current_password":"secret123","new_password":"secret456"}`, &scope)
	handler.ChangePassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	ctx, rec = newUserHandlerTestContext(t, http.MethodDelete, "/me", `{"current_password":"secret123"}`, &scope)
	handler.Delete(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	ctx, rec = newUserHandlerTestContext(t, http.MethodDelete, "/users/"+userID, "", nil)
	ctx.Params = gin.Params{{Key: "id", Value: userID}}
	handler.DeleteUserByID(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
}

func TestUserHandlerPasswordAndSessionFlows(t *testing.T) {
	handler := newUserHandlerForTest()
	handler.AppConfigService = &appConfigServiceUserTestDouble{enabled: true}
	handler.ResetService = &resetServiceUserHandlerTestDouble{}
	handler.Async = inlineRunner{}
	userID := uuid.NewString()

	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/forgot-password", `{"email":"jane@example.com"}`, nil)
	handler.ForgotPassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/reset-password", `{"token":"reset-token","new_password":"secret456"}`, nil)
	handler.ResetPassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/logout", "", nil)
	ctx.Set("token", "access-token")
	handler.Logout(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/users/"+userID+"/impersonate", `{"reason":"support case"}`, nil)
	ctx.Params = gin.Params{{Key: "id", Value: userID}}
	handler.ImpersonateUser(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
}

func TestUserHandlerUnauthorizedSelfServiceBranches(t *testing.T) {
	handler := newUserHandlerForTest()

	ctx, rec := newUserHandlerTestContext(t, http.MethodGet, "/me", "", nil)
	handler.GetUserByAuth(ctx)
	assertUserHandlerStatus(t, rec, http.StatusUnauthorized)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPatch, "/me", `{"name":"Jane"}`, nil)
	handler.Update(ctx)
	assertUserHandlerStatus(t, rec, http.StatusUnauthorized)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPatch, "/me/password", `{"current_password":"secret123","new_password":"secret456"}`, nil)
	handler.ChangePassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusUnauthorized)

	ctx, rec = newUserHandlerTestContext(t, http.MethodDelete, "/me", "", nil)
	handler.Delete(ctx)
	assertUserHandlerStatus(t, rec, http.StatusUnauthorized)
}

func TestUserHandlerBadJSONBranches(t *testing.T) {
	handler := newUserHandlerForTest()
	handler.AppConfigService = &appConfigServiceUserTestDouble{enabled: true}
	userID := uuid.NewString()
	scope := domainauth.New(userID, "Jane Doe", "user", nil)

	tests := []struct {
		name   string
		method string
		path   string
		scope  *domainauth.Scope
		call   func(*gin.Context)
	}{
		{name: "register", method: http.MethodPost, path: "/register", call: handler.Register},
		{name: "send register otp", method: http.MethodPost, path: "/register/otp/send", call: handler.SendRegisterOTP},
		{name: "admin create", method: http.MethodPost, path: "/admin/users", call: handler.AdminCreateUser},
		{name: "login", method: http.MethodPost, path: "/login", call: handler.Login},
		{name: "google login", method: http.MethodPost, path: "/google/login", call: handler.GoogleLogin},
		{name: "refresh token", method: http.MethodPost, path: "/refresh-token", call: handler.RefreshToken},
		{name: "update self", method: http.MethodPatch, path: "/me", scope: &scope, call: handler.Update},
		{name: "update by id", method: http.MethodPatch, path: "/users/" + userID, call: handler.UpdateUserByID},
		{name: "change password", method: http.MethodPatch, path: "/me/password", scope: &scope, call: handler.ChangePassword},
		{name: "forgot password", method: http.MethodPost, path: "/forgot-password", call: handler.ForgotPassword},
		{name: "reset password", method: http.MethodPost, path: "/reset-password", call: handler.ResetPassword},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, rec := newUserHandlerTestContext(t, tt.method, tt.path, `{`, tt.scope)
			if tt.name == "update by id" {
				ctx.Params = gin.Params{{Key: "id", Value: userID}}
			}
			tt.call(ctx)
			assertUserHandlerStatus(t, rec, http.StatusBadRequest)
		})
	}
}

func TestUserHandlerInvalidIDBranches(t *testing.T) {
	handler := newUserHandlerForTest()

	tests := []struct {
		name string
		call func(*gin.Context)
	}{
		{name: "get by id", call: handler.GetUserByID},
		{name: "update by id", call: handler.UpdateUserByID},
		{name: "delete by id", call: handler.DeleteUserByID},
		{name: "impersonate", call: handler.ImpersonateUser},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/users/not-a-uuid", `{"name":"Jane"}`, nil)
			ctx.Params = gin.Params{{Key: "id", Value: "not-a-uuid"}}
			tt.call(ctx)
			assertUserHandlerStatus(t, rec, http.StatusBadRequest)
		})
	}
}

func TestUserHandlerRegistrationConfigBranches(t *testing.T) {
	handler := newUserHandlerForTest()

	handler.AppConfigService = &appConfigServiceUserTestDouble{enabled: false}
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/register", `{"name":"Jane Doe","email":"new@example.com","phone":"628123456789","password":"secret123"}`, nil)
	handler.Register(ctx)
	assertUserHandlerStatus(t, rec, http.StatusForbidden)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register/otp/send", `{"email":"new@example.com"}`, nil)
	handler.SendRegisterOTP(ctx)
	assertUserHandlerStatus(t, rec, http.StatusForbidden)

	handler.AppConfigService = &appConfigServiceUserTestDouble{err: context.Canceled}
	ctx, rec = newUserHandlerTestContext(t, http.MethodGet, "/register/status", "", nil)
	handler.GetRegisterStatus(ctx)
	assertUserHandlerStatus(t, rec, http.StatusInternalServerError)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register", `{"name":"Jane Doe","email":"new@example.com","phone":"628123456789","password":"secret123"}`, nil)
	handler.Register(ctx)
	assertUserHandlerStatus(t, rec, http.StatusInternalServerError)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register/otp/send", `{"email":"new@example.com"}`, nil)
	handler.SendRegisterOTP(ctx)
	assertUserHandlerStatus(t, rec, http.StatusInternalServerError)
}

func TestUserHandlerServiceErrorBranches(t *testing.T) {
	userID := uuid.NewString()
	scope := domainauth.New(userID, "Jane Doe", "user", nil)
	service := &userServiceTestDouble{
		user: domainuser.Users{
			ID:    userID,
			Name:  "Jane Doe",
			Email: "jane@example.com",
			Phone: "628123456789",
			Role:  "user",
		},
		err: errors.New("database down"),
	}
	handler := New(service, nil, nil, nil, testHandlerOptions())

	tests := []struct {
		name   string
		method string
		path   string
		body   string
		scope  *domainauth.Scope
		params gin.Params
		call   func(*gin.Context)
		want   int
	}{
		{name: "register", method: http.MethodPost, path: "/register", body: `{"name":"Jane Doe","email":"new@example.com","phone":"628123456789","password":"secret123"}`, call: handler.Register, want: http.StatusInternalServerError},
		{name: "admin create", method: http.MethodPost, path: "/admin/users", body: `{"name":"Jane Doe","email":"new@example.com","phone":"628123456789","password":"secret123","role":"user"}`, call: handler.AdminCreateUser, want: http.StatusInternalServerError},
		{name: "get all users", method: http.MethodGet, path: "/users", call: handler.GetAllUsers, want: http.StatusInternalServerError},
		{name: "get user by id", method: http.MethodGet, path: "/users/" + userID, params: gin.Params{{Key: "id", Value: userID}}, call: handler.GetUserByID, want: http.StatusInternalServerError},
		{name: "get user by auth", method: http.MethodGet, path: "/me", scope: &scope, call: handler.GetUserByAuth, want: http.StatusInternalServerError},
		{name: "update self", method: http.MethodPatch, path: "/me", body: `{"name":"Jane"}`, scope: &scope, call: handler.Update, want: http.StatusInternalServerError},
		{name: "update by id", method: http.MethodPatch, path: "/users/" + userID, body: `{"name":"Jane"}`, params: gin.Params{{Key: "id", Value: userID}}, call: handler.UpdateUserByID, want: http.StatusInternalServerError},
		{name: "change password", method: http.MethodPatch, path: "/me/password", body: `{"current_password":"secret123","new_password":"secret456"}`, scope: &scope, call: handler.ChangePassword, want: http.StatusInternalServerError},
		{name: "delete self", method: http.MethodDelete, path: "/me", body: `{"current_password":"secret123"}`, scope: &scope, call: handler.Delete, want: http.StatusInternalServerError},
		{name: "delete by id", method: http.MethodDelete, path: "/users/" + userID, params: gin.Params{{Key: "id", Value: userID}}, call: handler.DeleteUserByID, want: http.StatusInternalServerError},
		{name: "forgot password", method: http.MethodPost, path: "/forgot-password", body: `{"email":"jane@example.com"}`, call: handler.ForgotPassword, want: http.StatusOK},
		{name: "reset password", method: http.MethodPost, path: "/reset-password", body: `{"token":"reset-token","new_password":"secret456"}`, call: handler.ResetPassword, want: http.StatusServiceUnavailable},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, rec := newUserHandlerTestContext(t, tt.method, tt.path, tt.body, tt.scope)
			ctx.Params = tt.params
			tt.call(ctx)
			assertUserHandlerStatus(t, rec, tt.want)
		})
	}
}

func TestUserHandlerAuthErrorBranches(t *testing.T) {

	handler := newUserHandlerForTest()
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/login", `{"password":"secret123"}`, nil)
	handler.Login(ctx)
	assertUserHandlerStatus(t, rec, http.StatusBadRequest)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/login", `{"identifier":"not-an-email@","password":"secret123"}`, nil)
	handler.Login(ctx)
	assertUserHandlerStatus(t, rec, http.StatusBadRequest)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/login", `{"identifier":"12","password":"secret123"}`, nil)
	handler.Login(ctx)
	assertUserHandlerStatus(t, rec, http.StatusBadRequest)

	handler.LoginLimiter = &loginLimiterUserHandlerTestDouble{blocked: true, ttl: time.Minute}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/login", `{"identifier":"jane@example.com","password":"secret123"}`, nil)
	handler.Login(ctx)
	assertUserHandlerStatus(t, rec, http.StatusTooManyRequests)

	handler = New(&userServiceTestDouble{loginErr: domainuser.ErrInvalidCredentials}, nil, nil, nil, testHandlerOptions())
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/login", `{"identifier":"jane@example.com","password":"secret123"}`, nil)
	handler.Login(ctx)
	assertUserHandlerStatus(t, rec, http.StatusBadRequest)

	handler = New(&userServiceTestDouble{loginErr: domainuser.ErrNotFound}, nil, &loginLimiterUserHandlerTestDouble{registerBlocked: true, ttl: time.Minute}, nil, testHandlerOptions())
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/login", `{"identifier":"jane@example.com","password":"secret123"}`, nil)
	handler.Login(ctx)
	assertUserHandlerStatus(t, rec, http.StatusTooManyRequests)

	handler = New(&userServiceTestDouble{loginErr: errors.New("database down")}, nil, &loginLimiterUserHandlerTestDouble{isBlockedErr: errors.New("redis down")}, nil, testHandlerOptions())
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/login", `{"identifier":"jane@example.com","password":"secret123"}`, nil)
	handler.Login(ctx)
	assertUserHandlerStatus(t, rec, http.StatusInternalServerError)

	handler = New(&userServiceTestDouble{googleErr: domainuser.ErrOIDCNotConfigured}, nil, nil, nil, testHandlerOptions())
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/google/login", `{"id_token":"token","nonce":"n-1"}`, nil)
	handler.GoogleLogin(ctx)
	assertUserHandlerStatus(t, rec, http.StatusServiceUnavailable)

	handler = newUserHandlerForTest()
	handler.Service.(*userServiceTestDouble).revoked = true
	user := domainuser.Users{ID: "user-1", Name: "Jane Doe", Email: "jane@example.com", Role: "user"}
	refreshToken, err := testHandlerTokens().GenerateRefresh(user.ID, user.Name, user.Role, time.Time{})
	if err != nil {
		t.Fatalf("generate refresh token: %v", err)
	}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+refreshToken+`"}`, nil)
	handler.RefreshToken(ctx)
	assertUserHandlerStatus(t, rec, http.StatusUnauthorized)

	accessToken, err := testHandlerTokens().Generate(user.ID, user.Name, user.Role, time.Time{})
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+accessToken+`"}`, nil)
	handler.RefreshToken(ctx)
	assertUserHandlerStatus(t, rec, http.StatusUnauthorized)

	handler = newUserHandlerForTest()
	handler.Service.(*userServiceTestDouble).revokedErr = errors.New("redis down")
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+refreshToken+`"}`, nil)
	handler.RefreshToken(ctx)
	assertUserHandlerStatus(t, rec, http.StatusInternalServerError)

	handler = New(&userServiceTestDouble{err: domainuser.ErrNotFound}, nil, nil, nil, testHandlerOptions())
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+refreshToken+`"}`, nil)
	handler.RefreshToken(ctx)
	assertUserHandlerStatus(t, rec, http.StatusNotFound)
	for name, refreshErr := range map[string]error{"no session": domainsession.ErrNotFound, "replayed token": domainsession.ErrRefreshReused} {
		handler = newUserHandlerForTest()
		handler.SessionSvc = &sessionServiceUserHandlerTestDouble{refreshErr: refreshErr}
		ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+refreshToken+`"}`, nil)
		handler.RefreshToken(ctx)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401", name, rec.Code)
		}
	}

	handler = newUserHandlerForTest()
	handler.SessionSvc = &sessionServiceUserHandlerTestDouble{refreshErr: errors.New("redis down")}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+refreshToken+`"}`, nil)
	handler.RefreshToken(ctx)
	assertUserHandlerStatus(t, rec, http.StatusInternalServerError)

	handler = newUserHandlerForTest()

	handler.SessionSvc = &sessionServiceUserHandlerTestDouble{rotateErr: errors.New("rotate failed")}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+refreshToken+`"}`, nil)
	handler.RefreshToken(ctx)
	assertUserHandlerStatus(t, rec, http.StatusInternalServerError)

	handler = newUserHandlerForTest()
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/logout", "", nil)
	handler.Logout(ctx)
	assertUserHandlerStatus(t, rec, http.StatusInternalServerError)
}

func TestOIDCLoginMapsErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{name: "not configured", err: domainuser.ErrOIDCNotConfigured, want: http.StatusServiceUnavailable},
		{name: "keys unavailable", err: domainuser.ErrOIDCUnavailable, want: http.StatusServiceUnavailable},
		{name: "unknown provider", err: domainuser.ErrOIDCProviderUnknown, want: http.StatusNotFound},
		{name: "invalid token", err: domainuser.ErrOIDCTokenInvalid, want: http.StatusUnauthorized},
		{name: "email missing", err: domainuser.ErrOIDCEmailMissing, want: http.StatusUnauthorized},
		{name: "email unverified", err: domainuser.ErrOIDCEmailUnverified, want: http.StatusUnauthorized},
		{name: "registration disabled", err: domainuser.ErrPublicRegistrationDisabled, want: http.StatusForbidden},
		{name: "credential conflict", err: domainuser.ErrDuplicate, want: http.StatusConflict},
		{name: "email linking disabled", err: domainuser.ErrOIDCLinkNotAllowed, want: http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := New(&userServiceTestDouble{oidcErr: tc.err}, nil, nil, nil, testHandlerOptions())
			ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/oidc/work-id/login", `{"id_token":"token","nonce":"n-1"}`, nil)
			ctx.Params = gin.Params{{Key: "provider", Value: "work-id"}}
			handler.OIDCLogin(ctx)
			assertUserHandlerStatus(t, rec, tc.want)
			if errors.Is(tc.err, domainuser.ErrOIDCTokenInvalid) && !strings.Contains(rec.Body.String(), "Invalid OIDC token.") {
				t.Fatalf("response = %s", rec.Body.String())
			}
			if errors.Is(tc.err, domainuser.ErrOIDCLinkNotAllowed) && !strings.Contains(rec.Body.String(), "Account already exists. Sign in with your existing method.") {
				t.Fatalf("response = %s", rec.Body.String())
			}
		})
	}
}

func TestOIDCLoginRequiresNonceBeforeService(t *testing.T) {
	service := &userServiceTestDouble{}
	handler := New(service, nil, nil, nil, testHandlerOptions())
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/oidc/work-id/login", `{"id_token":"signed-token"}`, nil)
	ctx.Params = gin.Params{{Key: "provider", Value: "work-id"}}

	handler.OIDCLogin(ctx)

	assertUserHandlerStatus(t, rec, http.StatusBadRequest)
	if service.oidcCalls != 0 {
		t.Fatalf("service calls = %d, want 0", service.oidcCalls)
	}
}

func TestOIDCLoginUnknownProviderDoesNotEnumerateProviders(t *testing.T) {
	service := &userServiceTestDouble{oidcErr: domainuser.ErrOIDCProviderUnknown}
	handler := New(service, nil, nil, nil, testHandlerOptions())
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/oidc/private-provider/login", `{"id_token":"signed-token","nonce":"n-1"}`, nil)
	ctx.Params = gin.Params{{Key: "provider", Value: "private-provider"}}

	handler.OIDCLogin(ctx)

	assertUserHandlerStatus(t, rec, http.StatusNotFound)
	if strings.Contains(rec.Body.String(), "private-provider") {
		t.Fatalf("response reveals provider name: %s", rec.Body.String())
	}
}

func TestOIDCLoginReturnsProviderAndNewUser(t *testing.T) {
	service := &userServiceTestDouble{
		user:          domainuser.Users{ID: "user-1", Name: "Jane Doe", Email: "jane@example.com", Role: "viewer"},
		oidcAuthTime:  time.Now().Add(-time.Hour).Truncate(time.Second),
		oidcIsNewUser: true,
	}
	handler := New(service, nil, nil, nil, testHandlerOptions())
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/oidc/work-id/login", `{"id_token":"signed-token","nonce":"n-1"}`, nil)
	ctx.Params = gin.Params{{Key: "provider", Value: "work-id"}}

	handler.OIDCLogin(ctx)

	assertUserHandlerStatus(t, rec, http.StatusOK)
	if service.oidcProvider != "work-id" || service.oidcIDToken != "signed-token" || service.oidcNonce != "n-1" || !service.oidcAllowReg {
		t.Fatalf("OIDC service request = provider %q token %q nonce %q allowRegistration %v", service.oidcProvider, service.oidcIDToken, service.oidcNonce, service.oidcAllowReg)
	}
	var body struct {
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Message != "OIDC registration success" || body.Data["provider"] != "work-id" || body.Data["is_new_user"] != true {
		t.Fatalf("response = %+v", body)
	}
}

func TestGoogleLoginAliasesOIDCLogin(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(*Handler, *gin.Context)
	}{
		{"generic", func(h *Handler, c *gin.Context) {
			c.Params = gin.Params{{Key: "provider", Value: "google"}}
			h.OIDCLogin(c)
		}},
		{"google alias", func(h *Handler, c *gin.Context) { h.GoogleLogin(c) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := &userServiceTestDouble{user: domainuser.Users{ID: "user-1", Name: "Jane Doe", Email: "jane@example.com", Role: "viewer"}}
			handler := New(service, nil, nil, nil, testHandlerOptions())
			ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/user/google/login", `{"id_token":"signed-token","nonce":"n-1"}`, nil)
			tc.call(handler, ctx)
			assertUserHandlerStatus(t, rec, http.StatusOK)
			if service.oidcCalls != 1 || service.oidcProvider != "google" || service.oidcIDToken != "signed-token" || service.oidcNonce != "n-1" {
				t.Fatalf("OIDC service request = %+v", service)
			}
			if !strings.Contains(rec.Body.String(), `"provider":"google"`) || !strings.Contains(rec.Body.String(), "OIDC login success") {
				t.Fatalf("response = %s", rec.Body.String())
			}
		})
	}
}

func TestUserHandlerOTPErrorBranches(t *testing.T) {
	handler := newUserHandlerForTest()
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/register/otp/send", `{"email":"new@example.com"}`, nil)
	handler.SendRegisterOTP(ctx)
	assertUserHandlerStatus(t, rec, http.StatusBadRequest)

	handler.AppConfigService = &appConfigServiceUserTestDouble{enabled: true}

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register", `{"name":"Jane Doe","email":"new@example.com","phone":"628123456789","password":"secret123"}`, nil)
	handler.Register(ctx)
	assertUserHandlerStatus(t, rec, http.StatusBadRequest)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register", `{"name":"Jane Doe","email":"new@example.com","phone":"628123456789","password":"secret123","otp_code":"123456"}`, nil)
	handler.Register(ctx)
	assertUserHandlerStatus(t, rec, http.StatusServiceUnavailable)

	handler.OTPService = &otpServiceUserHandlerTestDouble{err: domainotp.ErrTooManyAttempt}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register", `{"name":"Jane Doe","email":"new@example.com","phone":"628123456789","password":"secret123","otp_code":"123456"}`, nil)
	handler.Register(ctx)
	assertUserHandlerStatus(t, rec, http.StatusBadRequest)

	handler.OTPService = &otpServiceUserHandlerTestDouble{err: domainotp.ErrNotConfigured}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register", `{"name":"Jane Doe","email":"new@example.com","phone":"628123456789","password":"secret123","otp_code":"123456"}`, nil)
	handler.Register(ctx)
	assertUserHandlerStatus(t, rec, http.StatusServiceUnavailable)

	// A taken address gets the same answer as a free one, and no code is sent.
	taken := &otpServiceUserHandlerTestDouble{}
	handler.OTPService = taken
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register/otp/send", `{"email":"jane@example.com"}`, nil)
	handler.SendRegisterOTP(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
	if taken.sentEmail != "" {
		t.Fatalf("a code was sent to a registered address: %q", taken.sentEmail)
	}

	handler.OTPService = nil
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register/otp/send", `{"email":"new@example.com"}`, nil)
	handler.SendRegisterOTP(ctx)
	assertUserHandlerStatus(t, rec, http.StatusServiceUnavailable)

	handler.OTPService = &otpServiceUserHandlerTestDouble{err: &domainotp.ThrottleError{Reason: "rate_limit", RetryAfter: time.Second}}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register/otp/send", `{"email":"new@example.com"}`, nil)
	handler.SendRegisterOTP(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	handler.OTPService = &otpServiceUserHandlerTestDouble{err: domainotp.ErrDeliveryFailed}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register/otp/send", `{"email":"new@example.com"}`, nil)
	handler.SendRegisterOTP(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	handler.OTPService = &otpServiceUserHandlerTestDouble{err: errors.New("redis down")}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/register/otp/send", `{"email":"new@example.com"}`, nil)
	handler.SendRegisterOTP(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
}

func TestUserHandlerNotFoundAndValidationErrorBranches(t *testing.T) {
	userID := uuid.NewString()
	scope := domainauth.New(userID, "Jane Doe", "user", nil)
	handler := New(&userServiceTestDouble{err: domainuser.ErrNotFound}, nil, nil, nil, testHandlerOptions())

	tests := []struct {
		name   string
		method string
		path   string
		body   string
		scope  *domainauth.Scope
		params gin.Params
		call   func(*gin.Context)
		want   int
	}{
		{name: "get user by id", method: http.MethodGet, path: "/users/" + userID, params: gin.Params{{Key: "id", Value: userID}}, call: handler.GetUserByID, want: http.StatusNotFound},
		{name: "get user by auth", method: http.MethodGet, path: "/me", scope: &scope, call: handler.GetUserByAuth, want: http.StatusNotFound},
		{name: "update self", method: http.MethodPatch, path: "/me", body: `{"name":"Jane"}`, scope: &scope, call: handler.Update, want: http.StatusNotFound},
		{name: "update by id", method: http.MethodPatch, path: "/users/" + userID, body: `{"name":"Jane"}`, params: gin.Params{{Key: "id", Value: userID}}, call: handler.UpdateUserByID, want: http.StatusNotFound},
		{name: "change password", method: http.MethodPatch, path: "/me/password", body: `{"current_password":"secret123","new_password":"secret456"}`, scope: &scope, call: handler.ChangePassword, want: http.StatusNotFound},
		{name: "delete self", method: http.MethodDelete, path: "/me", body: `{"current_password":"secret123"}`, scope: &scope, call: handler.Delete, want: http.StatusNotFound},
		{name: "delete by id", method: http.MethodDelete, path: "/users/" + userID, params: gin.Params{{Key: "id", Value: userID}}, call: handler.DeleteUserByID, want: http.StatusNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, rec := newUserHandlerTestContext(t, tt.method, tt.path, tt.body, tt.scope)
			ctx.Params = tt.params
			tt.call(ctx)
			assertUserHandlerStatus(t, rec, tt.want)
		})
	}

	handler = New(&userServiceTestDouble{err: domainuser.ErrPasswordIncorrect}, nil, nil, nil, testHandlerOptions())
	ctx, rec := newUserHandlerTestContext(t, http.MethodPatch, "/me/password", `{"current_password":"bad","new_password":"secret456"}`, &scope)
	handler.ChangePassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusBadRequest)

	handler = New(&userServiceTestDouble{err: domainuser.ErrRoleAboveActor}, nil, nil, nil, testHandlerOptions())
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/users/"+userID+"/impersonate", `{"reason":"support case"}`, nil)
	ctx.Params = gin.Params{{Key: "id", Value: userID}}
	handler.ImpersonateUser(ctx)
	assertUserHandlerStatus(t, rec, http.StatusForbidden)

	handler = New(&userServiceTestDouble{err: errors.New("database down")}, nil, nil, nil, testHandlerOptions())
	impersonated := domainauth.New("target-1", "Target", "viewer", nil)
	impersonated.IsImpersonated = true
	impersonated.OriginalUserID = "admin-1"
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/stop-impersonation", "", &impersonated)
	handler.StopImpersonation(ctx)
	assertUserHandlerStatus(t, rec, http.StatusInternalServerError)

	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/stop-impersonation", "", new(domainauth.New("user-1", "Jane", "viewer", nil)))
	handler.StopImpersonation(ctx)
	assertUserHandlerStatus(t, rec, http.StatusBadRequest)
}

func TestUserHandlerEmailPasswordResetBranches(t *testing.T) {
	handler := newUserHandlerForTest()
	handler.Settings.ResetCooldown = 2 * time.Minute
	handler.AppConfigService = &appConfigServiceUserTestDouble{enabled: true}
	handler.Async = inlineRunner{}

	// Every outcome answers the same 200 so the route reveals nothing.
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/forgot-password", `{"email":"jane@example.com"}`, nil)
	handler.ForgotPassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	handler.ResetService = &resetServiceUserHandlerTestDouble{}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/forgot-password", `{"email":"jane@example.com"}`, nil)
	handler.ForgotPassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), `"cooldown":120`) {
		t.Fatalf("expected reset cooldown in response, body=%s", rec.Body.String())
	}

	handler.ResetService = &resetServiceUserHandlerTestDouble{err: &domainreset.ThrottleError{Reason: "rate_limit", RetryAfter: time.Second}}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/forgot-password", `{"email":"jane@example.com"}`, nil)
	handler.ForgotPassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	handler.ResetService = &resetServiceUserHandlerTestDouble{err: domainreset.ErrDeliveryFailed}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/forgot-password", `{"email":"jane@example.com"}`, nil)
	handler.ForgotPassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	handler.ResetService = nil
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/reset-password", `{"token":"reset-token","new_password":"secret456"}`, nil)
	handler.ResetPassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusServiceUnavailable)

	handler.ResetService = &resetServiceUserHandlerTestDouble{err: domainreset.ErrInvalid}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/reset-password", `{"token":"reset-token","new_password":"secret456"}`, nil)
	handler.ResetPassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusBadRequest)

	handler.ResetService = &resetServiceUserHandlerTestDouble{email: "jane@example.com"}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/reset-password", `{"token":"reset-token","new_password":"secret456"}`, nil)
	handler.ResetPassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusOK)

	handler = New(&userServiceTestDouble{err: domainuser.ErrDuplicate}, nil, nil, nil, Options{Tokens: testHandlerTokens(), Settings: testUserSettings(), AppConfigService: &appConfigServiceUserTestDouble{enabled: true}, ResetService: &resetServiceUserHandlerTestDouble{email: "jane@example.com"}})
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/reset-password", `{"token":"reset-token","new_password":"secret456"}`, nil)
	handler.ResetPassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusConflict)
}

// inlineRunner runs background work at once, so a test sees its effects.
type inlineRunner struct{}

func (inlineRunner) Go(ctx context.Context, fn func(context.Context)) bool { fn(ctx); return true }

func TestUserHandlerResetPasswordGivesTheTokenBackWhenTheUpdateFails(t *testing.T) {
	resets := &resetServiceUserHandlerTestDouble{email: "jane@example.com"}
	handler := New(&userServiceTestDouble{err: errors.New("db down")}, nil, nil, nil, Options{Tokens: testHandlerTokens(), Settings: testUserSettings(), AppConfigService: &appConfigServiceUserTestDouble{enabled: true}, ResetService: resets})
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/reset-password", `{"token":"reset-token","new_password":"secret456"}`, nil)
	handler.ResetPassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusInternalServerError)
	if len(resets.restored) != 1 || resets.restored[0] != "reset-token" {
		t.Fatalf("the consumed token must be restored for a retry, got %v", resets.restored)
	}
}

func TestUserHandlerResetPasswordKeepsTheTokenConsumedOnceThePasswordChanged(t *testing.T) {
	resets := &resetServiceUserHandlerTestDouble{email: "jane@example.com"}
	err := fmt.Errorf("%w: redis down", domainuser.ErrSessionRevocation)
	handler := New(&userServiceTestDouble{err: err}, nil, nil, nil, Options{Tokens: testHandlerTokens(), Settings: testUserSettings(), AppConfigService: &appConfigServiceUserTestDouble{enabled: true}, ResetService: resets})
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/reset-password", `{"token":"reset-token","new_password":"secret456"}`, nil)
	handler.ResetPassword(ctx)
	assertUserHandlerStatus(t, rec, http.StatusInternalServerError)
	if len(resets.restored) != 0 {
		t.Fatalf("a token whose reset succeeded must stay consumed, restored %v", resets.restored)
	}
}

func testHandlerTokens() *token.Tokens {
	tokens, err := token.New(token.Config{
		Key:        "test-secret-must-be-at-least-32-bytes",
		AppName:    "test-app",
		AccessTTL:  time.Hour,
		RefreshTTL: 2 * time.Hour,
	})
	if err != nil {
		panic(err)
	}
	return tokens
}

func testUserSettings() Settings {
	return Settings{EmailAppName: "test-app", AccessTTL: time.Hour, RefreshTTL: time.Hour}
}

func testHandlerOptions() Options {
	return Options{Tokens: testHandlerTokens(), Settings: testUserSettings(), Async: inlineRunner{}}
}

func otherAppTokens() *token.Tokens {
	tokens, err := token.New(token.Config{
		Key:        "test-secret-must-be-at-least-32-bytes",
		AppName:    "other-app",
		AccessTTL:  time.Hour,
		RefreshTTL: 2 * time.Hour,
	})
	if err != nil {
		panic(err)
	}
	return tokens
}

// errorBodyWithoutLogID decodes a response and drops the per-request log id so
// two responses can be compared for identical shape and message.
func errorBodyWithoutLogID(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body %q: %v", rec.Body.String(), err)
	}
	delete(body, "log_id")
	return body
}

func TestRefreshTokenRejectsTokenFromOtherApp(t *testing.T) {
	user := domainuser.Users{ID: "user-1", Name: "Jane Doe", Email: "jane@example.com", Role: "user"}
	foreign, err := otherAppTokens().GenerateRefresh(user.ID, user.Name, user.Role, time.Time{})
	if err != nil {
		t.Fatalf("generate refresh token: %v", err)
	}
	badSignature, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"user_id": user.ID}).SignedString([]byte("a-different-secret-of-at-least-32-bytes"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	sessionSvc := &sessionServiceUserHandlerTestDouble{}
	handler := newUserHandlerForTest()
	handler.SessionSvc = sessionSvc
	userSvc := handler.Service.(*userServiceTestDouble)

	ctx, foreignRec := newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+foreign+`"}`, nil)
	handler.RefreshToken(ctx)
	assertUserHandlerStatus(t, foreignRec, http.StatusUnauthorized)
	if sessionSvc.rotatedAccess != "" || sessionSvc.rotatedRefresh != "" {
		t.Fatal("expected no new tokens for a refresh token from another app")
	}
	if userSvc.logoutToken != "" {
		t.Fatal("expected the foreign token not to be blacklisted")
	}
	if strings.Contains(foreignRec.Body.String(), "access_token") {
		t.Fatalf("response must not carry tokens: %s", foreignRec.Body.String())
	}

	ctx, badRec := newUserHandlerTestContext(t, http.MethodPost, "/refresh-token", `{"refresh_token":"`+badSignature+`"}`, nil)
	handler.RefreshToken(ctx)
	assertUserHandlerStatus(t, badRec, http.StatusUnauthorized)
	got, want := errorBodyWithoutLogID(t, foreignRec), errorBodyWithoutLogID(t, badRec)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("foreign-app response %v differs from bad-signature response %v", got, want)
	}
}
