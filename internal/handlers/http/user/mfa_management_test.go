package user

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
	domainmfa "github.com/zazhedho/authkit/internal/domain/mfa"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

type mfaManagementDouble struct {
	loginMFADouble
	setupSecret string
	setupURI    string
	setupErr    error
	confirm     []string
	confirmErr  error
	resetErr    error
	verifyErr   error
	backupErr   error
	regen       []string
	regenErr    error
	disableErr  error
	trace       *[]string
}

func (m *mfaManagementDouble) record(call string) {
	if m.trace != nil {
		*m.trace = append(*m.trace, call)
	}
}

func (m *mfaManagementDouble) Setup(_ context.Context, user, account string) (string, string, error) {
	m.record("setup:" + user + ":" + account)
	return m.setupSecret, m.setupURI, m.setupErr
}
func (m *mfaManagementDouble) Confirm(context.Context, string, string) ([]string, error) {
	m.record("confirm")
	return m.confirm, m.confirmErr
}
func (m *mfaManagementDouble) Verify(context.Context, string, string) error {
	m.record("verify")
	return m.verifyErr
}
func (m *mfaManagementDouble) VerifyBackup(context.Context, string, string) error {
	m.record("backup")
	return m.backupErr
}
func (m *mfaManagementDouble) RegenerateBackupCodes(context.Context, string) ([]string, error) {
	m.record("regenerate")
	return m.regen, m.regenErr
}
func (m *mfaManagementDouble) Disable(context.Context, string) error {
	m.record("disable")
	return m.disableErr
}
func (m *mfaManagementDouble) Reset(context.Context, string) error {
	m.record("reset")
	return m.resetErr
}

type mfaPasswordService struct {
	*userServiceTestDouble
	trace       *[]string
	passwordErr error
}

func (s *mfaPasswordService) VerifyPassword(ctx context.Context, id, password string) error {
	if s.trace != nil {
		*s.trace = append(*s.trace, "password")
	}
	return s.passwordErr
}
func (s *mfaPasswordService) GetUserByID(ctx context.Context, id string) (domainuser.Users, error) {
	if s.trace != nil {
		*s.trace = append(*s.trace, "user")
	}
	return s.userServiceTestDouble.GetUserByID(ctx, id)
}

type mfaAttemptLimiter struct {
	failures int
	blocked  bool
	checked  int
	keys     []string
}

func (l *mfaAttemptLimiter) IsBlocked(_ context.Context, key string) (bool, time.Duration, error) {
	l.checked++
	l.keys = append(l.keys, key)
	return l.blocked, time.Minute, nil
}
func (l *mfaAttemptLimiter) RegisterFailure(_ context.Context, key string) (bool, time.Duration, error) {
	l.failures++
	l.keys = append(l.keys, key)
	return false, 0, nil
}
func (*mfaAttemptLimiter) Reset(context.Context, string) error { return nil }

func mfaManagementHandler() (*Handler, *mfaManagementDouble, *mfaAudit, *recordedEvents) {
	h := newUserHandlerForTest()
	m := &mfaManagementDouble{setupSecret: strings.Repeat("A", 16), setupURI: "otpauth://totp/AuthKit:jane%40example.com"}
	audit := &mfaAudit{}
	events := &recordedEvents{}
	h.MFA = m
	h.AuditWriter.Service = audit
	h.Events = events
	return h, m, audit, events
}

func mfaScope() *domainauth.Scope { return &domainauth.Scope{UserID: "user-1"} }

func mfaResponseData(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var response struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	return response.Data
}

type mfaSetupCase struct {
	name     string
	setupErr error
	status   int
}

func TestMFASetupReturnsSecretOnceAndConflictsWhenAlreadyEnabled(t *testing.T) {
	for _, tc := range []mfaSetupCase{
		{name: "setup", status: http.StatusOK},
		{name: "already enabled", setupErr: domainmfa.ErrMFAAlreadyEnabled, status: http.StatusConflict},
		{name: "private failure", setupErr: errors.New("private secret detail"), status: http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runMFASetupCase(t, tc)
		})
	}
}

func runMFASetupCase(t *testing.T, tc mfaSetupCase) {
	t.Helper()
	h, m, audit, events := mfaManagementHandler()
	m.setupErr = tc.setupErr
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/mfa/totp/setup", `{"password":"Passw0rd!x"}`, mfaScope())
	h.SetupMFA(ctx)
	if rec.Code != tc.status {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if tc.name == "setup" {
		assertMFASetupResponse(t, rec, m, audit, events)
	}
	assertMFASetupDoesNotLeakSecret(t, tc, rec, m)
	if len(audit.events) != 0 || len(events.kinds) != 0 {
		t.Fatal("failed setup emitted audit or event")
	}
}

func assertMFASetupResponse(t *testing.T, rec *httptest.ResponseRecorder, m *mfaManagementDouble, audit *mfaAudit, events *recordedEvents) {
	t.Helper()
	data := mfaResponseData(t, rec)
	if data["secret"] != m.setupSecret || data["otpauth_uri"] != m.setupURI || m.setupSecret == "" {
		t.Fatalf("setup response data=%v", data)
	}
	if len(audit.events) != 0 || len(events.kinds) != 0 {
		t.Fatal("setup emitted audit or event")
	}
}

func assertMFASetupDoesNotLeakSecret(t *testing.T, tc mfaSetupCase, rec *httptest.ResponseRecorder, m *mfaManagementDouble) {
	t.Helper()
	if strings.Contains(rec.Body.String(), "private secret detail") || (tc.name != "setup" && strings.Contains(rec.Body.String(), m.setupSecret)) {
		t.Fatal("secret or private error exposed")
	}
}

type mfaConfirmCase struct {
	name       string
	confirmErr error
	status     int
	locked     bool
}

func TestMFAConfirmMapsFailuresAndEmitsOnceOnSuccess(t *testing.T) {
	for _, tc := range []mfaConfirmCase{
		{name: "wrong code", confirmErr: domainmfa.ErrInvalidCode, status: http.StatusBadRequest},
		{name: "locked", confirmErr: &domainmfa.LockedError{RetryAfter: time.Now().Add(time.Minute)}, status: http.StatusTooManyRequests, locked: true},
		{name: "success", status: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runMFAConfirmCase(t, tc)
		})
	}
}

func runMFAConfirmCase(t *testing.T, tc mfaConfirmCase) {
	t.Helper()
	h, m, audit, events := mfaManagementHandler()
	m.confirmErr = tc.confirmErr
	m.confirm = []string{"BACKUP-ONE", "BACKUP-TWO"}
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/mfa/totp/confirm", `{"password":"Passw0rd!x","code":"123456"}`, mfaScope())
	h.ConfirmMFA(ctx)
	assertMFAConfirmResponse(t, tc, rec)
	if tc.name == "success" {
		assertMFAConfirmSuccess(t, rec, audit, events)
		return
	}
	if len(audit.events) != 0 || len(events.kinds) != 0 {
		t.Fatal("failed confirmation emitted audit or event")
	}
}

func assertMFAConfirmResponse(t *testing.T, tc mfaConfirmCase, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != tc.status || strings.Contains(rec.Body.String(), "123456") || strings.Contains(rec.Body.String(), "invalid MFA code") {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if tc.locked && rec.Header().Get("Retry-After") == "" {
		t.Fatal("locked response lacks Retry-After")
	}
}

func assertMFAConfirmSuccess(t *testing.T, rec *httptest.ResponseRecorder, audit *mfaAudit, events *recordedEvents) {
	t.Helper()
	codes, ok := mfaResponseData(t, rec)["backup_codes"].([]any)
	if !ok || len(codes) != 2 || len(audit.events) != 1 || audit.events[0].Message != "MFA enabled" || len(events.kinds) != 1 || events.kinds[0] != domainuser.MFAEnabled {
		t.Fatalf("codes=%v audit=%+v events=%+v", codes, audit.events, events.kinds)
	}
}

type mfaRevocationService struct {
	Service
	err   error
	calls int
}

func (s *mfaRevocationService) RevokeUserTokens(context.Context, string) error {
	s.calls++
	return s.err
}

func TestMFAConfirmReturnsBackupCodesWhenSessionRevocationFails(t *testing.T) {
	h, m, _, _ := mfaManagementHandler()
	m.confirm = []string{"BACKUP-ONE", "BACKUP-TWO"}
	revoker := &mfaRevocationService{Service: h.Service, err: errors.New("revocation unavailable")}
	h.Service = revoker
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/mfa/totp/confirm", `{"password":"Passw0rd!x","code":"123456"}`, mfaScope())

	h.ConfirmMFA(ctx)

	codes, ok := mfaResponseData(t, rec)["backup_codes"].([]any)
	if rec.Code != http.StatusOK || !ok || len(codes) != 2 || revoker.calls != 1 || strings.Contains(rec.Body.String(), "revocation unavailable") {
		t.Fatalf("status=%d codes=%v revocations=%d", rec.Code, codes, revoker.calls)
	}
}

type mfaEnrollmentPasswordCase struct {
	name        string
	operation   string
	provider    string
	password    string
	passwordErr error
	status      int
	calls       []string
	failures    int
}

func TestMFAEnrollmentPasswordPolicy(t *testing.T) {
	for _, tc := range []mfaEnrollmentPasswordCase{
		{name: "setup rejects wrong local password", operation: "setup", provider: "local", password: "wrong", passwordErr: domainuser.ErrPasswordIncorrect, status: http.StatusUnauthorized, calls: []string{"user", "password"}, failures: 1},
		{name: "confirm rejects wrong local password", operation: "confirm", provider: "", password: "wrong", passwordErr: domainuser.ErrPasswordIncorrect, status: http.StatusUnauthorized, calls: []string{"user", "password"}, failures: 1},
		{name: "setup rejects missing local password", operation: "setup", provider: "local", status: http.StatusBadRequest, calls: []string{"user"}},
		{name: "confirm rejects missing local password", operation: "confirm", provider: "local", status: http.StatusBadRequest, calls: []string{"user"}},
		{name: "setup exempts external provider", operation: "setup", provider: "google", status: http.StatusOK, calls: []string{"user", "setup:user-1:jane@example.com"}},
		{name: "confirm exempts external provider", operation: "confirm", provider: "work-id", status: http.StatusOK, calls: []string{"user", "confirm"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runMFAEnrollmentPasswordCase(t, tc)
		})
	}
}

func runMFAEnrollmentPasswordCase(t *testing.T, tc mfaEnrollmentPasswordCase) {
	t.Helper()
	h, m, _, _ := mfaManagementHandler()
	var calls []string
	m.trace = &calls
	base := h.Service.(*userServiceTestDouble)
	base.user.LoginProvider = tc.provider
	h.Service = &mfaPasswordService{userServiceTestDouble: base, trace: &calls, passwordErr: tc.passwordErr}
	limiter := &mfaAttemptLimiter{}
	h.LoginLimiter = limiter
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/mfa/totp/"+tc.operation, mfaEnrollmentPasswordBody(tc), mfaScope())
	if tc.operation == "setup" {
		h.SetupMFA(ctx)
	} else {
		h.ConfirmMFA(ctx)
	}
	assertMFAEnrollmentPasswordResult(t, tc, rec, calls, limiter, m.setupSecret)
}

func mfaEnrollmentPasswordBody(tc mfaEnrollmentPasswordCase) string {
	if tc.operation == "confirm" {
		return `{"password":"` + tc.password + `","code":"123456"}`
	}
	if tc.password == "" {
		return `{}`
	}
	return `{"password":"` + tc.password + `"}`
}

func assertMFAEnrollmentPasswordResult(t *testing.T, tc mfaEnrollmentPasswordCase, rec *httptest.ResponseRecorder, calls []string, limiter *mfaAttemptLimiter, secret string) {
	t.Helper()
	if rec.Code != tc.status || !reflect.DeepEqual(calls, tc.calls) {
		t.Fatalf("status=%d calls=%v body=%s", rec.Code, calls, rec.Body.String())
	}
	if tc.status != http.StatusOK && (strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Body.String(), "BACKUP-ONE")) {
		t.Fatal("failed password check exposed MFA material")
	}
	if limiter.failures != tc.failures {
		t.Fatalf("password failures=%d want=%d", limiter.failures, tc.failures)
	}
	for _, key := range limiter.keys {
		if key != "disable_mfa:user-1" {
			t.Fatalf("limiter key=%q, want shared MFA password key", key)
		}
	}
}

func TestMFAEnrollmentPasswordSharesDisableLockout(t *testing.T) {
	h, m, _, _ := mfaManagementHandler()
	var calls []string
	m.trace = &calls
	base := h.Service.(*userServiceTestDouble)
	base.user.LoginProvider = "local"
	h.Service = &mfaPasswordService{userServiceTestDouble: base, trace: &calls, passwordErr: domainuser.ErrPasswordIncorrect}
	limiter := &mfaAttemptLimiter{}
	h.LoginLimiter = limiter
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/mfa/totp/setup", `{"password":"wrong"}`, mfaScope())
	h.SetupMFA(ctx)
	if rec.Code != http.StatusUnauthorized || limiter.failures != 1 {
		t.Fatalf("first attempt status=%d failures=%d", rec.Code, limiter.failures)
	}
	limiter.blocked = true
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/mfa/totp/confirm", `{"password":"Passw0rd!x","code":"123456"}`, mfaScope())
	h.ConfirmMFA(ctx)
	if rec.Code != http.StatusTooManyRequests || len(limiter.keys) != 3 || limiter.keys[0] != "disable_mfa:user-1" || limiter.keys[1] != limiter.keys[0] || limiter.keys[2] != limiter.keys[0] {
		t.Fatalf("status=%d limiter keys=%v body=%s", rec.Code, limiter.keys, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "backup_codes") || strings.Contains(rec.Body.String(), m.setupSecret) {
		t.Fatal("locked enrollment returned MFA material")
	}
}

type mfaResetService struct {
	Service
	trace *[]string
	err   error
}

func (s *mfaResetService) RevokeUserTokens(context.Context, string) error {
	*s.trace = append(*s.trace, "revoke")
	return s.err
}

func TestResetMFAByAdminRevokesBeforeResetAndEmitsAfterSuccess(t *testing.T) {
	for _, tc := range []struct {
		name      string
		revokeErr error
		resetErr  error
		status    int
		calls     []string
	}{
		{name: "revocation fails", revokeErr: errors.New("unavailable"), status: http.StatusServiceUnavailable, calls: []string{"revoke"}},
		{name: "reset fails", resetErr: errors.New("unavailable"), status: http.StatusServiceUnavailable, calls: []string{"revoke", "reset"}},
		{name: "success", status: http.StatusOK, calls: []string{"revoke", "reset"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, m, audit, events := mfaManagementHandler()
			m.enabled = true
			m.resetErr = tc.resetErr
			var calls []string
			m.trace = &calls
			h.Service = &mfaResetService{Service: h.Service, trace: &calls, err: tc.revokeErr}
			ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/user/550e8400-e29b-41d4-a716-446655440000/mfa/reset", "", mfaScope())
			ctx.Params = gin.Params{{Key: "id", Value: "550e8400-e29b-41d4-a716-446655440000"}}

			h.ResetMFAByAdmin(ctx)

			if rec.Code != tc.status || !reflect.DeepEqual(calls, tc.calls) {
				t.Fatalf("status=%d calls=%v", rec.Code, calls)
			}
			if tc.name == "success" {
				if len(audit.events) != 1 || audit.events[0].Status != "success" || len(events.kinds) != 1 || events.kinds[0] != domainuser.MFAReset {
					t.Fatalf("audit=%+v events=%+v", audit.events, events.kinds)
				}
			} else if len(audit.events) != 0 || len(events.kinds) != 0 {
				t.Fatal("reset emitted audit or event before both operations succeeded")
			}
		})
	}
}

type mfaDisableCase struct {
	name        string
	passwordErr error
	verifyErr   error
	backup      bool
	blocked     bool
	status      int
	wantCalls   []string
}

func TestMFADisableChecksPasswordThenCodeBeforeDisabling(t *testing.T) {
	for _, tc := range []mfaDisableCase{
		{name: "blocked password", blocked: true, status: http.StatusTooManyRequests},
		{name: "wrong password", passwordErr: domainuser.ErrPasswordIncorrect, status: http.StatusUnauthorized, wantCalls: []string{"password"}},
		{name: "wrong code", verifyErr: domainmfa.ErrInvalidCode, status: http.StatusUnauthorized, wantCalls: []string{"password", "verify"}},
		{name: "locked code", verifyErr: &domainmfa.LockedError{RetryAfter: time.Now().Add(time.Minute)}, status: http.StatusTooManyRequests, wantCalls: []string{"password", "verify"}},
		{name: "wrong backup code", verifyErr: domainmfa.ErrInvalidCode, backup: true, status: http.StatusUnauthorized, wantCalls: []string{"password", "backup"}},
		{name: "success", status: http.StatusOK, wantCalls: []string{"password", "verify", "disable"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runMFADisableCase(t, tc)
		})
	}
}

func runMFADisableCase(t *testing.T, tc mfaDisableCase) {
	t.Helper()
	h, m, audit, events := mfaManagementHandler()
	var calls []string
	m.trace = &calls
	base := h.Service.(*userServiceTestDouble)
	h.Service = &mfaPasswordService{userServiceTestDouble: base, trace: &calls, passwordErr: tc.passwordErr}
	limiter := &mfaAttemptLimiter{blocked: tc.blocked}
	h.LoginLimiter = limiter
	sessions := &sessionServiceUserHandlerTestDouble{}
	h.SessionSvc = sessions
	m.verifyErr = tc.verifyErr
	if tc.backup {
		m.backupErr = tc.verifyErr
	}
	body := `{"password":"Passw0rd!x","code":"123456"}`
	if tc.backup {
		body = `{"password":"Passw0rd!x","backup_code":"BACKUP-ONE"}`
	}
	ctx, rec := newUserHandlerTestContext(t, http.MethodDelete, "/mfa/totp", body, mfaScope())
	h.DisableMFA(ctx)
	assertMFADisableResponse(t, tc, rec, calls, limiter)
	assertMFADisableOutcome(t, tc, audit, events, sessions)
}

func assertMFADisableResponse(t *testing.T, tc mfaDisableCase, rec *httptest.ResponseRecorder, calls []string, limiter *mfaAttemptLimiter) {
	t.Helper()
	if rec.Code != tc.status || strings.Contains(rec.Body.String(), "Passw0rd!x") || strings.Contains(rec.Body.String(), "123456") || strings.Contains(rec.Body.String(), "BACKUP-ONE") {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !reflect.DeepEqual(calls, tc.wantCalls) {
		t.Fatalf("calls=%v want=%v", calls, tc.wantCalls)
	}
	if tc.status == http.StatusTooManyRequests && rec.Header().Get("Retry-After") == "" {
		t.Fatal("locked response lacks Retry-After")
	}
	if tc.name == "wrong password" && limiter.failures != 1 {
		t.Fatalf("password failure count=%d, want 1", limiter.failures)
	}
}

func assertMFADisableOutcome(t *testing.T, tc mfaDisableCase, audit *mfaAudit, events *recordedEvents, sessions *sessionServiceUserHandlerTestDouble) {
	t.Helper()
	if tc.name == "success" {
		if len(audit.events) != 1 || audit.events[0].Message != "MFA disabled" || len(events.kinds) != 1 || events.kinds[0] != domainuser.MFADisabled {
			t.Fatalf("audit=%+v events=%+v", audit.events, events.kinds)
		}
		if sessions.destroyedID != "" || sessions.destroyedUserID != "" {
			t.Fatal("MFA disable destroyed a session")
		}
		return
	}
	if len(audit.events) != 0 || len(events.kinds) != 0 {
		t.Fatal("failed disable emitted audit or event")
	}
}

type mfaRegenerateCase struct {
	name      string
	body      string
	verifyErr error
	status    int
}

func TestMFARegenerateBackupCodesRequiresTOTPAndAuditsSuccess(t *testing.T) {
	for _, tc := range []mfaRegenerateCase{
		{name: "wrong code", body: `{"code":"123456"}`, verifyErr: domainmfa.ErrInvalidCode, status: http.StatusUnauthorized},
		{name: "locked code", body: `{"code":"123456"}`, verifyErr: &domainmfa.LockedError{RetryAfter: time.Now().Add(time.Minute)}, status: http.StatusTooManyRequests},
		{name: "backup rejected", body: `{"backup_code":"BACKUP-ONE"}`, status: http.StatusBadRequest},
		{name: "success", body: `{"code":"123456"}`, status: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runMFARegenerateCase(t, tc)
		})
	}
}

func runMFARegenerateCase(t *testing.T, tc mfaRegenerateCase) {
	t.Helper()
	h, m, audit, events := mfaManagementHandler()
	m.verifyErr = tc.verifyErr
	m.regen = []string{"BACKUP-ONE", "BACKUP-TWO"}
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/mfa/backup-codes/regenerate", tc.body, mfaScope())
	h.RegenerateMFABackupCodes(ctx)
	if rec.Code != tc.status || (tc.name != "success" && (strings.Contains(rec.Body.String(), "123456") || strings.Contains(rec.Body.String(), "BACKUP-ONE"))) {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertMFARegenerateOutcome(t, tc, rec, audit, events)
	if tc.name == "locked code" && rec.Header().Get("Retry-After") == "" {
		t.Fatal("locked response lacks Retry-After")
	}
}

func assertMFARegenerateOutcome(t *testing.T, tc mfaRegenerateCase, rec *httptest.ResponseRecorder, audit *mfaAudit, events *recordedEvents) {
	t.Helper()
	if tc.name == "success" {
		codes, ok := mfaResponseData(t, rec)["backup_codes"].([]any)
		if !ok || len(codes) != 2 || len(audit.events) != 1 || audit.events[0].Message != "MFA backup codes regenerated" || len(events.kinds) != 0 {
			t.Fatalf("codes=%v audit=%+v events=%+v", codes, audit.events, events.kinds)
		}
		return
	}
	if len(audit.events) != 0 || len(events.kinds) != 0 {
		t.Fatal("failed regeneration emitted audit or event")
	}
}

func TestMFAStatusReturnsOnlyEnabled(t *testing.T) {
	h, m, _, _ := mfaManagementHandler()
	m.enabled = true
	ctx, rec := newUserHandlerTestContext(t, http.MethodGet, "/mfa", "", mfaScope())
	h.MFAStatus(ctx)
	data := mfaResponseData(t, rec)
	if rec.Code != http.StatusOK || data["enabled"] != true || len(data) != 1 {
		t.Fatalf("status=%d data=%v", rec.Code, data)
	}
}
