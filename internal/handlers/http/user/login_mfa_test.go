package user

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	domainaudit "github.com/zazhedho/authkit/internal/domain/audit"
	domainmfa "github.com/zazhedho/authkit/internal/domain/mfa"
	domainsession "github.com/zazhedho/authkit/internal/domain/session"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
)

type mfaAudit struct {
	failingAudit
	events []domainaudit.AuditEvent
}

func (a *mfaAudit) Store(_ context.Context, event domainaudit.AuditEvent) error {
	a.events = append(a.events, event)
	return nil
}

type loginMFADouble struct {
	enabled   bool
	issued    int
	lookupErr error
	issueErr  error
	amr       []string
	authTime  time.Time
}

type loginMFAFailureCase struct {
	name                string
	enabled             bool
	lookupErr, issueErr error
	want                int
}

func TestLoginMFAFailuresCloseAndNonMFAProceeds(t *testing.T) {
	for _, tc := range []loginMFAFailureCase{
		{"lookup failure", false, errors.New("private lookup detail"), nil, http.StatusInternalServerError},
		{"issue failure", true, nil, errors.New("private issue detail"), http.StatusInternalServerError},
		{"not enabled", false, nil, nil, http.StatusOK},
	} {
		for _, google := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: " password", true: " google"}[google], func(t *testing.T) {
				runLoginMFAFailureCase(t, tc, google)
			})
		}
	}
}

func runLoginMFAFailureCase(t *testing.T, tc loginMFAFailureCase, google bool) {
	t.Helper()
	h := newUserHandlerForTest()
	svc := &mfaLoginService{userServiceTestDouble: h.Service.(*userServiceTestDouble)}
	h.Service = svc
	h.MFA = &loginMFADouble{enabled: tc.enabled, lookupErr: tc.lookupErr, issueErr: tc.issueErr}
	tokens := &countedLoginTokens{TokenIssuer: h.Tokens}
	h.Tokens = tokens
	sessions := &sessionServiceUserHandlerTestDouble{}
	h.SessionSvc = sessions
	body := `{"identifier":"jane@example.com","password":"secret123"}`
	if google {
		body = `{"id_token":"dummy","nonce":"n-1"}`
	}
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/login", body, nil)
	if google {
		h.GoogleLogin(ctx)
	} else {
		h.Login(ctx)
	}
	if rec.Code != tc.want || strings.Contains(rec.Body.String(), "private") {
		t.Fatalf("status=%d want=%d", rec.Code, tc.want)
	}
	if tc.want != http.StatusOK && (svc.generated != 0 || tokens.generated != 0 || sessions.createdAccess != "" || sessions.createdRefresh != "" || len(rec.Header().Values("Set-Cookie")) != 0) {
		t.Fatal("tokens, session or cookie created")
	}
}

func (m *loginMFADouble) Enabled(context.Context, string) (bool, error) {
	return m.enabled, m.lookupErr
}
func (*loginMFADouble) Setup(context.Context, string, string) (string, string, error) {
	return "", "", nil
}
func (*loginMFADouble) Confirm(context.Context, string, string) ([]string, error) { return nil, nil }
func (*loginMFADouble) RegenerateBackupCodes(context.Context, string) ([]string, error) {
	return nil, nil
}
func (*loginMFADouble) Disable(context.Context, string) error { return nil }
func (m *loginMFADouble) IssueChallenge(_ context.Context, _ string, amr []string, at time.Time) (string, error) {
	m.issued++
	m.amr, m.authTime = amr, at
	return "challenge", m.issueErr
}

type mfaLoginService struct {
	*userServiceTestDouble
	generated int
}

type countedLoginTokens struct {
	TokenIssuer
	generated int
}

func (t *countedLoginTokens) Generate(id, name, role string, after time.Time) (string, error) {
	t.generated++
	return t.TokenIssuer.Generate(id, name, role, after)
}
func (t *countedLoginTokens) GenerateFromRefresh(id, name, role string, after time.Time, claims map[string]any, refresh bool) (string, error) {
	t.generated++
	return t.TokenIssuer.GenerateFromRefresh(id, name, role, after, claims, refresh)
}

func (s *mfaLoginService) LoginUser(ctx context.Context, req dtouser.Login, metadata dtouser.LoginMetadata) (string, error) {
	if s.loginErr != nil {
		return "", s.loginErr
	}
	if metadata.AfterFirstFactor != nil {
		if err := metadata.AfterFirstFactor(s.user, time.Now()); err != nil {
			return "", err
		}
	}
	s.generated++
	return s.userServiceTestDouble.LoginUser(ctx, req, metadata)
}

func TestPasswordLoginRequiresMFA(t *testing.T) {
	for _, identifier := range []string{"jane@example.com", "628123456789"} {
		t.Run(identifier, func(t *testing.T) {
			h := newUserHandlerForTest()
			svc := &mfaLoginService{userServiceTestDouble: h.Service.(*userServiceTestDouble)}
			h.Service = svc
			m := &loginMFADouble{enabled: true}
			h.MFA = m
			audit := &mfaAudit{}
			h.AuditWriter.Service = audit
			sessions := &sessionServiceUserHandlerTestDouble{}
			h.SessionSvc = sessions
			events := &recordedEvents{}
			h.Events = events
			ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/login", `{"identifier":"`+identifier+`","password":"secret123"}`, nil)
			h.Login(ctx)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "mfa_required") || !strings.Contains(rec.Body.String(), "challenge") {
				t.Fatalf("status=%d, want MFA challenge", rec.Code)
			}
			if svc.generated != 0 || sessions.createdAccess != "" || sessions.createdRefresh != "" || len(events.kinds) != 0 || !reflect.DeepEqual(m.amr, []string{"pwd"}) || m.authTime.IsZero() || len(rec.Header().Values("Set-Cookie")) != 0 || len(audit.events) != 1 || audit.events[0].Message != "MFA required" || strings.Contains(audit.events[0].ErrorMessage, "challenge") {
				t.Fatalf("unexpected login side effects or challenge claims")
			}
		})
	}
}

func TestOIDCLoginRequiresMFA(t *testing.T) {
	h := newUserHandlerForTest()
	m := &loginMFADouble{enabled: true}
	h.MFA = m
	audit := &mfaAudit{}
	h.AuditWriter.Service = audit
	issuedAt := time.Now().Add(-time.Minute).Truncate(time.Second)
	h.Service.(*userServiceTestDouble).oidcAuthTime = issuedAt
	tokens := &countedLoginTokens{TokenIssuer: h.Tokens}
	h.Tokens = tokens
	sessions := &sessionServiceUserHandlerTestDouble{}
	h.SessionSvc = sessions
	events := &recordedEvents{}
	h.Events = events
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/oidc/work-id/login", `{"id_token":"dummy","nonce":"n-1"}`, nil)
	ctx.Params = gin.Params{{Key: "provider", Value: "work-id"}}
	h.OIDCLogin(ctx)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "mfa_required") || !strings.Contains(rec.Body.String(), "challenge") {
		t.Fatalf("status=%d, want MFA challenge", rec.Code)
	}
	if sessions.createdAccess != "" || sessions.createdRefresh != "" || len(events.kinds) != 0 || m.issued != 1 || tokens.generated != 0 || len(m.amr) != 0 || !m.authTime.Equal(issuedAt) || len(rec.Header().Values("Set-Cookie")) != 0 || len(audit.events) != 1 || audit.events[0].Message != "MFA required" {
		t.Fatalf("session or login event created: %+v events=%v challenges=%d", sessions, events.kinds, m.issued)
	}
}

func TestLoginMFAHandlerExists(t *testing.T) {
	if !reflect.ValueOf(newUserHandlerForTest()).MethodByName("LoginMFA").IsValid() {
		t.Fatal("MFA login handler missing")
	}
}

type mfaCompletionDouble struct {
	loginMFADouble
	challenge                         domainmfa.Challenge
	redeemErr, verifyErr, completeErr error
	calls                             []string
}

func (m *mfaCompletionDouble) RedeemChallenge(_ context.Context, _ string) (domainmfa.Challenge, error) {
	m.calls = append(m.calls, "redeem")
	return m.challenge, m.redeemErr
}
func (m *mfaCompletionDouble) Verify(_ context.Context, _, _ string) error {
	m.calls = append(m.calls, "verify")
	return m.verifyErr
}
func (m *mfaCompletionDouble) VerifyBackup(_ context.Context, _, _ string) error {
	m.calls = append(m.calls, "backup")
	return m.verifyErr
}
func (m *mfaCompletionDouble) CompleteChallenge(_ context.Context, _ domainmfa.Challenge) error {
	m.calls = append(m.calls, "complete")
	return m.completeErr
}

type mfaSessionDouble struct {
	sessionServiceUserHandlerTestDouble
}

func (s *mfaSessionDouble) CreateSession(ctx context.Context, u *domainuser.Users, access, refresh string, meta domainsession.RequestMeta, aal int) (*domainsession.Session, error) {
	s.aal = aal
	return s.sessionServiceUserHandlerTestDouble.CreateSession(ctx, u, access, refresh, meta, aal)
}

type mfaUserDouble struct {
	*userServiceTestDouble
	calls int
	trace *[]string
}

func (s *mfaUserDouble) GetUserByID(ctx context.Context, id string) (domainuser.Users, error) {
	s.calls++
	if s.trace != nil {
		*s.trace = append(*s.trace, "lookup")
	}
	return s.userServiceTestDouble.GetUserByID(ctx, id)
}

type loginMFACompletionCase struct {
	name, body                        string
	redeemErr, verifyErr, completeErr error
	status                            int
	calls                             []string
	method                            string
}

type loginMFACompletionState struct {
	m        *mfaCompletionDouble
	users    *mfaUserDouble
	sessions *mfaSessionDouble
	events   *recordedEvents
	tokens   *countedLoginTokens
	audit    *mfaAudit
}

func TestLoginMFACompletion(t *testing.T) {
	for _, tc := range []loginMFACompletionCase{
		{"invalid challenge", `{"mfa_token":"challenge","code":"123456"}`, errors.New("private"), nil, nil, 401, []string{"redeem"}, ""},
		{"wrong code", `{"mfa_token":"challenge","code":"123456"}`, nil, domainmfa.ErrInvalidCode, nil, 401, []string{"redeem", "lookup", "verify"}, ""},
		{"locked", `{"mfa_token":"challenge","code":"123456"}`, nil, &domainmfa.LockedError{RetryAfter: time.Now().Add(time.Minute)}, nil, 429, []string{"redeem", "lookup", "verify"}, ""},
		{"operation failure", `{"mfa_token":"challenge","code":"123456"}`, nil, domainmfa.ErrOperation, nil, 401, []string{"redeem", "lookup", "verify"}, ""},
		{"completion failure", `{"mfa_token":"challenge","code":"123456"}`, nil, nil, domainmfa.ErrOperation, 401, []string{"redeem", "lookup", "verify", "complete"}, ""},
		{"both", `{"mfa_token":"challenge","code":"123456","backup_code":"backup"}`, nil, nil, nil, 400, nil, ""},
		{"neither", `{"mfa_token":"challenge"}`, nil, nil, nil, 400, nil, ""},
		{"totp", `{"mfa_token":"challenge","code":"123456"}`, nil, nil, nil, 200, []string{"redeem", "lookup", "verify", "complete"}, "otp"},
		{"backup", `{"mfa_token":"challenge","backup_code":"backup"}`, nil, nil, nil, 200, []string{"redeem", "lookup", "backup", "complete"}, "backup_code"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runLoginMFACompletionCase(t, tc)
		})
	}
}

func runLoginMFACompletionCase(t *testing.T, tc loginMFACompletionCase) {
	t.Helper()
	h := newUserHandlerForTest()
	state := loginMFACompletionState{
		m:        &mfaCompletionDouble{challenge: domainmfa.Challenge{UserID: "user-1", AMR: []string{"pwd"}}, redeemErr: tc.redeemErr, verifyErr: tc.verifyErr, completeErr: tc.completeErr},
		sessions: &mfaSessionDouble{},
		events:   &recordedEvents{},
		tokens:   &countedLoginTokens{TokenIssuer: h.Tokens},
		audit:    &mfaAudit{},
	}
	h.MFA = state.m
	state.users = &mfaUserDouble{userServiceTestDouble: h.Service.(*userServiceTestDouble), trace: &state.m.calls}
	h.Service = state.users
	h.SessionSvc = state.sessions
	h.Events = state.events
	h.Tokens = state.tokens
	h.AuditWriter.Service = state.audit
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/login/mfa", tc.body, nil)
	invokeLoginMFA(t, h, ctx)
	assertLoginMFACompletionResponse(t, tc, state, rec)
	if tc.status != http.StatusOK {
		assertLoginMFACompletionFailure(t, state)
		return
	}
	assertLoginMFACompletionSuccess(t, tc, state)
}

func invokeLoginMFA(t *testing.T, h *Handler, ctx *gin.Context) {
	t.Helper()
	method := reflect.ValueOf(h).MethodByName("LoginMFA")
	if !method.IsValid() {
		t.Fatal("MFA login handler missing")
	}
	method.Call([]reflect.Value{reflect.ValueOf(ctx)})
}

func assertLoginMFACompletionResponse(t *testing.T, tc loginMFACompletionCase, state loginMFACompletionState, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != tc.status {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !reflect.DeepEqual(state.m.calls, tc.calls) {
		t.Fatalf("calls=%v want=%v", state.m.calls, tc.calls)
	}
	if tc.name == "invalid challenge" && state.users.calls != 0 {
		t.Fatal("user lookup after invalid challenge")
	}
	if strings.Contains(rec.Body.String(), "private") || strings.Contains(rec.Body.String(), "123456") || strings.Contains(rec.Body.String(), "challenge") {
		t.Fatal("secret exposed")
	}
	if tc.status == http.StatusTooManyRequests && rec.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
}

func assertLoginMFACompletionFailure(t *testing.T, state loginMFACompletionState) {
	t.Helper()
	if state.tokens.generated != 0 || state.sessions.createdAccess != "" || len(state.events.kinds) != 0 {
		t.Fatal("failure created token, session or event")
	}
}

func assertLoginMFACompletionSuccess(t *testing.T, tc loginMFACompletionCase, state loginMFACompletionState) {
	t.Helper()
	if state.sessions.aal != 2 || state.sessions.createdRefresh == "" || len(state.events.kinds) != 1 || state.events.kinds[0] != domainuser.Login || len(state.audit.events) != 1 || state.audit.events[0].Message != "MFA login" {
		t.Fatal("incorrect session, event or audit")
	}
	claims, err := state.tokens.Claims(state.sessions.createdAccess)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(claims["amr"], []any{"pwd", "mfa", tc.method}) {
		t.Fatalf("amr=%v", claims["amr"])
	}
}

func (m *loginMFADouble) RedeemChallenge(context.Context, string) (domainmfa.Challenge, error) {
	return domainmfa.Challenge{}, nil
}
func (m *loginMFADouble) CompleteChallenge(context.Context, domainmfa.Challenge) error { return nil }
func (m *loginMFADouble) Verify(context.Context, string, string) error                 { return nil }
func (m *loginMFADouble) VerifyBackup(context.Context, string, string) error           { return nil }

func TestLoginMFAWrongCodeCanRetryChallenge(t *testing.T) {
	h := newUserHandlerForTest()
	m := &mfaCompletionDouble{challenge: domainmfa.Challenge{UserID: "user-1", AMR: []string{"pwd"}}, verifyErr: domainmfa.ErrInvalidCode}
	h.MFA = m
	for i := 0; i < 2; i++ {
		if i == 1 {
			m.verifyErr = nil
		}
		ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/login/mfa", `{"mfa_token":"challenge","code":"123456"}`, nil)
		h.LoginMFA(ctx)
		if (i == 0 && rec.Code != 401) || (i == 1 && rec.Code != 200) {
			t.Fatalf("attempt %d status %d", i, rec.Code)
		}
	}
	if !reflect.DeepEqual(m.calls, []string{"redeem", "verify", "redeem", "verify", "complete"}) {
		t.Fatalf("calls: %v", m.calls)
	}
}

func TestLoginMFARejectsUnavailableUser(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		h := newUserHandlerForTest()
		svc := h.Service.(*userServiceTestDouble)
		if deleted {
			svc.user.DeletedAt.Valid = true
		} else {
			svc.err = errors.New("missing")
		}
		m := &mfaCompletionDouble{challenge: domainmfa.Challenge{UserID: "user-1"}}
		h.MFA = m
		events := &recordedEvents{}
		h.Events = events
		tokens := &countedLoginTokens{TokenIssuer: h.Tokens}
		h.Tokens = tokens
		ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/login/mfa", `{"mfa_token":"challenge","code":"123456"}`, nil)
		h.LoginMFA(ctx)
		if rec.Code != 401 || !reflect.DeepEqual(m.calls, []string{"redeem"}) || tokens.generated != 0 || len(events.kinds) != 0 {
			t.Fatalf("status %d, calls %v", rec.Code, m.calls)
		}
	}
}

func TestLoginSessionAALDefaults(t *testing.T) {
	for _, kind := range []string{"password", "google", "reissue"} {
		t.Run(kind, func(t *testing.T) {
			h := newUserHandlerForTest()
			sessions := &mfaSessionDouble{}
			h.SessionSvc = sessions
			ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/", `{"identifier":"jane@example.com","password":"secret123","id_token":"dummy","nonce":"n-1"}`, nil)
			switch kind {
			case "password":
				h.Login(ctx)
			case "google":
				h.GoogleLogin(ctx)
			case "reissue":
				user := h.Service.(*userServiceTestDouble).user
				if _, _, err := h.reissueSession(ctx, ctx.Request.Context(), &user, time.Now(), "test"); err != nil {
					t.Fatal(err)
				}
			}
			if rec.Code != 200 || sessions.aal != 1 || sessions.createdAccess == "" {
				t.Fatalf("status=%d aal=%d", rec.Code, sessions.aal)
			}
		})
	}
}

func (s *mfaSessionDouble) GetSessionByToken(context.Context, string) (*domainsession.Session, error) {
	return nil, domainsession.ErrNotFound
}
