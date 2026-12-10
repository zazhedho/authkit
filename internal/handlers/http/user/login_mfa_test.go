package user

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	domainaudit "github.com/zazhedho/authkit/internal/domain/audit"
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

func TestLoginMFAFailuresCloseAndNonMFAProceeds(t *testing.T) {
	for _, tc := range []struct {
		name                string
		enabled             bool
		lookupErr, issueErr error
		want                int
	}{
		{"lookup failure", false, errors.New("private lookup detail"), nil, http.StatusInternalServerError},
		{"issue failure", true, nil, errors.New("private issue detail"), http.StatusInternalServerError},
		{"not enabled", false, nil, nil, http.StatusOK},
	} {
		for _, google := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: " password", true: " google"}[google], func(t *testing.T) {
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
					body = `{"id_token":"dummy"}`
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
			})
		}
	}
}

func (m *loginMFADouble) Enabled(context.Context, string) (bool, error) {
	return m.enabled, m.lookupErr
}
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

func TestGoogleLoginRequiresMFA(t *testing.T) {
	h := newUserHandlerForTest()
	m := &loginMFADouble{enabled: true}
	h.MFA = m
	audit := &mfaAudit{}
	h.AuditWriter.Service = audit
	issuedAt := time.Now().Add(-time.Minute).Truncate(time.Second)
	h.Service.(*userServiceTestDouble).googleAuthTime = issuedAt
	tokens := &countedLoginTokens{TokenIssuer: h.Tokens}
	h.Tokens = tokens
	sessions := &sessionServiceUserHandlerTestDouble{}
	h.SessionSvc = sessions
	events := &recordedEvents{}
	h.Events = events
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/google/login", `{"id_token":"dummy"}`, nil)
	h.GoogleLogin(ctx)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "mfa_required") || !strings.Contains(rec.Body.String(), "challenge") {
		t.Fatalf("status=%d, want MFA challenge", rec.Code)
	}
	if sessions.createdAccess != "" || sessions.createdRefresh != "" || len(events.kinds) != 0 || m.issued != 1 || tokens.generated != 0 || len(m.amr) != 0 || !m.authTime.Equal(issuedAt) || len(rec.Header().Values("Set-Cookie")) != 0 || len(audit.events) != 1 || audit.events[0].Message != "MFA required" {
		t.Fatalf("session or login event created: %+v events=%v challenges=%d", sessions, events.kinds, m.issued)
	}
}
