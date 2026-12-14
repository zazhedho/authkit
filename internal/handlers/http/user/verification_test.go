package user

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/zazhedho/logus"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

type verificationTestService struct {
	err  error
	sent int
}

func TestVerificationResponsesDoNotRevealEmail(t *testing.T) {
	u := &verificationTestUser{userServiceTestDouble: userServiceTestDouble{user: domainuser.Users{ID: "1", Email: "jane@example.test"}}}
	v := &verificationTestService{err: errors.New("invalid")}
	h := New(u, nil, nil, nil, Options{AppConfigService: &appConfigServiceUserTestDouble{enabled: true}, VerificationService: v})
	for _, path := range []string{"/send", "/verify"} {
		call := func(email string) *httptest.ResponseRecorder {
			ctx, rec := newUserHandlerTestContext(t, http.MethodPost, path, `{"email":"`+email+`","code":"bad"}`, nil)
			ctx.Set(logus.CtxKeyRequestID, uuid.MustParse("00000000-0000-4000-8000-000000000001"))
			if path == "/send" {
				h.SendEmailVerification(ctx)
			} else {
				h.VerifyEmail(ctx)
			}
			return rec
		}
		known, unknown := call("jane@example.test"), call("missing@example.test")
		if known.Code != unknown.Code || known.Body.String() != unknown.Body.String() {
			t.Fatalf("%s: known=%d %s unknown=%d %s", path, known.Code, known.Body, unknown.Code, unknown.Body)
		}
	}
}

func (s *verificationTestService) Send(context.Context, string) error { s.sent++; return s.err }
func (s *verificationTestService) Verify(context.Context, string, string, string) (string, error) {
	return "jane@example.test", s.err
}

type verificationTestUser struct {
	userServiceTestDouble
	marked string
}

func (s *verificationTestUser) MarkEmailVerified(_ context.Context, email string) error {
	s.marked = email
	return nil
}

func TestVerificationHandlers(t *testing.T) {
	gin.SetMode(gin.TestMode)
	u := &verificationTestUser{userServiceTestDouble: userServiceTestDouble{user: domainuser.Users{ID: "1", Email: "jane@example.test"}}}
	v := &verificationTestService{}
	h := New(u, nil, nil, nil, Options{AppConfigService: &appConfigServiceUserTestDouble{enabled: true}, VerificationService: v})
	r := gin.New()
	r.POST("/send", h.SendEmailVerification)
	r.POST("/verify", h.VerifyEmail)
	call := func(path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(rec, req)
		return rec
	}
	if got := call("/send", `{"email":"jane@example.test"}`); got.Code != 200 {
		t.Fatalf("send: %d", got.Code)
	}
	if got := call("/send", `{"email":"missing@example.test"}`); got.Code != 200 {
		t.Fatalf("unknown send: %d", got.Code)
	}
	if v.sent != 1 {
		t.Fatalf("sends = %d", v.sent)
	}
	if got := call("/verify", `{"email":"jane@example.test","code":"123456"}`); got.Code != 200 || u.marked != "jane@example.test" {
		t.Fatalf("verify: %d, marked %q", got.Code, u.marked)
	}
	v.err = errors.New("private credential details")
	if got := call("/verify", `{"token":"secret"}`); got.Code != 400 || strings.Contains(got.Body.String(), "secret") || strings.Contains(got.Body.String(), "private") {
		t.Fatalf("invalid verify: %d %s", got.Code, got.Body.String())
	}
}
