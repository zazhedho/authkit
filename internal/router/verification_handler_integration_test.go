package router

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	httpuser "github.com/zazhedho/authkit/internal/handlers/http/user"
	repositoryreset "github.com/zazhedho/authkit/internal/repositories/reset"
	servicereset "github.com/zazhedho/authkit/internal/services/reset"
)

type verificationRouterUser struct {
	httpuser.Service
	marked string
}

func (u *verificationRouterUser) GetUserByEmail(context.Context, string) (domainuser.Users, error) {
	return domainuser.Users{ID: "1", Email: "jane@example.test"}, nil
}
func (u *verificationRouterUser) MarkEmailVerified(_ context.Context, email string) error {
	u.marked = email
	return nil
}
func verificationRouterContext(t *testing.T, method, path, body string, _ any) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(method, path, strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")
	return ctx, rec
}

type verificationLinkMailer struct{ token string }

func (m *verificationLinkMailer) SendPasswordReset(context.Context, string, string, string, string, time.Duration) error {
	return nil
}
func (m *verificationLinkMailer) SendVerifyEmailLink(_ context.Context, _, token, _, _ string, _ time.Duration) error {
	m.token = token
	return nil
}

type verificationLinkService struct{ service *servicereset.Service }

func (s verificationLinkService) Send(ctx context.Context, email string) error {
	return s.service.SendVerifyEmailLink(ctx, email)
}
func (s verificationLinkService) Verify(ctx context.Context, _, _, token string) (string, error) {
	return s.service.VerifyEmailLink(ctx, token)
}

func TestVerificationHandlerLinkSingleUse(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	mailer := &verificationLinkMailer{}
	svc := servicereset.NewService(repositoryreset.NewRepository(client), mailer, servicereset.Config{TTL: time.Minute, Cooldown: time.Second, Secret: strings.Repeat("s", 32)})
	u := &verificationRouterUser{}
	h := httpuser.New(u, nil, nil, nil, httpuser.Options{AppConfigService: verificationEnabled{}, VerificationService: verificationLinkService{svc}})
	ctx, rec := verificationRouterContext(t, http.MethodPost, "/send", `{"email":"jane@example.test"}`, nil)
	h.SendEmailVerification(ctx)
	if rec.Code != http.StatusOK || mailer.token == "" {
		t.Fatal("verification was not sent")
	}
	for i, want := range []int{http.StatusOK, http.StatusBadRequest} {
		ctx, rec = verificationRouterContext(t, http.MethodPost, "/verify", `{"token":"`+mailer.token+`"}`, nil)
		h.VerifyEmail(ctx)
		if rec.Code != want {
			t.Fatalf("attempt %d: status %d, want %d", i, rec.Code, want)
		}
	}
	if u.marked != "jane@example.test" {
		t.Fatal("email was not marked verified")
	}
}
