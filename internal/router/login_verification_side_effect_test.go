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

	domainaudit "github.com/zazhedho/authkit/internal/domain/audit"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	httpuser "github.com/zazhedho/authkit/internal/handlers/http/user"
	"github.com/zazhedho/authkit/internal/infrastructure/oidc"
	"github.com/zazhedho/authkit/internal/infrastructure/token"
	repositorysession "github.com/zazhedho/authkit/internal/repositories/session"
	servicesession "github.com/zazhedho/authkit/internal/services/session"
	serviceuser "github.com/zazhedho/authkit/internal/services/user"
	"github.com/zazhedho/authkit/internal/testutil"
)

type countedTokens struct {
	*token.Tokens
	generated int
}

func (c *countedTokens) Generate(id, name, role string, after time.Time) (string, error) {
	c.generated++
	return c.Tokens.Generate(id, name, role, after)
}
func (c *countedTokens) GenerateRefresh(id, name, role string, after time.Time) (string, error) {
	c.generated++
	return c.Tokens.GenerateRefresh(id, name, role, after)
}

type loginAudit struct {
	discardAudit
	events []domainaudit.AuditEvent
}

func (a *loginAudit) Store(_ context.Context, event domainaudit.AuditEvent) error {
	a.events = append(a.events, event)
	return nil
}

type verificationEnabled struct{}

func (verificationEnabled) IsEnabled(context.Context, string, bool) (bool, error) { return true, nil }

func TestUnverifiedLoginCreatesNoTokenOrSession(t *testing.T) {
	manager, err := token.New(token.Config{Key: testJWTKey, AppName: "e2e", AccessTTL: time.Minute, RefreshTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	tokens := &countedTokens{Tokens: manager}
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := &memUsers{byID: map[string]domainuser.Users{"u": {ID: "u", Email: "jane@example.com", Password: testutil.MustHash(t, "Passw0rd!x"), Role: domainuser.RoleViewer}}, clock: time.Now}
	sessions := servicesession.NewService(repositorysession.NewRepository(client), time.Hour)
	svc := serviceuser.NewService(users, &memBlacklist{seen: map[string]bool{}}, noRoles{}, noPermissions{}, serviceuser.Options{Tokens: tokens})
	audit := &loginAudit{}
	h := httpuser.New(&oidcLoginAdapter{Service: svc, verifiers: map[string]*oidc.Verifier{}}, sessions, nil, audit, httpuser.Options{Tokens: tokens, AppConfigService: verificationEnabled{}, Settings: httpuser.Settings{RequireVerifiedEmail: true}})
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/login", h.Login)
	for _, tc := range []struct {
		password string
		status   int
	}{{"wrong", http.StatusBadRequest}, {"Passw0rd!x", http.StatusForbidden}} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"identifier":"jane@example.com","password":"`+tc.password+`"}`))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		for _, event := range audit.events {
			if event.Status == domainaudit.StatusSuccess {
				t.Fatalf("unexpected success audit: %+v", event)
			}
		}
		if tokens.generated != 0 || len(mr.Keys()) != 0 {
			t.Fatalf("generated=%d redis keys=%v", tokens.generated, mr.Keys())
		}
	}
}
