package router

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/zazhedho/authkit/internal/config"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	serviceuser "github.com/zazhedho/authkit/internal/services/user"
	"github.com/zazhedho/authkit/internal/testutil"
)

type emailChangeMailer struct {
	recordingMailer
	addresses []string
}

func (m *emailChangeMailer) SendVerifyEmail(_ context.Context, to, _, _ string, _ time.Duration) error {
	m.addresses = append(m.addresses, to)
	return nil
}

func (m *emailChangeMailer) SendVerifyEmailLink(_ context.Context, to, _, _, _ string, _ time.Duration) error {
	m.addresses = append(m.addresses, to)
	return nil
}

func TestWiredEmailChangeSendsVerification(t *testing.T) {
	for _, tc := range []struct {
		method  string
		enabled bool
	}{{"code", true}, {"link", true}, {"code", false}, {"link", false}} {
		t.Run(tc.method+map[bool]string{true: "_enabled", false: "_disabled"}[tc.enabled], func(t *testing.T) {
			testWiredEmailChange(t, tc.method, tc.enabled)
		})
	}
}

func testWiredEmailChange(t *testing.T, method string, enabled bool) {
	t.Helper()
	_, client := newMiniRedis(t)
	mailer := &emailChangeMailer{}
	kit, drv := newCore(t, func(c *config.Config) {
		wiringConfig(mailer)(c)
		c.Redis = client
		c.Verification.Method = method
		c.Verification.URL = "https://example.test/verify?token={token}"
	})
	if enabled {
		drv.SetConfig("auth.email_verification_enabled", "true")
	}
	drv.AddUser(testutil.User{ID: "u1", Role: "viewer"})
	users := &memUsers{byID: map[string]domainuser.Users{"u1": {
		ID: "u1", Email: "old@example.test", Role: "viewer", Password: testutil.MustHash(t, "Passw0rd!x"), EmailVerifiedAt: new(time.Now()),
	}}, clock: time.Now}
	kit.Users.(*serviceuser.Service).UserRepo = users
	rec, _ := doJSON(mountedEngine(t, kit), http.MethodPut, "/api/user", tokenFor(t, kit, "u1", "viewer"), `{"email":"new@example.test","current_password":"Passw0rd!x"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
	}
	u, _ := users.get("u1")
	if u.Email != "new@example.test" || u.EmailVerifiedAt != nil {
		t.Fatalf("user = %+v", u)
	}
	if enabled && (len(mailer.addresses) != 1 || mailer.addresses[0] != "new@example.test") || !enabled && len(mailer.addresses) != 0 {
		t.Fatalf("verification messages = %v", mailer.addresses)
	}
}
