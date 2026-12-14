package router

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	domainmfa "github.com/zazhedho/authkit/internal/domain/mfa"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	"github.com/zazhedho/authkit/internal/handlers/http/middleware"
	httpuser "github.com/zazhedho/authkit/internal/handlers/http/user"
	"github.com/zazhedho/authkit/internal/testutil"
)

type routeEnrollment map[string]bool

func (e routeEnrollment) Enabled(_ context.Context, userID string) (bool, error) {
	return e[userID], nil
}

type routeMFADouble struct{}

func (routeMFADouble) Setup(context.Context, string, string) (string, string, error) {
	return "secret", "otpauth://totp/test", nil
}
func (routeMFADouble) Confirm(context.Context, string, string) ([]string, error) {
	return []string{"backup"}, nil
}
func (routeMFADouble) Enabled(context.Context, string) (bool, error) { return false, nil }
func (routeMFADouble) IssueChallenge(context.Context, string, []string, time.Time) (string, error) {
	return "challenge", nil
}
func (routeMFADouble) RedeemChallenge(context.Context, string) (domainmfa.Challenge, error) {
	return domainmfa.Challenge{}, nil
}
func (routeMFADouble) CompleteChallenge(context.Context, domainmfa.Challenge) error { return nil }
func (routeMFADouble) Verify(context.Context, string, string) error                 { return nil }
func (routeMFADouble) VerifyBackup(context.Context, string, string) error           { return nil }
func (routeMFADouble) RegenerateBackupCodes(context.Context, string) ([]string, error) {
	return []string{"backup"}, nil
}
func (routeMFADouble) Disable(context.Context, string) error { return nil }
func (routeMFADouble) Reset(context.Context, string) error   { return nil }

type routeUserService struct {
	httpuser.Service
	user domainuser.Users
}

func (routeUserService) RevokeUserTokens(context.Context, string) error { return nil }
func (s routeUserService) GetUserByID(context.Context, string) (domainuser.Users, error) {
	return s.user, nil
}
func (routeUserService) VerifyPassword(context.Context, string, string) error { return nil }

func TestAdminMutationRoutesRequireStepUpWhenEnrolled(t *testing.T) {
	core, driver := newCore(t, nil)
	actors := make(map[string]string, 3)
	for _, name := range []string{"enrolled", "unenrolled", "aal2"} {
		id := uuid.NewString()
		actors[name] = id
		driver.AddUser(testutil.User{ID: id, Email: name + "@example.test", Role: "superadmin"})
	}
	core.Deps.User.MFA = routeMFADouble{}
	core.Deps.RequireStepUpIfEnrolled = middleware.RequireStepUpIfEnrolled(true, routeEnrollment{actors["enrolled"]: true, actors["aal2"]: true}, 5*time.Minute)
	engine := mountedEngine(t, core)

	requestPaths := func() []struct{ method, path, body string } {
		newTarget := func() string {
			id := uuid.NewString()
			driver.AddUser(testutil.User{ID: id, Email: id + "@example.test", Role: "viewer"})
			return id
		}
		return []struct{ method, path, body string }{
			{http.MethodPost, "/api/user/" + newTarget() + "/impersonate", `{"reason":"support"}`},
			{http.MethodPut, "/api/user/" + newTarget(), `{"name":"Updated"}`},
			{http.MethodDelete, "/api/user/" + newTarget(), ""},
			{http.MethodPost, "/api/user", "{"},
			{http.MethodPost, "/api/user/" + newTarget() + "/mfa/reset", ""},
		}
	}
	tokenForActor := func(actor string, aal2 bool) string {
		t.Helper()
		amr := []string{"pwd"}
		if aal2 {
			amr = []string{"pwd", "mfa", "otp"}
		}
		access, err := core.Tokens.GenerateNoSessionFrom(actors[actor], actor, "superadmin", time.Time{}, time.Now(), amr)
		if err != nil {
			t.Fatal(err)
		}
		return access
	}
	call := func(route struct{ method, path, body string }, access string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(route.method, route.path, strings.NewReader(route.body))
		req.Header.Set("Authorization", "Bearer "+access)
		if route.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}

	for _, route := range requestPaths() {
		response := call(route, tokenForActor("enrolled", false))
		stepUpRequired := strings.Contains(response.Body.String(), "step_up_required")
		if response.Code != http.StatusForbidden || !stepUpRequired {
			t.Errorf("enrolled AAL1 %s %s: status=%d step_up_required=%v", route.method, route.path, response.Code, stepUpRequired)
		}
	}
	for _, route := range requestPaths() {
		response := call(route, tokenForActor("unenrolled", false))
		if strings.Contains(response.Body.String(), "step_up_required") {
			t.Errorf("unenrolled AAL1 %s %s was blocked", route.method, route.path)
		}
	}
	for _, route := range requestPaths() {
		response := call(route, tokenForActor("aal2", true))
		if strings.Contains(response.Body.String(), "step_up_required") {
			t.Errorf("fresh AAL2 %s %s was blocked", route.method, route.path)
		}
	}
}

func TestMFAEnrollmentRequiresFreshPrimaryAuthentication(t *testing.T) {
	core, driver := newCore(t, nil)
	userID := uuid.NewString()
	driver.AddUser(testutil.User{ID: userID, Email: "mfa@example.test", Role: "viewer"})
	core.Deps.User.MFA = routeMFADouble{}
	core.Deps.User.Service = routeUserService{Service: core.Deps.User.Service, user: domainuser.Users{ID: userID, Email: "mfa@example.test", LoginProvider: "google"}}
	engine := mountedEngine(t, core)
	makeToken := func(authTime time.Time) string {
		t.Helper()
		access, err := core.Tokens.GenerateNoSessionFrom(userID, "MFA user", "viewer", time.Time{}, authTime, []string{"pwd"})
		if err != nil {
			t.Fatal(err)
		}
		return access
	}
	fresh := makeToken(time.Now())
	stale := makeToken(time.Now().Add(-time.Hour))
	legacy := makeToken(time.Time{})
	call := func(method, path, access string) *httptest.ResponseRecorder {
		t.Helper()
		body := ""
		if strings.HasSuffix(path, "/setup") {
			body = `{}`
		} else if method == http.MethodPost && strings.HasSuffix(path, "/confirm") {
			body = `{"code":"123456"}`
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+access)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}
	setupPath := "/api/user/mfa/totp/setup"
	confirmPath := "/api/user/mfa/totp/confirm"

	for _, path := range []string{setupPath, confirmPath} {
		if response := call(http.MethodPost, path, stale); response.Code != http.StatusForbidden {
			t.Errorf("stale primary authentication %s status=%d, want 403", path, response.Code)
		}
		if response := call(http.MethodPost, path, legacy); response.Code != http.StatusForbidden {
			t.Errorf("missing auth_time %s status=%d, want 403", path, response.Code)
		}
	}
	if response := call(http.MethodPost, setupPath, fresh); response.Code != http.StatusOK {
		t.Fatalf("fresh AAL1 setup status=%d, want 200", response.Code)
	}
	if response := call(http.MethodPost, confirmPath, fresh); response.Code != http.StatusOK {
		t.Fatalf("fresh AAL1 confirmation status=%d, want 200", response.Code)
	}
}

var _ httpuser.MFAService = routeMFADouble{}
