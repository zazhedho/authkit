package router

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	domainaudit "github.com/zazhedho/authkit/internal/domain/audit"
	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
	domainsession "github.com/zazhedho/authkit/internal/domain/session"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	"github.com/zazhedho/authkit/internal/handlers/http/middleware"
	httpshared "github.com/zazhedho/authkit/internal/handlers/http/shared"
	httpuser "github.com/zazhedho/authkit/internal/handlers/http/user"
	inframfa "github.com/zazhedho/authkit/internal/infrastructure/mfa"
	repositorymfatoken "github.com/zazhedho/authkit/internal/repositories/mfatoken"
	servicemfa "github.com/zazhedho/authkit/internal/services/mfa"
	"github.com/zazhedho/authkit/internal/testutil"
)

func installRouterMFA(t *testing.T, core *Core, redisClient *redis.Client, confirmedUsers ...string) *servicemfa.Service {
	t.Helper()
	store := &managementCredentialStore{items: map[string]domaincredential.Credential{}}
	for _, userID := range confirmedUsers {
		confirmedAt := time.Now()
		store.items[credentialKey(userID, "totp")] = domaincredential.Credential{
			ID: "credential-" + userID, UserID: userID, Type: "totp", ConfirmedAt: &confirmedAt,
		}
	}
	ring, err := inframfa.NewKeyRing(map[string][]byte{"test": bytes.Repeat([]byte{1}, 32)}, "test")
	if err != nil {
		t.Fatal(err)
	}
	service, err := servicemfa.NewService(servicemfa.Dependencies{
		Repository: store, KeyRing: ring, TOTP: mfaCrypto{}, BackupCodes: mfaCrypto{}, Issuer: "AuthKit",
		Clock: time.Now, NotFound: domaincredential.ErrNotFound,
		ChallengeTokens: mfaChallengeTokens{core.Tokens},
		ChallengeStore:  repositorymfatoken.NewRepository(redisClient),
		ChallengeUsers:  managementChallengeUsers{},
	})
	if err != nil {
		t.Fatal(err)
	}
	core.MFA = service
	core.Deps.User.MFA = service
	core.Deps.RequireStepUpIfEnrolled = middleware.RequireStepUpIfEnrolled(true, mfaEnrollment{service: service}, mfaFreshnessWindow)
	return service
}

func createRouterAAL2Session(t *testing.T, core *Core, userID, role string) (string, time.Time) {
	t.Helper()
	authTime := time.Now().Truncate(time.Second)
	source := map[string]any{
		"amr":       []any{"pwd", "otp", "mfa"},
		"auth_time": float64(authTime.Unix()),
	}
	access, err := core.Tokens.GenerateFromRefresh(userID, "User "+userID, role, time.Time{}, source, false)
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := core.Tokens.GenerateFromRefresh(userID, "User "+userID, role, time.Time{}, source, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.Deps.User.SessionSvc.CreateSession(context.Background(), &domainuser.Users{
		ID: userID, Name: "User " + userID, Role: role,
	}, access, refresh, domainsession.RequestMeta{}, 2); err != nil {
		t.Fatal(err)
	}
	return access, authTime
}

func stepUpRequest(engine http.Handler, method, path, body, access string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if access != "" {
		req.Header.Set("Authorization", "Bearer "+access)
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

func TestNonEnrolledUserCanChangePassword(t *testing.T) {
	core, driver, redisClient := configuredMFACore(t)
	const userID = "00000000-0000-4000-8000-000000000001"
	const email = "plain@example.test"
	const password = "old-password-123"
	driver.AddUser(testutil.User{ID: userID, Email: email, Role: "viewer", PasswordHash: testutil.MustHash(t, password)})
	installRouterMFA(t, core, redisClient)
	engine := mountedEngine(t, core)
	response := stepUpRequest(engine, http.MethodPut, "/api/user/change/password", `{"current_password":"old-password-123","new_password":"Zq7!mkPw#4vT"}`, tokenFor(t, core, userID, "viewer"))
	if response.Code != http.StatusOK {
		t.Fatalf("non-enrolled password change status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestEnrolledPasswordChangeRequiresFreshAAL2AndKeepsIt(t *testing.T) {
	core, driver, redisClient := configuredMFACore(t)
	const userID = "00000000-0000-4000-8000-000000000002"
	const password = "old-password-123"
	driver.AddUser(testutil.User{ID: userID, Email: "mfa-user@example.test", Role: "viewer", PasswordHash: testutil.MustHash(t, password)})
	installRouterMFA(t, core, redisClient, userID)
	engine := mountedEngine(t, core)
	body := `{"current_password":"old-password-123","new_password":"Zq7!mkPw#4vT"}`
	blocked := stepUpRequest(engine, http.MethodPut, "/api/user/change/password", body, tokenFor(t, core, userID, "viewer"))
	if blocked.Code != http.StatusForbidden || !strings.Contains(blocked.Body.String(), `"error":"step_up_required"`) {
		t.Fatalf("AAL 1 password change status=%d body=%s", blocked.Code, blocked.Body.String())
	}

	access, authTime := createRouterAAL2Session(t, core, userID, "viewer")
	changed := stepUpRequest(engine, http.MethodPut, "/api/user/change/password", body, access)
	if changed.Code != http.StatusOK {
		t.Fatalf("fresh AAL 2 password change status=%d body=%s", changed.Code, changed.Body.String())
	}
	var response struct {
		Data struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(changed.Body.Bytes(), &response); err != nil || response.Data.AccessToken == "" {
		t.Fatalf("changed access token missing: %v", err)
	}
	claims, err := core.Tokens.Claims(response.Data.AccessToken)
	if err != nil {
		t.Fatalf("read changed claims: %v", err)
	}
	if got := claims["auth_time"].(float64); got != float64(authTime.Unix()) {
		t.Fatalf("changed auth_time=%v, want %d", got, authTime.Unix())
	}
	amr, ok := claims["amr"].([]any)
	if !ok || len(amr) != 3 || amr[2] != "mfa" {
		t.Fatalf("changed amr=%#v, want pwd, otp, mfa", claims["amr"])
	}
	if check := stepUpRequest(engine, http.MethodGet, "/api/user/mfa", "", response.Data.AccessToken); check.Code != http.StatusOK {
		t.Fatalf("reissued AAL 2 token status=%d body=%s", check.Code, check.Body.String())
	}
}

type denyMFAResetCoverage struct {
	httpuser.Service
	targetID string
}

func (s denyMFAResetCoverage) CheckUserRoleCoverage(ctx context.Context, actor domainauth.Actor, userID string) error {
	if userID == s.targetID {
		return domainuser.ErrRoleAboveActor
	}
	return s.Service.CheckUserRoleCoverage(ctx, actor, userID)
}

func TestAdminMFAResetChecksSelfSubsetAndEnrollment(t *testing.T) {
	core, driver, redisClient := configuredMFACore(t)
	const actorID = "00000000-0000-4000-8000-000000000003"
	const noMFAID = "00000000-0000-4000-8000-000000000004"
	const subsetID = "00000000-0000-4000-8000-000000000005"
	driver.AddUser(testutil.User{ID: actorID, Role: "admin", Permissions: []string{"users:update"}})
	driver.AddUser(testutil.User{ID: noMFAID, Role: "viewer"})
	driver.AddUser(testutil.User{ID: subsetID, Role: "viewer"})
	installRouterMFA(t, core, redisClient)
	core.Deps.User.Service = denyMFAResetCoverage{Service: core.Deps.User.Service, targetID: subsetID}
	engine := mountedEngine(t, core)
	actorToken := tokenFor(t, core, actorID, "admin")

	for _, tc := range []struct {
		name   string
		target string
		want   int
	}{
		{name: "self reset denied", target: actorID, want: http.StatusForbidden},
		{name: "subset violation denied", target: subsetID, want: http.StatusForbidden},
		{name: "target without MFA is not found", target: noMFAID, want: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := stepUpRequest(engine, http.MethodPost, "/api/user/"+tc.target+"/mfa/reset", "", actorToken)
			if response.Code != tc.want {
				t.Fatalf("reset status=%d, want %d body=%s", response.Code, tc.want, response.Body.String())
			}
			if tc.want == http.StatusNotFound && strings.Contains(response.Body.String(), tc.target) {
				t.Fatalf("not-found response disclosed target: %s", response.Body.String())
			}
		})
	}
}

func TestAdminMFAResetDeletesCredentialAndTargetSession(t *testing.T) {
	core, driver, redisClient := configuredMFACore(t)
	const actorID = "00000000-0000-4000-8000-000000000006"
	const targetID = "00000000-0000-4000-8000-000000000007"
	driver.AddUser(testutil.User{ID: actorID, Role: "admin", Permissions: []string{"users:update"}})
	driver.AddUser(testutil.User{ID: targetID, Role: "viewer"})
	service := installRouterMFA(t, core, redisClient, targetID)
	audit := &mfaResetAuditCapture{}
	events := &mfaResetEventCapture{}
	core.Deps.User.AuditWriter.Service = audit
	core.Deps.User.Events = events
	engine := mountedEngine(t, core)
	targetAccess, _ := createRouterAAL2Session(t, core, targetID, "viewer")
	if before := stepUpRequest(engine, http.MethodGet, "/api/user/mfa", "", targetAccess); before.Code != http.StatusOK {
		t.Fatalf("target session before reset status=%d body=%s", before.Code, before.Body.String())
	}
	reset := stepUpRequest(engine, http.MethodPost, "/api/user/"+targetID+"/mfa/reset", "", tokenFor(t, core, actorID, "admin"))
	if reset.Code != http.StatusOK {
		t.Fatalf("admin reset status=%d body=%s", reset.Code, reset.Body.String())
	}
	enabled, err := service.Enabled(context.Background(), targetID)
	if err != nil || enabled {
		t.Fatalf("MFA enabled after reset=%v err=%v", enabled, err)
	}
	if len(audit.events) != 1 || audit.events[0].Message != "MFA reset by admin" || audit.events[0].ActorUserID != actorID || audit.events[0].ResourceID != targetID {
		t.Fatalf("MFA reset audit = %#v", audit.events)
	}
	if len(events.items) != 1 || events.items[0].kind != domainuser.MFAReset || events.items[0].userID != targetID {
		t.Fatalf("MFA reset events = %#v", events.items)
	}
	if after := stepUpRequest(engine, http.MethodGet, "/api/user/mfa", "", targetAccess); after.Code != http.StatusUnauthorized {
		t.Fatalf("target session after reset status=%d body=%s", after.Code, after.Body.String())
	}
}

type mfaResetAuditCapture struct {
	httpshared.AuditService
	events []domainaudit.AuditEvent
}

func (c *mfaResetAuditCapture) Store(_ context.Context, event domainaudit.AuditEvent) error {
	c.events = append(c.events, event)
	return nil
}

type mfaResetEvent struct {
	kind   string
	userID string
}

type mfaResetEventCapture struct {
	items []mfaResetEvent
}

func (c *mfaResetEventCapture) Emit(_ context.Context, kind, userID string) {
	c.items = append(c.items, mfaResetEvent{kind: kind, userID: userID})
}
