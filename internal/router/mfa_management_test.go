package router

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/zazhedho/authkit/internal/config"
	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	httpuser "github.com/zazhedho/authkit/internal/handlers/http/user"
	inframfa "github.com/zazhedho/authkit/internal/infrastructure/mfa"
	repositorymfatoken "github.com/zazhedho/authkit/internal/repositories/mfatoken"
	servicemfa "github.com/zazhedho/authkit/internal/services/mfa"
	"github.com/zazhedho/authkit/internal/testutil"
)

func configuredMFACore(t *testing.T) (*Core, *testutil.Driver, *redis.Client) {
	return configuredMFACoreWithMailer(t, nil)
}

func configuredMFACoreWithMailer(t *testing.T, mailer config.Mailer) (*Core, *testutil.Driver, *redis.Client) {
	t.Helper()
	_, client := newMiniRedis(t)
	core, driver := newCore(t, func(c *config.Config) {
		c.Redis = client
		c.Mailer = mailer
		c.MFA = config.MFAConfig{Enabled: true, Issuer: "AuthKit", CurrentKeyID: "test", Keys: map[string]string{"test": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))}}
	})
	return core, driver, client
}

func TestSelfServiceMFARoutesAreRegisteredOnlyWhenConfigured(t *testing.T) {
	plain, _ := newCore(t, nil)
	plainRoutes := registeredRoutes(mountedEngine(t, plain))
	for _, route := range []string{
		"GET /api/user/mfa",
		"POST /api/user/mfa/totp/setup",
		"POST /api/user/mfa/totp/confirm",
		"DELETE /api/user/mfa/totp",
		"POST /api/user/mfa/backup-codes/regenerate",
	} {
		for _, got := range plainRoutes {
			if got == route {
				t.Fatalf("unconfigured MFA registered %s", route)
			}
		}
	}

	core, _, _ := configuredMFACore(t)
	engine := mountedEngine(t, core)
	got := registeredRoutes(engine)
	for _, route := range []string{
		"GET /api/user/mfa",
		"POST /api/user/mfa/totp/setup",
		"POST /api/user/mfa/totp/confirm",
		"DELETE /api/user/mfa/totp",
		"POST /api/user/mfa/backup-codes/regenerate",
	} {
		if !containsRoute(got, route) {
			t.Errorf("missing configured MFA route %s", route)
		}
		parts := strings.Fields(route)
		if code := do(engine, parts[0], parts[1], "").Code; code != http.StatusUnauthorized {
			t.Errorf("unauthenticated %s status=%d, want 401", route, code)
		}
	}
}

func TestImpersonationCannotDisableMFA(t *testing.T) {
	core, driver, _ := configuredMFACore(t)
	driver.AddUser(testutil.User{ID: "target", Role: "viewer"})
	driver.AddUser(testutil.User{ID: "actor", Role: "superadmin"})
	tok, err := core.Tokens.GenerateImpersonated("target", "Target", "viewer", "actor", "Actor", "superadmin", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/user/mfa/totp", strings.NewReader(`{"password":"secret","code":"123456"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mountedEngine(t, core).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}
}

func TestMFASetupConfirmLoginAndAAL2Disable(t *testing.T) {
	mailer := &capturingSecurityNoticeMailer{}
	core, driver, redisClient := configuredMFACoreWithMailer(t, mailer)
	const userID = "mfa-user"
	const email = "mfa@example.test"
	const password = "Passw0rd!x"
	driver.AddUser(testutil.User{ID: userID, Email: email, Role: "viewer", PasswordHash: testutil.MustHash(t, password)})

	var serviceNow = time.Now().Truncate(30 * time.Second).Add(10 * time.Second)
	ring, err := inframfa.NewKeyRing(map[string][]byte{"test": bytes.Repeat([]byte{1}, 32)}, "test")
	if err != nil {
		t.Fatal(err)
	}
	service, err := servicemfa.NewService(servicemfa.Dependencies{
		Repository: &managementCredentialStore{items: map[string]domaincredential.Credential{}},
		KeyRing:    ring, TOTP: mfaCrypto{}, BackupCodes: mfaCrypto{}, Issuer: "AuthKit",
		Clock:           func() time.Time { return serviceNow },
		Notifier:        mfaNotifier{users: &securityNoticeUsers{user: domainuser.Users{ID: userID, Email: email}}, mailer: mailer, appName: "AuthKit", runner: core.Async},
		ChallengeTokens: mfaChallengeTokens{core.Tokens},
		ChallengeStore:  repositorymfatoken.NewRepository(redisClient),
		ChallengeUsers:  managementChallengeUsers{},
	})
	if err != nil {
		t.Fatal(err)
	}
	core.MFA = service
	core.Deps.User.MFA = service
	core.Deps.User.Service = &managementUserService{Service: core.Deps.User.Service, user: domainuser.Users{ID: userID, Name: "MFA User", Email: email, Role: "viewer"}, password: password}
	engine := mountedEngine(t, core)
	request := func(method, path, body, access string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if access != "" {
			req.Header.Set("Authorization", "Bearer "+access)
		}
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}
	initialAccess, initialRefresh := loginMFAWorkflow(t, request, email, password)
	secret := setupAndConfirmMFAWorkflow(t, request, initialAccess, password, serviceNow)
	assertMFANotices(t, core, mailer, "mfa_enabled")
	assertMFAWorkflowTokensRevoked(t, request, initialAccess, initialRefresh, mailer)
	challenge := requestMFAWorkflowChallenge(t, request, email, password)
	aal2Access := completeMFAWorkflowLogin(t, request, challenge, secret, &serviceNow)
	disableMFAWorkflow(t, request, password, secret, &serviceNow, aal2Access)
	assertMFANotices(t, core, mailer, "mfa_enabled", "mfa_disabled")
	assertMFAWorkflowDisabled(t, request, aal2Access)
}

type mfaWorkflowRequest func(method, path, body, access string) *httptest.ResponseRecorder

func loginMFAWorkflow(t *testing.T, request mfaWorkflowRequest, email, password string) (string, string) {
	t.Helper()
	login := request(http.MethodPost, "/api/user/login", `{"identifier":"`+email+`","password":"`+password+`"}`, "")
	if login.Code != http.StatusOK {
		t.Fatalf("initial login status=%d body=%s", login.Code, login.Body.String())
	}
	var response struct {
		Data struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(login.Body.Bytes(), &response); err != nil || response.Data.AccessToken == "" || response.Data.RefreshToken == "" {
		t.Fatalf("initial token pair missing: %v", err)
	}
	return response.Data.AccessToken, response.Data.RefreshToken
}

func setupAndConfirmMFAWorkflow(t *testing.T, request mfaWorkflowRequest, access, password string, serviceNow time.Time) []byte {
	t.Helper()
	wrongSetup := request(http.MethodPost, "/api/user/mfa/totp/setup", `{"password":"wrong"}`, access)
	if wrongSetup.Code != http.StatusUnauthorized || strings.Contains(wrongSetup.Body.String(), "secret") {
		t.Fatalf("wrong-password setup status=%d body=%s", wrongSetup.Code, wrongSetup.Body.String())
	}
	setup := request(http.MethodPost, "/api/user/mfa/totp/setup", `{"password":"`+password+`"}`, access)
	if setup.Code != http.StatusOK {
		t.Fatalf("setup status=%d body=%s", setup.Code, setup.Body.String())
	}
	var setupResponse struct {
		Data struct {
			Secret     string `json:"secret"`
			OTPAuthURI string `json:"otpauth_uri"`
		} `json:"data"`
	}
	if err := json.Unmarshal(setup.Body.Bytes(), &setupResponse); err != nil || setupResponse.Data.Secret == "" || setupResponse.Data.OTPAuthURI == "" {
		t.Fatalf("setup data missing: %v", err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setupResponse.Data.Secret)
	if err != nil {
		t.Fatalf("decode setup secret: %v", err)
	}
	wrongConfirm := request(http.MethodPost, "/api/user/mfa/totp/confirm", `{"password":"wrong","code":"`+inframfa.Code(secret, inframfa.Step(serviceNow))+`"}`, access)
	if wrongConfirm.Code != http.StatusUnauthorized || strings.Contains(wrongConfirm.Body.String(), "backup_codes") {
		t.Fatalf("wrong-password confirm status=%d body=%s", wrongConfirm.Code, wrongConfirm.Body.String())
	}
	confirm := request(http.MethodPost, "/api/user/mfa/totp/confirm", `{"password":"`+password+`","code":"`+inframfa.Code(secret, inframfa.Step(serviceNow))+`"}`, access)
	if confirm.Code != http.StatusOK {
		t.Fatalf("confirm status=%d body=%s", confirm.Code, confirm.Body.String())
	}
	var confirmResponse struct {
		Data struct {
			BackupCodes []string `json:"backup_codes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(confirm.Body.Bytes(), &confirmResponse); err != nil || len(confirmResponse.Data.BackupCodes) != 10 {
		t.Fatalf("backup codes missing: %v", err)
	}
	return secret
}

func assertMFAWorkflowTokensRevoked(t *testing.T, request mfaWorkflowRequest, access, refresh string, mailer *capturingSecurityNoticeMailer) {
	t.Helper()
	if stale := request(http.MethodGet, "/api/user", "", access); stale.Code != http.StatusUnauthorized {
		t.Fatalf("old access token status=%d, want 401", stale.Code)
	}
	oldRefresh := request(http.MethodPost, "/api/user/refresh-token", `{"refresh_token":"`+refresh+`"}`, "")
	if oldRefresh.Code != http.StatusUnauthorized {
		t.Fatalf("old refresh token status=%d, want 401", oldRefresh.Code)
	}
	if notices := mailer.notices(); len(notices) != 1 {
		t.Fatalf("failed disable added a notice: %#v", notices)
	}
}

func requestMFAWorkflowChallenge(t *testing.T, request mfaWorkflowRequest, email, password string) string {
	t.Helper()
	response := request(http.MethodPost, "/api/user/login", `{"identifier":"`+email+`","password":"`+password+`"}`, "")
	if response.Code != http.StatusForbidden {
		t.Fatalf("MFA login status=%d body=%s", response.Code, response.Body.String())
	}
	var challenge struct {
		Data struct {
			Error    string `json:"error"`
			MFAToken string `json:"mfa_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &challenge); err != nil || challenge.Data.Error != "mfa_required" || challenge.Data.MFAToken == "" {
		t.Fatalf("MFA challenge missing: %v", err)
	}
	return challenge.Data.MFAToken
}

func completeMFAWorkflowLogin(t *testing.T, request mfaWorkflowRequest, challenge string, secret []byte, serviceNow *time.Time) string {
	t.Helper()
	*serviceNow = serviceNow.Add(30 * time.Second)
	complete := request(http.MethodPost, "/api/user/login/mfa", `{"mfa_token":"`+challenge+`","code":"`+inframfa.Code(secret, inframfa.Step(*serviceNow))+`"}`, "")
	if complete.Code != http.StatusOK {
		t.Fatalf("MFA login status=%d body=%s", complete.Code, complete.Body.String())
	}
	var response struct {
		Data struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(complete.Body.Bytes(), &response); err != nil || response.Data.AccessToken == "" {
		t.Fatalf("AAL 2 access token missing: %v", err)
	}
	return response.Data.AccessToken
}

func disableMFAWorkflow(t *testing.T, request mfaWorkflowRequest, password string, secret []byte, serviceNow *time.Time, access string) {
	t.Helper()
	*serviceNow = serviceNow.Add(30 * time.Second)
	disabled := request(http.MethodDelete, "/api/user/mfa/totp", `{"password":"`+password+`","code":"`+inframfa.Code(secret, inframfa.Step(*serviceNow))+`"}`, access)
	if disabled.Code != http.StatusOK {
		t.Fatalf("AAL 2 disable status=%d body=%s", disabled.Code, disabled.Body.String())
	}
}

func assertMFAWorkflowDisabled(t *testing.T, request mfaWorkflowRequest, access string) {
	t.Helper()
	status := request(http.MethodGet, "/api/user/mfa", "", access)
	var response struct {
		Data struct {
			Enabled bool `json:"enabled"`
		} `json:"data"`
	}
	if status.Code != http.StatusOK || json.Unmarshal(status.Body.Bytes(), &response) != nil || response.Data.Enabled {
		t.Fatalf("session after disable status=%d body=%s", status.Code, status.Body.String())
	}
}

func assertMFANotices(t *testing.T, core *Core, mailer *capturingSecurityNoticeMailer, events ...string) {
	t.Helper()
	if err := core.Async.Wait(t.Context()); err != nil {
		t.Fatalf("wait for MFA notices: %v", err)
	}
	calls := mailer.notices()
	if len(calls) != len(events) {
		t.Fatalf("MFA notice count = %d, want %d: %#v", len(calls), len(events), calls)
	}
	for i, event := range events {
		if calls[i] != (securityNoticeCall{to: "mfa@example.test", appName: "AuthKit", event: event}) {
			t.Errorf("MFA notice %d = %#v, want %q to the user's email", i, calls[i], event)
		}
	}
}

func containsRoute(routes []string, want string) bool {
	for _, route := range routes {
		if route == want {
			return true
		}
	}
	return false
}

type managementUserService struct {
	httpuser.Service
	user     domainuser.Users
	password string
}

func (s *managementUserService) GetUserByID(context.Context, string) (domainuser.Users, error) {
	return s.user, nil
}
func (s *managementUserService) VerifyPassword(_ context.Context, _, password string) error {
	if password != s.password {
		return domainuser.ErrPasswordIncorrect
	}
	return nil
}

type managementChallengeUsers struct{}

func (managementChallengeUsers) TokensValidAfter(context.Context, string) (time.Time, error) {
	return time.Time{}, nil
}

type managementCredentialStore struct {
	mu    sync.Mutex
	items map[string]domaincredential.Credential
}

func credentialKey(userID, kind string) string { return userID + ":" + kind }
func (r *managementCredentialStore) GetByUserAndType(_ context.Context, userID, kind string) (domaincredential.Credential, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	item, ok := r.items[credentialKey(userID, kind)]
	if !ok {
		return domaincredential.Credential{}, domaincredential.ErrNotFound
	}
	item.Config = append([]byte(nil), item.Config...)
	return item, nil
}
func (r *managementCredentialStore) Create(_ context.Context, item *domaincredential.Credential) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if item.ID == "" {
		item.ID = uuid.NewString()
	}
	if item.CreatedAt.IsZero() {
		item.CreatedAt = time.Now()
	}
	item.Config = append([]byte(nil), item.Config...)
	r.items[credentialKey(item.UserID, item.Type)] = *item
	return nil
}
func (r *managementCredentialStore) Confirm(_ context.Context, id string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, item := range r.items {
		if item.ID == id && item.ConfirmedAt == nil {
			now := time.Now()
			item.ConfirmedAt = &now
			r.items[key] = item
			return true, nil
		}
	}
	return false, nil
}
func (r *managementCredentialStore) ConfirmConfig(_ context.Context, id string, expected []byte) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, item := range r.items {
		if item.ID == id && item.ConfirmedAt == nil && bytes.Equal(item.Config, expected) {
			now := time.Now()
			item.ConfirmedAt = &now
			r.items[key] = item
			return true, nil
		}
	}
	return false, nil
}
func (r *managementCredentialStore) Delete(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, item := range r.items {
		if item.ID == id {
			delete(r.items, key)
		}
	}
	return nil
}
func (r *managementCredentialStore) DeleteByUserAndTypes(_ context.Context, userID string, types ...string) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var count int64
	for _, kind := range types {
		key := credentialKey(userID, kind)
		if _, ok := r.items[key]; ok {
			delete(r.items, key)
			count++
		}
	}
	return count, nil
}
func (r *managementCredentialStore) ReplaceConfig(_ context.Context, id string, expected, next []byte) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, item := range r.items {
		if item.ID == id && bytes.Equal(item.Config, expected) {
			item.Config = append([]byte(nil), next...)
			r.items[key] = item
			return true, nil
		}
	}
	return false, nil
}
func (r *managementCredentialStore) ReplaceUnconfirmedConfig(_ context.Context, id string, expected, next []byte) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, item := range r.items {
		if item.ID == id && item.ConfirmedAt == nil && bytes.Equal(item.Config, expected) {
			item.Config = append([]byte(nil), next...)
			r.items[key] = item
			return true, nil
		}
	}
	return false, nil
}
func (r *managementCredentialStore) ConsumeBackupCode(_ context.Context, id, hash string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, item := range r.items {
		if item.ID != id || item.Type != "backup_codes" {
			continue
		}
		var config struct {
			Hashes []string `json:"hashes"`
		}
		if json.Unmarshal(item.Config, &config) != nil {
			return false, errors.New("invalid backup code config")
		}
		for i, candidate := range config.Hashes {
			if candidate == hash {
				config.Hashes = append(config.Hashes[:i], config.Hashes[i+1:]...)
				item.Config, _ = json.Marshal(config)
				r.items[key] = item
				return true, nil
			}
		}
	}
	return false, nil
}
func (r *managementCredentialStore) AdvanceStep(_ context.Context, id string, step int64) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, item := range r.items {
		if item.ID == id && item.LastUsedStep < step {
			item.LastUsedStep = step
			r.items[key] = item
			return true, nil
		}
	}
	return false, nil
}
func (r *managementCredentialStore) RecordFailure(_ context.Context, id string) (int, *time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, item := range r.items {
		if item.ID == id {
			item.FailedAttempts++
			r.items[key] = item
			return item.FailedAttempts, item.LockedUntil, nil
		}
	}
	return 0, nil, domaincredential.ErrNotFound
}
func (r *managementCredentialStore) ResetAttempts(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, item := range r.items {
		if item.ID == id {
			item.FailedAttempts = 0
			item.LockedUntil = nil
			r.items[key] = item
			return nil
		}
	}
	return domaincredential.ErrNotFound
}
func (r *managementCredentialStore) MarkUsed(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, item := range r.items {
		if item.ID == id {
			now := time.Now()
			item.LastUsedAt = &now
			r.items[key] = item
			return nil
		}
	}
	return domaincredential.ErrNotFound
}
