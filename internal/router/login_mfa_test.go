package router

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zazhedho/authkit/internal/config"
	"github.com/zazhedho/authkit/internal/testutil"
)

func TestMountedLoginMFAChallengeIsRejectedByAuth(t *testing.T) {
	_, client := newMiniRedis(t)
	core, driver := newCore(t, func(c *config.Config) {
		c.Redis = client
		c.MFA = config.MFAConfig{Enabled: true, Issuer: "test", CurrentKeyID: "test", Keys: map[string]string{"test": base64.StdEncoding.EncodeToString(make([]byte, 32))}}
	})
	driver.AddUser(testutil.User{ID: "mfa-user", Email: "mfa@example.test", Role: "viewer", PasswordHash: testutil.MustHash(t, "Passw0rd!x"), MFAEnabled: true})
	engine := mountedEngine(t, core)
	req := httptest.NewRequest(http.MethodPost, "/api/user/login", strings.NewReader(`{"identifier":"mfa@example.test","password":"Passw0rd!x"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d, want 403", rec.Code)
	}
	var response struct {
		Data struct {
			Error    string `json:"error"`
			MFAToken string `json:"mfa_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Data.Error != "mfa_required" || response.Data.MFAToken == "" {
		t.Fatal("missing MFA challenge")
	}
	if code := do(engine, http.MethodGet, "/api/user", response.Data.MFAToken).Code; code != http.StatusUnauthorized {
		t.Fatalf("challenge authentication status=%d", code)
	}
}

func TestLoginMFADisabledRouteIsAbsent(t *testing.T) {
	core, _ := newCore(t, nil)
	engine := mountedEngine(t, core)
	if code := do(engine, http.MethodPost, "/api/user/login/mfa", "").Code; code != http.StatusNotFound {
		t.Fatalf("status=%d, want 404", code)
	}
}
