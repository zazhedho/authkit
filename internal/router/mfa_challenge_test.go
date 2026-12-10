package router

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/zazhedho/authkit/internal/handlers/http/middleware"
	"github.com/zazhedho/authkit/internal/infrastructure/token"
)

func TestMFAChallengeRejectedByAuthMiddleware(t *testing.T) {
	tokens, err := token.New(token.Config{Key: testJWTKey, AppName: "e2e", AccessTTL: time.Hour, RefreshTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tokens.GenerateMFAToken("user", []string{"pwd"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	adapter := mfaChallengeTokens{tokens: tokens}
	challenge, err := adapter.ParseMFAToken(raw)
	if err != nil || challenge.UserID != "user" || challenge.JTI == "" {
		t.Fatal(err)
	}
	mw, err := middleware.New(middleware.Dependencies{BlacklistRepo: &memBlacklist{seen: map[string]bool{}}, PermissionRepo: noPermissions{}, Tokens: tokens, Users: &memUsers{byID: nil}})
	if err != nil {
		t.Fatal(err)
	}
	engine := gin.New()
	engine.GET("/protected", mw.AuthMiddleware(), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, req)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", response.Code)
	}
}
