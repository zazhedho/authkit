package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
)

func TestAssuranceGuards(t *testing.T) {
	gin.SetMode(gin.TestMode)
	now := time.Now()
	cases := []struct {
		name  string
		guard gin.HandlerFunc
		scope domainauth.Scope
		want  int
	}{
		{"aal accepted", RequireAAL(2), domainauth.Scope{UserID: "u", AAL: 2}, http.StatusNoContent},
		{"aal denied", RequireAAL(2), domainauth.Scope{UserID: "u", AAL: 1}, http.StatusForbidden},
		{"aal impersonation denied", RequireAAL(1), domainauth.Scope{UserID: "u", AAL: 1, IsImpersonated: true}, http.StatusForbidden},
		{"fresh accepted", RequireFresh(time.Minute), domainauth.Scope{UserID: "u", AuthTime: now.Add(-time.Second)}, http.StatusNoContent},
		{"stale denied", RequireFresh(time.Minute), domainauth.Scope{UserID: "u", AuthTime: now.Add(-time.Hour)}, http.StatusForbidden},
		{"missing denied", RequireFresh(time.Minute), domainauth.Scope{}, http.StatusForbidden},
		{"future denied", RequireFresh(time.Minute), domainauth.Scope{UserID: "u", AuthTime: now.Add(time.Hour)}, http.StatusForbidden},
		{"impersonation denied", RequireFresh(time.Minute), domainauth.Scope{UserID: "u", IsImpersonated: true, AuthTime: now}, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(rec)
			ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
			ctx.Request = ctx.Request.WithContext(domainauth.WithContext(ctx.Request.Context(), tc.scope))
			tc.guard(ctx)
			if !ctx.IsAborted() {
				ctx.Status(http.StatusNoContent)
				ctx.Writer.WriteHeaderNow()
			}
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}
