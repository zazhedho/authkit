package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
)

type stepUpEnrollment struct {
	enabled bool
	err     error
	calls   int
	userID  string
}

func (s *stepUpEnrollment) Enabled(_ context.Context, userID string) (bool, error) {
	s.calls++
	s.userID = userID
	return s.enabled, s.err
}

type stepUpCase struct {
	name          string
	configEnabled bool
	enrollment    *stepUpEnrollment
	scope         domainauth.Scope
	wantStatus    int
	wantStepUp    bool
	wantCalls     int
}

func TestRequireStepUpIfEnrolled(t *testing.T) {
	gin.SetMode(gin.TestMode)
	now := time.Now()
	cases := []stepUpCase{
		{name: "MFA off passes", wantStatus: http.StatusNoContent},
		{name: "not enrolled passes", configEnabled: true, enrollment: &stepUpEnrollment{}, scope: domainauth.Scope{UserID: "user-1", AAL: 1}, wantStatus: http.StatusNoContent, wantCalls: 1},
		{name: "AAL 1 requires step up", configEnabled: true, enrollment: &stepUpEnrollment{enabled: true}, scope: domainauth.Scope{UserID: "user-1", AAL: 1, AuthTime: now}, wantStatus: http.StatusForbidden, wantStepUp: true, wantCalls: 1},
		{name: "stale AAL 2 requires step up", configEnabled: true, enrollment: &stepUpEnrollment{enabled: true}, scope: domainauth.Scope{UserID: "user-1", AAL: 2, AuthTime: now.Add(-time.Hour)}, wantStatus: http.StatusForbidden, wantStepUp: true, wantCalls: 1},
		{name: "zero auth time requires step up", configEnabled: true, enrollment: &stepUpEnrollment{enabled: true}, scope: domainauth.Scope{UserID: "user-1", AAL: 2}, wantStatus: http.StatusForbidden, wantStepUp: true, wantCalls: 1},
		{name: "fresh AAL 2 passes", configEnabled: true, enrollment: &stepUpEnrollment{enabled: true}, scope: domainauth.Scope{UserID: "user-1", AAL: 2, AuthTime: now.Add(-time.Second)}, wantStatus: http.StatusNoContent, wantCalls: 1},
		{name: "impersonation requires step up", configEnabled: true, enrollment: &stepUpEnrollment{enabled: true}, scope: domainauth.Scope{UserID: "user-1", AAL: 2, IsImpersonated: true, AuthTime: now}, wantStatus: http.StatusForbidden, wantStepUp: true, wantCalls: 1},
		{name: "lookup error fails closed", configEnabled: true, enrollment: &stepUpEnrollment{err: errors.New("backend unavailable")}, scope: domainauth.Scope{UserID: "user-1", AAL: 2, AuthTime: now}, wantStatus: http.StatusServiceUnavailable, wantCalls: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runStepUpCase(t, tc)
		})
	}
}

func runStepUpCase(t *testing.T, tc stepUpCase) {
	t.Helper()
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	ctx.Request = ctx.Request.WithContext(domainauth.WithContext(ctx.Request.Context(), tc.scope))
	RequireStepUpIfEnrolled(tc.configEnabled, tc.enrollment, time.Minute)(ctx)
	if !ctx.IsAborted() {
		ctx.Status(http.StatusNoContent)
		ctx.Writer.WriteHeaderNow()
	}
	assertStepUpCase(t, tc, rec)
}

func assertStepUpCase(t *testing.T, tc stepUpCase, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != tc.wantStatus {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantStatus, rec.Body.String())
	}
	if tc.wantStepUp && !strings.Contains(rec.Body.String(), `"error":"step_up_required"`) {
		t.Fatalf("step-up error is not distinguishable: %s", rec.Body.String())
	}
	if tc.enrollment != nil && tc.enrollment.calls != tc.wantCalls {
		t.Fatalf("Enabled calls = %d, want %d", tc.enrollment.calls, tc.wantCalls)
	}
	if tc.enrollment != nil && tc.enrollment.calls > 0 && tc.enrollment.userID != "user-1" {
		t.Fatalf("Enabled user id = %q", tc.enrollment.userID)
	}
}
