package auth

import (
	"testing"
	"time"
)

func TestScopeAuthenticationContext(t *testing.T) {
	now := time.Now().Unix()
	cases := []struct {
		name     string
		claims   map[string]any
		aal      int
		authTime time.Time
	}{
		{"legacy", map[string]any{}, 1, time.Time{}},
		{"password", map[string]any{"amr": []any{"pwd"}, "auth_time": float64(now)}, 1, time.Unix(now, 0)},
		{"mfa", map[string]any{"amr": []any{"pwd", "otp", "mfa"}, "auth_time": float64(now)}, 2, time.Unix(now, 0)},
		{"backup code", map[string]any{"amr": []any{"pwd", "mfa", "backup_code"}}, 2, time.Time{}},
		{"backup code without mfa", map[string]any{"amr": []any{"pwd", "backup_code"}}, 1, time.Time{}},
		{"otp without mfa", map[string]any{"amr": []any{"pwd", "otp"}}, 1, time.Time{}},
		{"incomplete mfa", map[string]any{"amr": []any{"mfa"}}, 1, time.Time{}},
		{"impersonation", map[string]any{"is_impersonated": true, "amr": []any{"pwd", "otp", "mfa"}}, 1, time.Time{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scope := NewFromClaims(tc.claims, nil)
			if scope.AAL != tc.aal || !scope.AuthTime.Equal(tc.authTime) {
				t.Fatalf("got AAL %d auth time %v", scope.AAL, scope.AuthTime)
			}
		})
	}
}
