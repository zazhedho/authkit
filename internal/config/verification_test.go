package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestVerificationEnvironment(t *testing.T) {
	t.Setenv("VERIFICATION_METHOD", "link")
	t.Setenv("VERIFICATION_URL", "https://example.test/verify")
	t.Setenv("REQUIRE_VERIFIED_EMAIL", "true")
	c, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	v := reflect.ValueOf(c).FieldByName("Verification")
	if !v.IsValid() {
		t.Fatal("Verification config missing")
	}
	if v.FieldByName("Method").String() != "link" || v.FieldByName("URL").String() != "https://example.test/verify" || !v.FieldByName("RequireVerifiedEmail").Bool() {
		t.Fatal("verification environment not applied")
	}
}

func TestVerificationMethodValidation(t *testing.T) {
	for _, tc := range []struct{ method, url, want string }{
		{"invalid", "", "Verification.Method"},
		{"link", "", "Verification.URL"},
	} {
		c := validConfig()
		c.Verification.Method, c.Verification.URL = tc.method, tc.url
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("method %q: got %v", tc.method, err)
		}
	}
}
