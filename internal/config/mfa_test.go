package config

import (
	"context"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
)

type securityNoticeMailerTestDouble struct{ mailerTestDouble }

func (securityNoticeMailerTestDouble) SendSecurityNotice(context.Context, string, string, string) error {
	return nil
}

func mfaField(t *testing.T, c *Config) reflect.Value {
	t.Helper()
	v := reflect.ValueOf(c).Elem().FieldByName("MFA")
	if !v.IsValid() {
		t.Fatal("Config.MFA missing")
	}
	return v
}

func TestMFAEnvironment(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	t.Setenv("MFA_ENABLED", "true")
	t.Setenv("MFA_ISSUER", "issuer")
	t.Setenv("MFA_KEYS", "one:"+key+", two:"+key)
	t.Setenv("MFA_CURRENT_KEY_ID", "one")
	c, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	v := mfaField(t, &c)
	if !v.FieldByName("Enabled").Bool() || v.FieldByName("Issuer").String() != "issuer" || v.FieldByName("CurrentKeyID").String() != "one" || !reflect.DeepEqual(v.FieldByName("Keys").Interface(), map[string]string{"one": key, "two": key}) {
		t.Fatal("MFA environment not applied")
	}
}

type mfaValidationCase struct {
	name                                string
	keys                                map[string]string
	current                             string
	noRedis, noMailer, noSecurityMailer bool
	wantErr                             bool
}

func TestMFAValidation(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	cases := []mfaValidationCase{
		{"valid", map[string]string{"one": key}, "one", false, false, false, false},
		{"missing keys", nil, "one", false, false, false, true},
		{"short key", map[string]string{"one": base64.StdEncoding.EncodeToString([]byte("short"))}, "one", false, false, false, true},
		{"bad base64", map[string]string{"one": "sensitive!"}, "one", false, false, false, true},
		{"current id missing", map[string]string{"one": key}, "two", false, false, false, true},
		{"duplicate key bytes", map[string]string{"one": key, "two": key}, "one", false, false, false, true},
		{"no Redis", map[string]string{"one": key}, "one", true, false, false, true},
		{"no mailer", map[string]string{"one": key}, "one", false, true, false, true},
		{"mailer without security notices", map[string]string{"one": key}, "one", false, false, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertMFAValidationCase(t, tc, key)
		})
	}
}

func assertMFAValidationCase(t *testing.T, tc mfaValidationCase, key string) {
	t.Helper()
	c := validConfig()
	v := mfaField(t, &c)
	v.FieldByName("Enabled").SetBool(true)
	v.FieldByName("Keys").Set(reflect.ValueOf(tc.keys))
	v.FieldByName("CurrentKeyID").SetString(tc.current)
	if tc.noRedis {
		c.Redis = nil
	}
	if tc.noMailer {
		c.Mailer = nil
	} else if !tc.noSecurityMailer {
		c.Mailer = securityNoticeMailerTestDouble{}
	}
	err := c.Validate()
	if (err != nil) != tc.wantErr {
		t.Fatalf("Validate error = %v", err)
	}
	if tc.name == "mailer without security notices" && (err == nil || !strings.Contains(err.Error(), "SecurityNoticeMailer")) {
		t.Fatalf("Validate error = %v, want a SecurityNoticeMailer requirement", err)
	}
	if err != nil && (strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "sensitive!")) {
		t.Fatal("error leaked key")
	}
}
