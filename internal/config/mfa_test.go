package config

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
)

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

func TestMFAValidation(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	cases := []struct {
		name                       string
		keys                       map[string]string
		current                    string
		noRedis, noMailer, wantErr bool
	}{
		{"valid", map[string]string{"one": key}, "one", false, false, false},
		{"missing keys", nil, "one", false, false, true},
		{"short key", map[string]string{"one": base64.StdEncoding.EncodeToString([]byte("short"))}, "one", false, false, true},
		{"bad base64", map[string]string{"one": "sensitive!"}, "one", false, false, true},
		{"current id missing", map[string]string{"one": key}, "two", false, false, true},
		{"duplicate key bytes", map[string]string{"one": key, "two": key}, "one", false, false, true},
		{"no Redis", map[string]string{"one": key}, "one", true, false, true},
		{"no mailer", map[string]string{"one": key}, "one", false, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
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
			}
			err := c.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate error = %v", err)
			}
			if err != nil && (strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "sensitive!")) {
				t.Fatal("error leaked key")
			}
		})
	}
}
