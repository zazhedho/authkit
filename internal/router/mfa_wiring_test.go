package router

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	"github.com/zazhedho/authkit/internal/config"
)

func TestMFAWiring(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			runMFAWiringCase(t, enabled)
		})
	}
}

func runMFAWiringCase(t *testing.T, enabled bool) {
	t.Helper()
	_, redisClient := newMiniRedis(t)
	core, _ := newCore(t, func(c *config.Config) {
		c.Redis = redisClient
		v := reflect.ValueOf(c).Elem().FieldByName("MFA")
		if !v.IsValid() {
			t.Fatal("Config.MFA missing")
		}
		v.FieldByName("Enabled").SetBool(enabled)
		v.FieldByName("Keys").Set(reflect.ValueOf(map[string]string{"one": base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))}))
		v.FieldByName("CurrentKeyID").SetString("one")
	})
	v := reflect.ValueOf(core).Elem().FieldByName("MFA")
	if !v.IsValid() {
		t.Fatal("Core.MFA missing")
	}
	if enabled && !v.IsNil() {
		found, err := core.MFA.Enabled(t.Context(), "missing")
		if err != nil || found {
			t.Fatalf("missing credential: enabled=%v error=%v", found, err)
		}
	}
	if v.IsNil() == enabled {
		t.Fatalf("MFA presence = %v", !v.IsNil())
	}
}
