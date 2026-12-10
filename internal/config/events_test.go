package config

import (
	"reflect"
	"testing"
)

func TestEventsConfigurationIsOptIn(t *testing.T) {
	typ := reflect.TypeOf(Config{})
	for _, name := range []string{"Events", "BeforeRegister"} {
		if _, ok := typ.FieldByName(name); !ok {
			t.Errorf("Config.%s is missing", name)
		}
	}
}
