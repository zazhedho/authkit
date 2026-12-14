package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestFromEnvReadsOIDCProviders(t *testing.T) {
	clearLegacyEnv(t)
	t.Setenv("OIDC_PROVIDERS", `[{"name":"work-id","issuer":"https://id.example.test/tenant","client_ids":["client-a"],"algs":["ES256"],"hosted_domain":"example.test"}]`)

	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	want := []OIDCProvider{{Name: "work-id", Issuer: "https://id.example.test/tenant", ClientIDs: []string{"client-a"}, Algs: []string{"ES256"}, HostedDomain: "example.test"}}
	if !reflect.DeepEqual(cfg.OIDC, want) {
		t.Fatalf("OIDC = %#v, want %#v", cfg.OIDC, want)
	}
}

func TestFromEnvReadsOIDCLinkByEmailFalse(t *testing.T) {
	clearLegacyEnv(t)
	t.Setenv("OIDC_PROVIDERS", `[{"name":"work-id","issuer":"https://id.example.test","client_ids":["client-a"],"link_by_email":false}]`)

	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.OIDC) != 1 || cfg.OIDC[0].LinkByEmail == nil || *cfg.OIDC[0].LinkByEmail {
		t.Fatalf("OIDC link_by_email = %#v, want explicit false", cfg.OIDC)
	}
}

func TestFromEnvRejectsInvalidOIDCProvidersJSON(t *testing.T) {
	for _, raw := range []string{"", "   ", "{", "null", `{ "name": "work-id" }`, `["work-id"]`} {
		t.Run(raw, func(t *testing.T) {
			clearLegacyEnv(t)
			t.Setenv("OIDC_PROVIDERS", raw)
			if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), "OIDC_PROVIDERS") {
				t.Fatalf("FromEnv error = %v, want OIDC_PROVIDERS parse error", err)
			}
		})
	}
}

func TestValidateOIDCProviders(t *testing.T) {
	valid := OIDCProvider{Name: "work-id", Issuer: "https://id.example.test/tenant", ClientIDs: []string{"client-a"}}
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"invalid name", func(c *Config) { c.OIDC[0].Name = "Work ID" }},
		{"duplicate name", func(c *Config) { c.OIDC = append(c.OIDC, c.OIDC[0]) }},
		{"http issuer", func(c *Config) { c.OIDC[0].Issuer = "http://id.example.test" }},
		{"issuer userinfo", func(c *Config) { c.OIDC[0].Issuer = "https://user@id.example.test" }},
		{"issuer query", func(c *Config) { c.OIDC[0].Issuer = "https://id.example.test?tenant=1" }},
		{"issuer empty query", func(c *Config) { c.OIDC[0].Issuer = "https://id.example.test?" }},
		{"issuer fragment", func(c *Config) { c.OIDC[0].Issuer = "https://id.example.test#tenant" }},
		{"no client ids", func(c *Config) { c.OIDC[0].ClientIDs = nil }},
		{"blank client ids", func(c *Config) { c.OIDC[0].ClientIDs = []string{"  "} }},
		{"unsupported algorithm", func(c *Config) { c.OIDC[0].Algs = []string{"HS256"} }},
		{"explicit google conflicts with legacy ids", func(c *Config) {
			c.OIDC[0] = OIDCProvider{Name: "google", Issuer: "https://accounts.google.com", ClientIDs: []string{"client-a"}}
			c.GoogleClientIDs = []string{"legacy-client"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.OIDC = []OIDCProvider{valid}
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate returned nil, want OIDC configuration error")
			}
		})
	}
	for _, alg := range []string{"RS256", "ES256"} {
		t.Run("accepts "+alg, func(t *testing.T) {
			cfg := validConfig()
			cfg.OIDC = []OIDCProvider{{Name: "work-id", Issuer: "https://id.example.test", ClientIDs: []string{"client-a"}, Algs: []string{alg}}}
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
	if err := validConfig().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateOIDCProviderNameRules(t *testing.T) {
	for _, name := range []string{"a", "work_id-7", "a" + strings.Repeat("b", 31)} {
		t.Run("valid/"+name, func(t *testing.T) {
			cfg := validConfig()
			cfg.OIDC = []OIDCProvider{{Name: name, Issuer: "https://id.example.test", ClientIDs: []string{"client-a"}}}
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, name := range []string{"", "_work", "-work", "Work", strings.Repeat("a", 33)} {
		t.Run("invalid/"+name, func(t *testing.T) {
			cfg := validConfig()
			cfg.OIDC = []OIDCProvider{{Name: name, Issuer: "https://id.example.test", ClientIDs: []string{"client-a"}}}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("Validate accepted provider name %q", name)
			}
		})
	}
}

func TestResolvedOIDCProvidersDefaultsAlgorithmsAndDropsBlankClientIDs(t *testing.T) {
	cfg := Config{OIDC: []OIDCProvider{{Name: "work-id", Issuer: "https://id.example.test", ClientIDs: []string{" ", "client-a"}}}}
	providers, err := ResolvedOIDCProviders(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(providers) != 1 || !reflect.DeepEqual(providers[0].ClientIDs, []string{"client-a"}) || !reflect.DeepEqual(providers[0].Algs, []string{"RS256"}) {
		t.Fatalf("resolved providers = %#v", providers)
	}
}

func TestResolvedOIDCProvidersAddsImplicitGoogle(t *testing.T) {
	cfg := Config{GoogleClientIDs: []string{"client-a", "client-b"}}
	providers, err := ResolvedOIDCProviders(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []OIDCProvider{{Name: "google", Issuer: "https://accounts.google.com", ClientIDs: []string{"client-a", "client-b"}, Algs: []string{"RS256"}}}
	if !reflect.DeepEqual(providers, want) {
		t.Fatalf("providers = %#v, want %#v", providers, want)
	}
	if providers[0].LinkByEmail != nil {
		t.Fatalf("implicit Google link_by_email = %v, want nil default", *providers[0].LinkByEmail)
	}
}
