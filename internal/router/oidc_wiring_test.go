package router

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"github.com/zazhedho/authkit/internal/config"
)

func TestOIDCWiringWarnsOnceWhenRedisIsMissing(t *testing.T) {
	previous := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })
	newCore(t, func(cfg *config.Config) {
		cfg.OIDC = []config.OIDCProvider{
			{Name: "work-id", Issuer: "https://issuer.example", ClientIDs: []string{"client-a"}},
			{Name: "partner-id", Issuer: "https://partner.example", ClientIDs: []string{"client-b"}},
		}
	})
	if got := strings.Count(output.String(), "OIDC replay protection is disabled"); got != 1 {
		t.Fatalf("warning count=%d output=%q, want one warning", got, output.String())
	}
}
