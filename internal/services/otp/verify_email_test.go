package otp

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/zazhedho/logus"
)

func TestVerifyEmailDeliveryErrorDoesNotLogMailerDetails(t *testing.T) {
	var out bytes.Buffer
	logus.SetOutput(&out)
	t.Cleanup(func() { logus.SetOutput(nil) })
	svc := NewService(newOTPRepoTestDouble(), &otpSenderTestDouble{err: errors.New("private-delivery-detail")}, otpTestConfig())
	err := svc.SendVerifyEmail(context.Background(), "jane@example.com")
	if err == nil {
		t.Fatal("expected delivery failure")
	}
	if strings.Contains(out.String(), "private-delivery-detail") || strings.Contains(err.Error(), "private-delivery-detail") {
		t.Fatal("mailer details escaped")
	}
}

func TestSendVerifyEmailRequiresAttemptLimit(t *testing.T) {
	cfg := otpTestConfig()
	cfg.MaxAttempts = 0
	svc := NewService(newOTPRepoTestDouble(), &otpSenderTestDouble{}, cfg)
	if err := svc.SendVerifyEmail(context.Background(), "jane@example.com"); err == nil {
		t.Fatal("verification must fail closed without an attempt limit")
	}
}
