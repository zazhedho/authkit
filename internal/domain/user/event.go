package user

import "time"

type Event struct {
	ID      string         `json:"id"`
	Type    string         `json:"type"`
	UserID  string         `json:"user_id"`
	Time    time.Time      `json:"time"`
	Payload map[string]any `json:"payload,omitempty"`
}

const (
	Register        = "register"
	Login           = "login"
	LoginFailed     = "login_failed"
	PasswordChanged = "password_changed"
	EmailVerified   = "email_verified"
	MFAEnabled      = "mfa_enabled"
	MFADisabled     = "mfa_disabled"
	MFAReset        = "mfa_reset"
	SessionRevoked  = "session_revoked"
)
