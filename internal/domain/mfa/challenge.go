package mfa

import "time"

type Challenge struct {
	UserID    string
	AMR       []string
	AuthTime  time.Time
	JTI       string
	ExpiresAt time.Time
	IssuedAt  time.Time
}
