package session

import (
	"context"
	"net/http"
	"testing"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
	domainsession "github.com/zazhedho/authkit/internal/domain/session"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

type eventRecorder struct{ kind, user string }

func (r *eventRecorder) Emit(_ context.Context, kind, user string) { r.kind, r.user = kind, user }

func TestRevokingSessionEmitsEvent(t *testing.T) {
	h := New(&sessionServiceHandlerTestDouble{session: &domainsession.Session{SessionID: "session-1", UserID: "user-1"}}, nil)
	r := &eventRecorder{}
	h.Events = r
	response := performSessionRequest(http.MethodDelete, "/session/:session_id", "/session/session-1", h.RevokeSession, domainauth.New("user-1", "Jane", "viewer", nil))
	if response.Code != http.StatusOK || r.kind != domainuser.SessionRevoked || r.user != "user-1" {
		t.Fatalf("status %d event %+v", response.Code, r)
	}
}
