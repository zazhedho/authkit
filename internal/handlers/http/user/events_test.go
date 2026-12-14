package user

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
	domainsession "github.com/zazhedho/authkit/internal/domain/session"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

type recordedEvents struct {
	kinds []string
	users []string
}

func (r *recordedEvents) Emit(_ context.Context, kind, user string) {
	r.kinds = append(r.kinds, kind)
	r.users = append(r.users, user)
}

func TestRegisterVetoFailsClosedWithoutExposingHookError(t *testing.T) {
	h := newUserHandlerForTest()
	h.BeforeRegister = func(context.Context, string) error { return errors.New("private hook detail") }
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/register", `{"name":"Jane Doe","email":"new@example.com","phone":"628123456789","password":"secret123"}`, nil)
	h.Register(ctx)
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "private hook detail") {
		t.Fatalf("unexpected response: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRegisterVetoReceivesNormalizedEmail(t *testing.T) {
	h := newUserHandlerForTest()
	var got string
	h.BeforeRegister = func(_ context.Context, email string) error { got = email; return nil }
	ctx, _ := newUserHandlerTestContext(t, http.MethodPost, "/register", `{"name":"Jane Doe","email":"New@Example.com","phone":"628123456789","password":"secret123"}`, nil)
	h.Register(ctx)
	if got != "new@example.com" {
		t.Fatalf("email = %q", got)
	}
}

func TestLoginAndPasswordChangeEmitEvents(t *testing.T) {
	h := newUserHandlerForTest()
	recorded := &recordedEvents{}
	h.Events = recorded
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/login", `{"email":"jane@example.com","password":"secret123"}`, nil)
	h.Login(ctx)
	if rec.Code != http.StatusOK || len(recorded.kinds) != 1 || recorded.kinds[0] != domainuser.Login || recorded.users[0] != "user-1" {
		t.Fatalf("login %d events %+v", rec.Code, recorded)
	}
	scope := domainauth.Scope{UserID: "user-1"}
	ctx, rec = newUserHandlerTestContext(t, http.MethodPost, "/change-password", `{"current_password":"secret123","new_password":"different123"}`, &scope)
	h.ChangePassword(ctx)
	if rec.Code != http.StatusOK || len(recorded.kinds) != 2 || recorded.kinds[1] != domainuser.PasswordChanged {
		t.Fatalf("change %d %s events %+v", rec.Code, rec.Body.String(), recorded)
	}
}

func TestRegisterEmitsEvent(t *testing.T) {
	h := newUserHandlerForTest()
	recorded := &recordedEvents{}
	h.Events = recorded
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/register", `{"name":"Jane Doe","email":"new@example.com","phone":"628123456789","password":"secret123"}`, nil)
	h.Register(ctx)
	if rec.Code != http.StatusCreated || len(recorded.kinds) != 1 || recorded.kinds[0] != domainuser.Register || recorded.users[0] != "user-1" {
		t.Fatalf("response %d events %+v", rec.Code, recorded)
	}
}

func TestLoginFailureEmitsEventWithoutIdentifier(t *testing.T) {
	h := newUserHandlerForTest()
	h.Service = &userServiceTestDouble{loginErr: errors.New("failed")}
	recorded := &recordedEvents{}
	h.Events = recorded
	ctx, _ := newUserHandlerTestContext(t, http.MethodPost, "/login", `{"email":"jane@example.com","password":"secret123"}`, nil)
	h.Login(ctx)
	if len(recorded.kinds) != 1 || recorded.kinds[0] != domainuser.LoginFailed || recorded.users[0] != "" {
		t.Fatalf("events %+v", recorded)
	}
}

func TestGoogleLoginFailureEmitsEvent(t *testing.T) {
	h := newUserHandlerForTest()
	h.Service = &userServiceTestDouble{googleErr: errors.New("failed")}
	recorded := &recordedEvents{}
	h.Events = recorded
	ctx, _ := newUserHandlerTestContext(t, http.MethodPost, "/google/login", `{"id_token":"dummy","nonce":"n-1"}`, nil)
	h.GoogleLogin(ctx)
	if len(recorded.kinds) != 1 || recorded.kinds[0] != domainuser.LoginFailed || recorded.users[0] != "" {
		t.Fatalf("events %+v", recorded)
	}
}

func TestLogoutEmitsSessionRevoked(t *testing.T) {
	h := newUserHandlerForTest()
	h.SessionSvc = &sessionServiceUserHandlerTestDouble{}
	recorded := &recordedEvents{}
	h.Events = recorded
	scope := domainauth.Scope{UserID: "user-1"}
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/logout", "", &scope)
	ctx.Set("token", "dummy")
	h.Logout(ctx)
	if rec.Code != http.StatusOK || len(recorded.kinds) != 1 || recorded.kinds[0] != domainuser.SessionRevoked || recorded.users[0] != "user-1" {
		t.Fatalf("status %d events %+v", rec.Code, recorded)
	}
}

func TestLogoutMissingSessionDoesNotEmitSessionRevoked(t *testing.T) {
	h := newUserHandlerForTest()
	h.SessionSvc = &sessionServiceUserHandlerTestDouble{destroyTokenErr: domainsession.ErrNotFound}
	recorded := &recordedEvents{}
	h.Events = recorded
	scope := domainauth.Scope{UserID: "user-1"}
	ctx, rec := newUserHandlerTestContext(t, http.MethodPost, "/logout", "", &scope)
	ctx.Set("token", "dummy")
	h.Logout(ctx)
	if rec.Code != http.StatusOK || len(recorded.kinds) != 0 {
		t.Fatalf("status %d events %+v", rec.Code, recorded)
	}
}
