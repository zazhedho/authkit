package router

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/zazhedho/authkit/internal/config"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	httpuser "github.com/zazhedho/authkit/internal/handlers/http/user"
)

type resetUser struct{ httpuser.Service }

func (resetUser) GetUserByEmail(context.Context, string) (domainuser.Users, error) {
	return domainuser.Users{ID: "user-1"}, nil
}

type resetMail struct {
	httpuser.ResetService
	sent chan struct{}
}

func (r resetMail) RequestReset(context.Context, string, string) error {
	close(r.sent)
	return nil
}

type enabledFlag struct{}

func (enabledFlag) IsEnabled(context.Context, string, bool) (bool, error) { return true, nil }

type testEventSink struct{ received chan domainuser.Event }

func (s testEventSink) Handle(_ context.Context, e domainuser.Event) error {
	s.received <- e
	return nil
}

func TestBlockedEventsDoNotDropMail(t *testing.T) {
	started := make(chan struct{}, asyncLimit)
	release := make(chan struct{})
	core, _ := newCore(t, func(c *config.Config) {
		c.Events = sinkFunc(func(context.Context, domainuser.Event) error {
			started <- struct{}{}
			<-release
			return nil
		})
	})
	defer close(release)
	for i := 0; i < asyncLimit; i++ {
		core.Deps.User.Events.Emit(context.Background(), domainuser.Login, "user-1")
	}
	for i := 0; i < asyncLimit; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("event did not start")
		}
	}
	mailSent := make(chan struct{})
	core.Deps.User.Service = resetUser{core.Deps.User.Service}
	core.Deps.User.ResetService = resetMail{sent: mailSent}
	core.Deps.User.AppConfigService = enabledFlag{}
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/forgot-password", strings.NewReader(`{"email":"user@example.com"}`))
	core.Deps.User.ForgotPassword(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("forgot password status %d", rec.Code)
	}
	select {
	case <-mailSent:
	case <-time.After(time.Second):
		t.Fatal("mail send did not run")
	}
}

func TestWireConnectsEventsAndRegistrationVeto(t *testing.T) {
	sink := testEventSink{received: make(chan domainuser.Event, 1)}
	core, _ := newCore(t, func(c *config.Config) {
		c.Events = sink
		c.BeforeRegister = func(context.Context, string) error { return errors.New("rejected") }
	})
	if core.Deps.User.Events == nil || core.Deps.User.BeforeRegister == nil {
		t.Fatal("event dependencies were not wired")
	}
	core.Deps.User.Events.Emit(context.Background(), domainuser.Register, "user-1")
	if err := core.EventAsync.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-sink.received:
		if e.UserID != "user-1" {
			t.Fatal(e)
		}
	default:
		t.Fatal("event not delivered")
	}
}
