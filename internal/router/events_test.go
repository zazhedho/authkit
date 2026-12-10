package router

import (
	"context"
	"errors"
	"testing"

	"github.com/zazhedho/authkit/internal/config"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

type testEventSink struct{ received chan domainuser.Event }

func (s testEventSink) Handle(_ context.Context, e domainuser.Event) error {
	s.received <- e
	return nil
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
	if err := core.Async.Close(context.Background()); err != nil {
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
