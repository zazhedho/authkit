package router

import (
	"context"
	"errors"
	"testing"
	"time"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	"github.com/zazhedho/authkit/internal/infrastructure/async"
)

type sinkFunc func(context.Context, domainuser.Event) error

func (f sinkFunc) Handle(ctx context.Context, e domainuser.Event) error { return f(ctx, e) }

func TestDeliveryUsesBoundedRunnerAndProducesDistinctEvents(t *testing.T) {
	r := async.New(1, time.Second)
	started := make(chan domainuser.Event, 1)
	release := make(chan struct{})
	d := newEventDelivery(r, sinkFunc(func(_ context.Context, e domainuser.Event) error {
		started <- e
		<-release
		return errors.New("private sink error")
	}))
	d.Emit(context.Background(), domainuser.Login, "user-1")
	first := <-started
	if first.ID == "" || first.Type != domainuser.Login || first.UserID != "user-1" || first.Time.IsZero() || len(first.Payload) != 0 {
		t.Fatalf("unexpected event: %+v", first)
	}
	d.Emit(context.Background(), domainuser.Login, "user-1")
	close(release)
	if err := r.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-started:
		t.Fatalf("full runner delivered event: %+v", e)
	default:
	}
	d.Emit(context.Background(), domainuser.Login, "user-1")
	second := <-started
	if second.ID == first.ID {
		t.Fatal("event IDs must differ")
	}
	if err := r.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestDeliveryContainsSinkPanic(t *testing.T) {
	r := async.New(1, time.Second)
	d := newEventDelivery(r, sinkFunc(func(context.Context, domainuser.Event) error { panic("private sink panic") }))
	d.Emit(context.Background(), domainuser.Login, "user-1")
	if err := r.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}
