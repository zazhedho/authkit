package router

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/zazhedho/logus"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

type Delivery struct {
	runner Runner
	sink   Sink
}

func newEventDelivery(runner Runner, sink Sink) *Delivery {
	return &Delivery{runner: runner, sink: sink}
}

func (d *Delivery) Emit(ctx context.Context, kind, userID string) {
	if d == nil || d.sink == nil || d.runner == nil {
		return
	}
	id, err := uuid.NewRandom()
	if err != nil {
		logus.LogContextf(ctx, logus.LevelError, "events: could not generate event ID")
		return
	}
	e := domainuser.Event{ID: id.String(), Type: kind, UserID: userID, Time: time.Now().UTC()}
	d.runner.Go(ctx, func(bg context.Context) {
		defer func() {
			if recover() != nil {
				logus.LogContextf(bg, logus.LevelError, "events: sink panicked")
			}
		}()
		if d.sink.Handle(bg, e) != nil {
			logus.LogContextf(bg, logus.LevelError, "events: sink delivery failed")
		}
	})
}
