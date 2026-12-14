package user

import "context"

func (h *Handler) emit(ctx context.Context, kind, userID string) {
	if h.Events != nil {
		h.Events.Emit(ctx, kind, userID)
	}
}

func (h *Handler) registrationAllowed(ctx context.Context, email string) (allowed bool) {
	if h.BeforeRegister == nil {
		return true
	}
	defer func() {
		if recover() != nil {
			allowed = false
		}
	}()
	return h.BeforeRegister(ctx, email) == nil
}
