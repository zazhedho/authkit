package user

import (
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/zazhedho/gokit"

	domainaudit "github.com/zazhedho/authkit/internal/domain/audit"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

var errMFAResponse = errors.New("mfa response sent")

func (h *Handler) requireMFA(ctx *gin.Context, logID uuid.UUID, user domainuser.Users, amr []string, authTime time.Time) bool {
	if h.MFA == nil {
		return false
	}
	enabled, err := h.MFA.Enabled(ctx.Request.Context(), user.ID)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, gokit.InternalServerError(logID))
		return true
	}
	if !enabled {
		return false
	}
	token, err := h.MFA.IssueChallenge(ctx.Request.Context(), user.ID, amr, authTime)
	if err != nil || token == "" {
		ctx.JSON(http.StatusInternalServerError, gokit.InternalServerError(logID))
		return true
	}
	h.WriteAudit(ctx, domainaudit.AuditEvent{ActorUserID: user.ID, ActorRole: user.Role, Action: domainaudit.ActionLogin, Resource: "auth", ResourceID: user.ID, Status: domainaudit.StatusFailed, Message: "MFA required"})
	res := gokit.Forbidden(logID, "mfa_required")
	res.Error[0].Code = "mfa_required"
	res.Data = map[string]any{"error": "mfa_required", "mfa_token": token}
	ctx.JSON(http.StatusForbidden, res)
	return true
}
