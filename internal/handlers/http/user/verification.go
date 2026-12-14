package user

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/zazhedho/gokit"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

type verificationRequest struct {
	Email string `json:"email"`
	Code  string `json:"code"`
	Token string `json:"token"`
}

func (h *Handler) verificationEnabled(ctx *gin.Context) bool {
	id := gokit.RequestID(ctx)
	enabled, ok := h.configEnabled(ctx, id, "[UserHandler][EmailVerification]", h.Settings.Flags.EmailVerification, false)
	if !ok {
		return false
	}
	if !enabled || h.VerificationService == nil {
		ctx.JSON(http.StatusServiceUnavailable, gokit.ErrorResponse(http.StatusServiceUnavailable, gokit.MsgSomethingWrong, id, "email verification is unavailable"))
		return false
	}
	return true
}

func (h *Handler) SendEmailVerification(ctx *gin.Context) {
	if !h.verificationEnabled(ctx) {
		return
	}
	id := gokit.RequestID(ctx)
	var req verificationRequest
	if ctx.ShouldBindJSON(&req) != nil || domainuser.SanitizeEmail(req.Email) == "" {
		ctx.JSON(http.StatusBadRequest, gokit.ErrorResponse(http.StatusBadRequest, gokit.MsgSomethingWrong, id, "invalid request"))
		return
	}
	email := domainuser.SanitizeEmail(req.Email)
	h.runAsync(ctx, id, func(bg context.Context) {
		user, err := h.Service.GetUserByEmail(bg, email)
		if err == nil && user.ID != "" {
			_ = h.VerificationService.Send(bg, email)
		}
	})
	ctx.JSON(http.StatusOK, gokit.Response(http.StatusOK, "If the email is registered, verification instructions have been sent.", id, nil))
}

func (h *Handler) VerifyEmail(ctx *gin.Context) {
	if !h.verificationEnabled(ctx) {
		return
	}
	id := gokit.RequestID(ctx)
	var req verificationRequest
	if ctx.ShouldBindJSON(&req) != nil {
		ctx.JSON(http.StatusBadRequest, gokit.ErrorResponse(http.StatusBadRequest, gokit.MsgSomethingWrong, id, "invalid or expired verification"))
		return
	}
	email, err := h.VerificationService.Verify(ctx.Request.Context(), req.Email, req.Code, req.Token)
	if err != nil {
		ctx.JSON(http.StatusBadRequest, gokit.ErrorResponse(http.StatusBadRequest, gokit.MsgSomethingWrong, id, "invalid or expired verification"))
		return
	}
	marker, ok := h.Service.(interface {
		MarkEmailVerified(context.Context, string) error
	})
	if !ok || marker.MarkEmailVerified(ctx.Request.Context(), email) != nil {
		ctx.JSON(http.StatusInternalServerError, gokit.ErrorResponse(http.StatusInternalServerError, gokit.MsgSomethingWrong, id, "email verification failed"))
		return
	}
	ctx.JSON(http.StatusOK, gokit.Response(http.StatusOK, "Email verified successfully", id, nil))
}
