package user

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/zazhedho/gokit"

	domainaudit "github.com/zazhedho/authkit/internal/domain/audit"
	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
	domainmfa "github.com/zazhedho/authkit/internal/domain/mfa"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	httpshared "github.com/zazhedho/authkit/internal/handlers/http/shared"
)

func mfaUserID(ctx *gin.Context, logID uuid.UUID) (string, bool) {
	userID := domainauth.FromContext(ctx.Request.Context()).UserID
	if userID == "" {
		httpshared.RespondUnauthorized(ctx, logID)
		return "", false
	}
	return userID, true
}

func (h *Handler) MFAStatus(ctx *gin.Context) {
	logID := gokit.RequestID(ctx)
	userID, ok := mfaUserID(ctx, logID)
	if !ok {
		return
	}
	enabled, err := h.MFA.Enabled(ctx.Request.Context(), userID)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, gokit.InternalServerError(logID))
		return
	}
	ctx.JSON(http.StatusOK, gokit.Response(http.StatusOK, "success", logID, map[string]bool{"enabled": enabled}))
}

func (h *Handler) SetupMFA(ctx *gin.Context) {
	logID := gokit.RequestID(ctx)
	userID, ok := mfaUserID(ctx, logID)
	if !ok {
		return
	}
	user, err := h.Service.GetUserByID(ctx.Request.Context(), userID)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, gokit.InternalServerError(logID))
		return
	}
	secret, uri, err := h.MFA.Setup(ctx.Request.Context(), userID, user.Email)
	if errors.Is(err, domainmfa.ErrMFAAlreadyEnabled) {
		ctx.JSON(http.StatusConflict, gokit.ErrorResponse(http.StatusConflict, gokit.MsgSomethingWrong, logID, "MFA is already enabled."))
		return
	}
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, gokit.InternalServerError(logID))
		return
	}
	ctx.JSON(http.StatusOK, gokit.Response(http.StatusOK, "success", logID, map[string]string{"secret": secret, "otpauth_uri": uri}))
}

func (h *Handler) ConfirmMFA(ctx *gin.Context) {
	logID := gokit.RequestID(ctx)
	userID, ok := mfaUserID(ctx, logID)
	if !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if ctx.ShouldBindJSON(&req) != nil || req.Code == "" {
		ctx.JSON(http.StatusBadRequest, gokit.ErrorResponse(http.StatusBadRequest, gokit.MsgInvalidRequest, logID, "invalid request"))
		return
	}
	codes, err := h.MFA.Confirm(ctx.Request.Context(), userID, req.Code)
	if err != nil {
		if respondMFALocked(ctx, logID, err) {
			return
		}
		if errors.Is(err, domainmfa.ErrInvalidCode) || errors.Is(err, domainmfa.ErrMFANotEnabled) {
			ctx.JSON(http.StatusBadRequest, gokit.ErrorResponse(http.StatusBadRequest, gokit.MsgSomethingWrong, logID, "MFA confirmation failed."))
			return
		}
		if errors.Is(err, domainmfa.ErrMFAAlreadyEnabled) {
			ctx.JSON(http.StatusConflict, gokit.ErrorResponse(http.StatusConflict, gokit.MsgSomethingWrong, logID, "MFA is already enabled."))
			return
		}
		ctx.JSON(http.StatusInternalServerError, gokit.InternalServerError(logID))
		return
	}
	scope := domainauth.FromContext(ctx.Request.Context())
	h.WriteAudit(ctx, domainaudit.AuditEvent{ActorUserID: userID, ActorRole: scope.Role, Action: domainaudit.ActionUpdate, Resource: "mfa", ResourceID: userID, Status: domainaudit.StatusSuccess, Message: "MFA enabled"})
	h.emit(ctx.Request.Context(), domainuser.MFAEnabled, userID)
	ctx.JSON(http.StatusOK, gokit.Response(http.StatusOK, "success", logID, map[string][]string{"backup_codes": codes}))
}

func (h *Handler) DisableMFA(ctx *gin.Context) {
	logID := gokit.RequestID(ctx)
	userID, ok := mfaUserID(ctx, logID)
	if !ok {
		return
	}
	var req struct {
		Password   string `json:"password"`
		Code       string `json:"code"`
		BackupCode string `json:"backup_code"`
	}
	if ctx.ShouldBindJSON(&req) != nil || req.Password == "" || (req.Code == "") == (req.BackupCode == "") {
		ctx.JSON(http.StatusBadRequest, gokit.ErrorResponse(http.StatusBadRequest, gokit.MsgInvalidRequest, logID, "invalid request"))
		return
	}
	key := "disable_mfa:" + userID
	if h.limitMFAPassword(ctx, logID, key, false) {
		return
	}
	if err := h.Service.VerifyPassword(ctx.Request.Context(), userID, req.Password); err != nil {
		if errors.Is(err, domainuser.ErrPasswordIncorrect) {
			if h.limitMFAPassword(ctx, logID, key, true) {
				return
			}
			ctx.JSON(http.StatusBadRequest, gokit.ErrorResponse(http.StatusBadRequest, gokit.MsgSomethingWrong, logID, "invalid credentials"))
			return
		}
		ctx.JSON(http.StatusInternalServerError, gokit.InternalServerError(logID))
		return
	}
	if req.Code != "" {
		err := h.MFA.Verify(ctx.Request.Context(), userID, req.Code)
		if err != nil {
			respondMFAVerificationFailure(ctx, logID, err)
			return
		}
	} else if err := h.MFA.VerifyBackup(ctx.Request.Context(), userID, req.BackupCode); err != nil {
		respondMFAVerificationFailure(ctx, logID, err)
		return
	}
	if err := h.MFA.Disable(ctx.Request.Context(), userID); err != nil {
		ctx.JSON(http.StatusInternalServerError, gokit.InternalServerError(logID))
		return
	}
	h.resetLoginLimiter(ctx, "[UserHandler][DisableMFA]", h.LoginLimiter, key)
	scope := domainauth.FromContext(ctx.Request.Context())
	h.WriteAudit(ctx, domainaudit.AuditEvent{ActorUserID: userID, ActorRole: scope.Role, Action: domainaudit.ActionUpdate, Resource: "mfa", ResourceID: userID, Status: domainaudit.StatusSuccess, Message: "MFA disabled"})
	h.emit(ctx.Request.Context(), domainuser.MFADisabled, userID)
	ctx.JSON(http.StatusOK, gokit.Response(http.StatusOK, "success", logID, map[string]bool{"disabled": true}))
}

func (h *Handler) RegenerateMFABackupCodes(ctx *gin.Context) {
	logID := gokit.RequestID(ctx)
	userID, ok := mfaUserID(ctx, logID)
	if !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if ctx.ShouldBindJSON(&req) != nil || req.Code == "" {
		ctx.JSON(http.StatusBadRequest, gokit.ErrorResponse(http.StatusBadRequest, gokit.MsgInvalidRequest, logID, "invalid request"))
		return
	}
	if err := h.MFA.Verify(ctx.Request.Context(), userID, req.Code); err != nil {
		respondMFAVerificationFailure(ctx, logID, err)
		return
	}
	codes, err := h.MFA.RegenerateBackupCodes(ctx.Request.Context(), userID)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, gokit.InternalServerError(logID))
		return
	}
	h.WriteAudit(ctx, domainaudit.AuditEvent{ActorUserID: userID, ActorRole: domainauth.FromContext(ctx.Request.Context()).Role, Action: domainaudit.ActionUpdate, Resource: "mfa", ResourceID: userID, Status: domainaudit.StatusSuccess, Message: "MFA backup codes regenerated"})
	ctx.JSON(http.StatusOK, gokit.Response(http.StatusOK, "success", logID, map[string][]string{"backup_codes": codes}))
}

func respondMFALocked(ctx *gin.Context, logID uuid.UUID, err error) bool {
	var locked *domainmfa.LockedError
	if !errors.As(err, &locked) {
		return false
	}
	seconds := int(math.Ceil(time.Until(locked.RetryAfter).Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	ctx.Header("Retry-After", strconv.Itoa(seconds))
	ctx.JSON(http.StatusTooManyRequests, gokit.ErrorResponse(http.StatusTooManyRequests, gokit.MsgSomethingWrong, logID, "Too many attempts"))
	return true
}

func respondMFAVerificationFailure(ctx *gin.Context, logID uuid.UUID, err error) {
	if !respondMFALocked(ctx, logID, err) {
		respondRefreshUnauthorized(ctx, logID, "invalid or expired")
	}
}

func (h *Handler) limitMFAPassword(ctx *gin.Context, logID uuid.UUID, key string, failed bool) bool {
	if h.LoginLimiter == nil {
		return false
	}
	var (
		blocked bool
		ttl     time.Duration
		err     error
	)
	if failed {
		blocked, ttl, err = h.LoginLimiter.RegisterFailure(ctx.Request.Context(), key)
	} else {
		blocked, ttl, err = h.LoginLimiter.IsBlocked(ctx.Request.Context(), key)
	}
	if err != nil {
		if h.Settings.FailClosedLimiters {
			ctx.JSON(http.StatusServiceUnavailable, gokit.ErrorResponse(http.StatusServiceUnavailable, gokit.MsgSomethingWrong, logID, "Service is temporarily unavailable."))
			return true
		}
		return false
	}
	if blocked {
		h.respondTooManyLoginAttempts(ctx, logID, ttl)
		return true
	}
	return false
}
