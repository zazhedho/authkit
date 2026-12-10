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
	"github.com/zazhedho/logus"

	domainaudit "github.com/zazhedho/authkit/internal/domain/audit"
	domainmfa "github.com/zazhedho/authkit/internal/domain/mfa"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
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

func (h *Handler) LoginMFA(ctx *gin.Context) {
	logID := gokit.RequestID(ctx)
	var req dtouser.LoginMFA
	if ctx.ShouldBindJSON(&req) != nil || (req.Code == "") == (req.BackupCode == "") {
		ctx.JSON(http.StatusBadRequest, gokit.ErrorResponse(http.StatusBadRequest, gokit.MsgInvalidRequest, logID, "invalid request"))
		return
	}
	reject := func() { respondRefreshUnauthorized(ctx, logID, "invalid or expired") }
	reqCtx := ctx.Request.Context()
	challenge, err := h.MFA.RedeemChallenge(reqCtx, req.MFAToken)
	if err != nil {
		reject()
		return
	}
	user, err := h.Service.GetUserByID(reqCtx, challenge.UserID)
	if err != nil || user.ID == "" || user.DeletedAt.Valid {
		reject()
		return
	}
	method := "otp"
	if req.Code != "" {
		err = h.MFA.Verify(reqCtx, user.ID, req.Code)
	} else {
		method = "backup_code"
		err = h.MFA.VerifyBackup(reqCtx, user.ID, req.BackupCode)
	}
	if err != nil {
		var locked *domainmfa.LockedError
		if errors.As(err, &locked) {
			seconds := int(math.Ceil(time.Until(locked.RetryAfter).Seconds()))
			if seconds < 1 {
				seconds = 1
			}
			ctx.Header("Retry-After", strconv.Itoa(seconds))
			ctx.JSON(http.StatusTooManyRequests, gokit.ErrorResponse(http.StatusTooManyRequests, gokit.MsgSomethingWrong, logID, "Too many attempts"))
			return
		}
		if !errors.Is(err, domainmfa.ErrInvalidCode) {
			logus.LogContextf(ctx, logus.LevelError, "[UserHandler][LoginMFA] MFA verification failed")
		}
		reject()
		return
	}
	if err = h.MFA.CompleteChallenge(reqCtx, challenge); err != nil {
		reject()
		return
	}
	amr := make([]any, 0, len(challenge.AMR)+2)
	for _, factor := range challenge.AMR {
		amr = append(amr, factor)
	}
	amr = append(amr, "mfa", method)
	access, err := h.Tokens.GenerateFromRefresh(user.ID, user.Name, user.Role, issuedAfter(user), map[string]any{"auth_time": float64(time.Now().Unix()), "amr": amr}, false)
	if err != nil {
		respondStepFailed(ctx, logID, "[UserHandler][LoginMFA]", "GenerateJwt", errors.New("token generation failed"))
		return
	}
	claims, err := h.Tokens.Claims(access)
	if err != nil {
		respondStepFailed(ctx, logID, "[UserHandler][LoginMFA]", "ValidateLoginToken", errors.New("invalid login token"))
		return
	}
	refresh, err := h.Tokens.GenerateFromRefresh(user.ID, user.Name, user.Role, issuedAfter(user), claims, true)
	if err != nil {
		respondStepFailed(ctx, logID, "[UserHandler][LoginMFA]", "GenerateRefreshJwt", errors.New("token generation failed"))
		return
	}
	if err = h.createLoginSession(ctx, reqCtx, &user, access, refresh, "[UserHandler][LoginMFA]", 2); err != nil {
		respondStepFailed(ctx, logID, "[UserHandler][LoginMFA]", "SessionSvc.CreateSession", errors.New("session creation failed"))
		return
	}
	h.emit(reqCtx, domainuser.Login, user.ID)
	h.WriteAudit(ctx, domainaudit.AuditEvent{ActorUserID: user.ID, ActorRole: user.Role, Action: domainaudit.ActionLogin, Resource: "auth", ResourceID: user.ID, Status: domainaudit.StatusSuccess, Message: "MFA login"})
	ctx.JSON(http.StatusOK, gokit.Response(http.StatusOK, "success", logID, h.buildAuthTokenResponse(access, refresh)))
}
