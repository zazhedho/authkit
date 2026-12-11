package middleware

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/zazhedho/gokit"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
)

type MFAEnrollment interface {
	Enabled(context.Context, string) (bool, error)
}

func RequireAAL(level int) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		scope := domainauth.FromContext(ctx.Request.Context())
		if scope.UserID == "" || scope.IsImpersonated || level < 1 || level > 2 || scope.AAL < level {
			ctx.AbortWithStatusJSON(http.StatusForbidden, gokit.Forbidden(gokit.RequestID(ctx), gokit.MsgAccessDenied))
			return
		}
		ctx.Next()
	}
}

func RequireFresh(maxAge time.Duration) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		scope := domainauth.FromContext(ctx.Request.Context())
		if scope.UserID == "" || scope.IsImpersonated || !freshAuthTime(scope.AuthTime, maxAge) {
			ctx.AbortWithStatusJSON(http.StatusForbidden, gokit.Forbidden(gokit.RequestID(ctx), gokit.MsgAccessDenied))
			return
		}
		ctx.Next()
	}
}

func RequireStepUpIfEnrolled(mfaEnabled bool, enrollment MFAEnrollment, maxAge time.Duration) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		if !mfaEnabled {
			ctx.Next()
			return
		}
		scope := domainauth.FromContext(ctx.Request.Context())
		if scope.UserID == "" {
			respondStepUpRequired(ctx)
			return
		}
		if enrollment == nil {
			respondMFAStatusUnavailable(ctx)
			return
		}
		enrolled, err := enrollment.Enabled(ctx.Request.Context(), scope.UserID)
		if err != nil {
			respondMFAStatusUnavailable(ctx)
			return
		}
		if !enrolled {
			ctx.Next()
			return
		}
		if scope.IsImpersonated || scope.AAL < 2 || !freshAuthTime(scope.AuthTime, maxAge) {
			respondStepUpRequired(ctx)
			return
		}
		ctx.Next()
	}
}

func freshAuthTime(authTime time.Time, maxAge time.Duration) bool {
	if authTime.IsZero() || maxAge <= 0 {
		return false
	}
	age := time.Since(authTime)
	return age >= 0 && age <= maxAge
}

func respondStepUpRequired(ctx *gin.Context) {
	ctx.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "step_up_required"})
}

func respondMFAStatusUnavailable(ctx *gin.Context) {
	logID := gokit.RequestID(ctx)
	ctx.AbortWithStatusJSON(http.StatusServiceUnavailable, gokit.ErrorResponse(http.StatusServiceUnavailable, gokit.MsgSomethingWrong, logID, "Service is temporarily unavailable."))
}
