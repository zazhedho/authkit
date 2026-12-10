package middleware

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/zazhedho/gokit"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
)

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
		age := time.Since(scope.AuthTime)
		if scope.UserID == "" || scope.IsImpersonated || maxAge <= 0 || scope.AuthTime.IsZero() || age < 0 || age > maxAge {
			ctx.AbortWithStatusJSON(http.StatusForbidden, gokit.Forbidden(gokit.RequestID(ctx), gokit.MsgAccessDenied))
			return
		}
		ctx.Next()
	}
}
