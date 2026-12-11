// Package user mounts the user routes. Alias routeruser.
package user

import (
	"errors"

	"github.com/gin-gonic/gin"

	"github.com/zazhedho/authkit/internal/router/module"
)

// Register mounts the user routes under r.
func Register(r gin.IRouter, d module.Deps) error {
	if d.User == nil {
		return errors.New("router: the user handler is missing")
	}
	if d.RequireStepUpIfEnrolled == nil {
		return errors.New("router: MFA step-up middleware is missing")
	}
	h := d.User
	if h.MFA != nil && (d.RequireAAL2 == nil || d.RequireFresh == nil) {
		return errors.New("router: MFA assurance middleware is missing")
	}

	user := r.Group("/user")
	{
		user.GET("/register/status", h.GetRegisterStatus)
		user.POST("/register", d.RegisterLimit, h.Register)
		user.POST("/register/otp/send", d.RegisterLimit, h.SendRegisterOTP)
		user.POST("/login", d.AuthLimit, h.Login)
		if h.MFA != nil {
			user.POST("/login/mfa", d.AuthLimit, h.LoginMFA)
		}
		user.POST("/google/login", d.AuthLimit, h.GoogleLogin)
		user.POST("/oidc/:provider/login", d.AuthLimit, h.OIDCLogin)
		user.POST("/refresh-token", d.AuthLimit, h.RefreshToken)
		user.POST("/forgot-password", d.AuthLimit, h.ForgotPassword)
		user.POST("/reset-password", d.AuthLimit, h.ResetPassword)
		user.POST("/verify-email/send", d.AuthLimit, h.SendEmailVerification)
		user.POST("/verify-email", d.AuthLimit, h.VerifyEmail)

		userPriv := user.Group("").Use(d.Auth)
		{
			if h.MFA != nil {
				userPriv.GET("/mfa", h.MFAStatus)
				userPriv.POST("/mfa/totp/setup", d.RequireFresh, h.SetupMFA)
				userPriv.POST("/mfa/totp/confirm", d.RequireFresh, h.ConfirmMFA)
				userPriv.DELETE("/mfa/totp", d.RequireAAL2, d.RequireFresh, h.DisableMFA)
				userPriv.POST("/mfa/backup-codes/regenerate", d.RequireAAL2, d.RequireFresh, h.RegenerateMFABackupCodes)
				userPriv.POST("/:id/mfa/reset", d.Can("users", "update"), d.RequireStepUpIfEnrolled, h.ResetMFAByAdmin)
			}
			userPriv.POST("/logout", h.Logout)
			userPriv.GET("", h.GetUserByAuth)
			userPriv.GET("/:id", d.Can("users", "view"), h.GetUserByID)
			userPriv.POST("/:id/impersonate", d.Can("users", "impersonate"), d.RequireStepUpIfEnrolled, h.ImpersonateUser)
			userPriv.POST("/stop-impersonation", h.StopImpersonation)
			userPriv.PUT("", d.RequireStepUpIfEnrolled, h.Update)
			userPriv.PUT("/:id", d.Can("users", "update"), d.RequireStepUpIfEnrolled, h.UpdateUserByID)
			userPriv.PUT("/change/password", d.AuthLimit, d.RequireStepUpIfEnrolled, h.ChangePassword)
			userPriv.DELETE("", d.RequireStepUpIfEnrolled, h.Delete)
			userPriv.DELETE("/:id", d.Can("users", "delete"), d.RequireStepUpIfEnrolled, h.DeleteUserByID)

			// Admin create user endpoint (with role selection)
			userPriv.POST("", d.Can("users", "create"), d.RequireStepUpIfEnrolled, h.AdminCreateUser)
		}
	}

	r.GET("/users", d.Auth, d.Can("users", "list"), h.GetAllUsers)
	return nil
}
