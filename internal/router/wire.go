package router

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"time"

	"gorm.io/gorm"

	"github.com/zazhedho/authkit/internal/config"
	httpappconfig "github.com/zazhedho/authkit/internal/handlers/http/appconfig"
	httpaudit "github.com/zazhedho/authkit/internal/handlers/http/audit"
	httpmenu "github.com/zazhedho/authkit/internal/handlers/http/menu"
	"github.com/zazhedho/authkit/internal/handlers/http/middleware"
	httppermission "github.com/zazhedho/authkit/internal/handlers/http/permission"
	httprole "github.com/zazhedho/authkit/internal/handlers/http/role"
	httpsession "github.com/zazhedho/authkit/internal/handlers/http/session"
	httpuser "github.com/zazhedho/authkit/internal/handlers/http/user"
	"github.com/zazhedho/authkit/internal/infrastructure/async"
	cachepermission "github.com/zazhedho/authkit/internal/infrastructure/cache/permission"
	inframfa "github.com/zazhedho/authkit/internal/infrastructure/mfa"
	"github.com/zazhedho/authkit/internal/infrastructure/oidc"
	"github.com/zazhedho/authkit/internal/infrastructure/ratelimit"
	"github.com/zazhedho/authkit/internal/infrastructure/token"
	repositoryappconfig "github.com/zazhedho/authkit/internal/repositories/appconfig"
	repositoryaudit "github.com/zazhedho/authkit/internal/repositories/audit"
	repositoryauth "github.com/zazhedho/authkit/internal/repositories/auth"
	repositorycredential "github.com/zazhedho/authkit/internal/repositories/credential"
	repositorymenu "github.com/zazhedho/authkit/internal/repositories/menu"
	repositorymfatoken "github.com/zazhedho/authkit/internal/repositories/mfatoken"
	repositoryoidcreplay "github.com/zazhedho/authkit/internal/repositories/oidcreplay"
	repositoryotp "github.com/zazhedho/authkit/internal/repositories/otp"
	repositorypermission "github.com/zazhedho/authkit/internal/repositories/permission"
	repositoryreset "github.com/zazhedho/authkit/internal/repositories/reset"
	repositoryrole "github.com/zazhedho/authkit/internal/repositories/role"
	repositorysession "github.com/zazhedho/authkit/internal/repositories/session"
	repositoryuser "github.com/zazhedho/authkit/internal/repositories/user"
	"github.com/zazhedho/authkit/internal/router/module"
	serviceappconfig "github.com/zazhedho/authkit/internal/services/appconfig"
	serviceaudit "github.com/zazhedho/authkit/internal/services/audit"
	servicemenu "github.com/zazhedho/authkit/internal/services/menu"
	servicemfa "github.com/zazhedho/authkit/internal/services/mfa"
	serviceotp "github.com/zazhedho/authkit/internal/services/otp"
	servicepermission "github.com/zazhedho/authkit/internal/services/permission"
	servicereset "github.com/zazhedho/authkit/internal/services/reset"
	servicerole "github.com/zazhedho/authkit/internal/services/role"
	servicesession "github.com/zazhedho/authkit/internal/services/session"
	serviceuser "github.com/zazhedho/authkit/internal/services/user"
)

const (
	// asyncLimit caps the mail sends running after their responses.
	asyncLimit         = 16
	asyncTimeout       = 30 * time.Second
	mfaFreshnessWindow = 5 * time.Minute
)

// Core is the assembled kit: the Deps the modules mount from, plus the pieces
// the root facade exposes directly.
type Core struct {
	MFA        *servicemfa.Service
	Deps       module.Deps
	Tokens     *token.Tokens
	Middleware *middleware.Middleware
	Users      httpuser.Service
	Async      *async.Runner
	EventAsync *async.Runner
	Audit      AuditList
	AppConfig  AppConfigList
}

type optionalServices struct {
	loginMFA          httpuser.MFAService
	loginLimiter      ratelimit.LoginLimiter
	identifierLimiter ratelimit.LoginLimiter
	sessionSvc        httpuser.SessionService // stays a nil interface without Redis
	sessionRevoker    serviceuser.SessionRevoker
	sessionIndex      middleware.SessionIndex
	sessionHdlr       *httpsession.Handler
	otpSvc            httpuser.OTPService   // nil interface until Redis and a Mailer exist
	resetSvc          httpuser.ResetService // likewise
	verificationSvc   httpuser.VerificationService
}

// Wire builds every repository, service and handler without touching the
// database. It is one function, not a wire.go per module, because modules share
// services (audit, permission invalidator, sessions).
func Wire(cfg config.Config) (*Core, error) {
	tokens, err := token.New(token.Config{
		Key:        cfg.JWTKey,
		AppName:    cfg.AppName,
		AccessTTL:  cfg.AccessTokenTTL,
		RefreshTTL: cfg.RefreshTokenTTL,
	})
	if err != nil {
		return nil, fmt.Errorf("authkit: tokens: %w", err)
	}

	runner := async.New(asyncLimit, asyncTimeout)
	userRepo := repositoryuser.NewRepository(cfg.DB)
	credentialRepo := repositorycredential.NewRepository(cfg.DB)
	mfaService, err := newMFAService(cfg, tokens, credentialRepo, userRepo, runner)
	if err != nil {
		return nil, err
	}
	db := cfg.DB
	blacklistRepo := repositoryauth.NewRepository(db)
	roleRepo := repositoryrole.NewRepository(db)
	permissionRepo := repositorypermission.NewRepository(db)
	menuRepo := repositorymenu.NewRepository(db)

	invalidator := cachepermission.NewInvalidator(cfg.Redis)

	auditCore := serviceaudit.NewService(repositoryaudit.NewRepository(db))
	appConfigCore := serviceappconfig.NewService(repositoryappconfig.NewRepository(db))
	appConfigCore.SetBoolKeys(cfg.Flags.PublicRegistration, cfg.Flags.RegisterOTP, cfg.Flags.PasswordResetEmail, cfg.Flags.EmailVerification)
	auditSvc := AuditList{auditCore}
	appConfigSvc := AppConfigList{appConfigCore}

	eventRunner := async.New(asyncLimit, asyncTimeout)
	delivery := newEventDelivery(eventRunner, cfg.Events)

	optional := wireOptionalServices(cfg, mfaService, userRepo, auditSvc, delivery, runner)

	var emailChangeSender serviceuser.EmailVerificationSender
	if optional.verificationSvc != nil {
		emailChangeSender = emailChangeVerification{service: optional.verificationSvc, flags: appConfigSvc, key: cfg.Flags.EmailVerification}
	}
	userSvc := serviceuser.NewService(userRepo, blacklistRepo, roleRepo, permissionRepo, serviceuser.Options{
		Events:            delivery,
		BeforeRegister:    cfg.BeforeRegister,
		Credentials:       credentialRepo,
		Tokens:            tokens,
		PasswordPolicy:    cfg.PasswordPolicy,
		DefaultRole:       cfg.DefaultRole,
		PhoneLogin:        cfg.PhoneLogin,
		PermissionCache:   invalidator,
		Sessions:          optional.sessionRevoker,
		ReservedUsernames: cfg.ReservedUsernames,
		EmailVerification: emailChangeSender,
	})
	oidcUserSvc, err := newOIDCLoginAdapter(cfg, userSvc)
	if err != nil {
		return nil, err
	}

	// One cache serves permission sets and auth states.
	cache := cachepermission.New(cfg.Redis)
	authMiddleware, err := middleware.New(middleware.Dependencies{
		BlacklistRepo:      blacklistRepo,
		PermissionRepo:     permissionRepo,
		PermissionCache:    cache,
		Tokens:             tokens,
		PermissionCacheTTL: cfg.PermissionCacheTTL,
		Users:              userRepo,
		StateCache:         cache,
		Sessions:           optional.sessionIndex,
	})
	if err != nil {
		return nil, fmt.Errorf("authkit: middleware: %w", err)
	}
	return &Core{
		MFA:        mfaService,
		Tokens:     tokens,
		Middleware: authMiddleware,
		Users:      oidcUserSvc,
		Async:      runner,
		EventAsync: eventRunner,
		Audit:      auditSvc,
		AppConfig:  appConfigSvc,
		Deps: module.Deps{
			Auth:         authMiddleware.AuthMiddleware(),
			Can:          authMiddleware.PermissionMiddleware,
			RequireAAL2:  middleware.RequireAAL(2),
			RequireFresh: middleware.RequireFresh(mfaFreshnessWindow),
			RequireStepUpIfEnrolled: middleware.RequireStepUpIfEnrolled(
				cfg.MFA.Enabled,
				mfaEnrollment{service: mfaService},
				mfaFreshnessWindow,
			),
			RegisterLimit: registerRateLimit(cfg),
			AuthLimit:     authRateLimit(cfg),
			User: httpuser.New(oidcUserSvc, optional.sessionSvc, optional.loginLimiter, auditSvc, httpuser.Options{
				MFA:                 optional.loginMFA,
				Events:              delivery,
				BeforeRegister:      cfg.BeforeRegister,
				AppConfigService:    appConfigSvc,
				OTPService:          optional.otpSvc,
				ResetService:        optional.resetSvc,
				Tokens:              tokens,
				Async:               runner,
				IdentifierLimiter:   optional.identifierLimiter,
				VerificationService: optional.verificationSvc,
				Settings: httpuser.Settings{
					RequireVerifiedEmail: cfg.Verification.RequireVerifiedEmail,
					AppEnv:               cfg.AppEnv,
					EmailAppName:         cfg.EmailAppName,
					AccessTTL:            cfg.AccessTokenTTL,
					RefreshTTL:           cfg.RefreshTokenTTL,
					SessionMaxLifetime:   cfg.SessionMaxLifetime,
					FailClosedLimiters:   cfg.FailClosedLimiters,
					OTPCooldown:          cfg.OTP.Cooldown,
					ResetCooldown:        cfg.Reset.Cooldown,
					Flags:                httpuser.FlagKeys(cfg.Flags),
				},
			}),
			Role:       httprole.New(servicerole.NewService(roleRepo, permissionRepo, menuRepo, invalidator), auditSvc),
			Permission: httppermission.New(servicepermission.NewService(permissionRepo, invalidator), auditSvc),
			Menu:       httpmenu.New(servicemenu.NewService(menuRepo, permissionRepo), auditSvc),
			AppConfig:  httpappconfig.New(appConfigCore, auditSvc),
			Audit:      httpaudit.New(auditCore),
			Session:    optional.sessionHdlr,
		},
	}, nil
}

func newOIDCLoginAdapter(cfg config.Config, userSvc *serviceuser.Service) (*oidcLoginAdapter, error) {
	providers, err := config.ResolvedOIDCProviders(cfg)
	if err != nil {
		return nil, fmt.Errorf("authkit: OIDC providers: %w", err)
	}
	verifiers := make(map[string]oidcVerifier, len(providers))
	linkByEmail := make(map[string]bool, len(providers))
	for _, provider := range providers {
		verifier, err := oidc.NewVerifier(oidcProviderForVerifier(provider), oidcHTTPClient())
		if err != nil {
			return nil, fmt.Errorf("authkit: OIDC provider %q: %w", provider.Name, err)
		}
		verifiers[provider.Name] = verifier
		linkByEmail[provider.Name] = provider.LinkByEmail == nil || *provider.LinkByEmail
	}
	var replayStore oidcReplayStore
	if cfg.Redis != nil {
		replayStore = repositoryoidcreplay.NewRepository(cfg.Redis)
	} else if len(providers) != 0 {
		log.Printf("WARNING: OIDC replay protection is disabled because Redis is not configured")
	}
	return &oidcLoginAdapter{Service: userSvc, verifiers: verifiers, linkByEmail: linkByEmail, replayStore: replayStore}, nil
}

func newMFAService(cfg config.Config, tokens *token.Tokens, credentialRepo *repositorycredential.Repository, userRepo *repositoryuser.Repository, runner *async.Runner) (*servicemfa.Service, error) {
	if !cfg.MFA.Enabled {
		return nil, nil
	}
	if cfg.Redis == nil {
		return nil, errors.New("authkit: MFA requires Redis")
	}
	keys := make(map[string][]byte, len(cfg.MFA.Keys))
	for id, encoded := range cfg.MFA.Keys {
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, errors.New("authkit: invalid MFA key")
		}
		keys[id] = key
	}
	ring, err := inframfa.NewKeyRing(keys, cfg.MFA.CurrentKeyID)
	if err != nil {
		return nil, errors.New("authkit: invalid MFA key ring")
	}
	noticeMailer, _ := cfg.Mailer.(servicemfa.SecurityNoticeMailer)
	appName := cfg.EmailAppName
	if appName == "" {
		appName = cfg.AppName
	}
	service, err := servicemfa.NewService(servicemfa.Dependencies{Repository: credentialRepo, KeyRing: ring, TOTP: mfaCrypto{}, BackupCodes: mfaCrypto{}, Issuer: cfg.MFA.Issuer, Clock: time.Now, Notifier: mfaNotifier{users: userRepo, mailer: noticeMailer, appName: appName, runner: runner}, NotFound: gorm.ErrRecordNotFound, ChallengeTokens: mfaChallengeTokens{tokens}, ChallengeStore: repositorymfatoken.NewRepository(cfg.Redis), ChallengeUsers: mfaChallengeUsers{userRepo}})
	if err != nil {
		return nil, fmt.Errorf("authkit: MFA service: %w", err)
	}
	return service, nil
}

func wireOptionalServices(cfg config.Config, mfaService *servicemfa.Service, userRepo *repositoryuser.Repository, auditSvc AuditList, delivery *Delivery, runner *async.Runner) optionalServices {
	result := optionalServices{}
	if mfaService != nil {
		result.loginMFA = mfaService
	}
	// Without Redis: no limiters or sessions, and OTP/reset get nil deps. With
	// Redis but no Mailer only the limiters and sessions are active.
	if cfg.Redis == nil {
		return result
	}
	result.loginLimiter = ratelimit.NewRedisLoginLimiter(cfg.Redis, cfg.Login.Limit, cfg.Login.Window, cfg.Login.BlockDuration)
	result.identifierLimiter = ratelimit.NewRedisBackoffLimiter(cfg.Redis, cfg.Login.Limit, cfg.Login.Window, cfg.Login.BlockDuration)
	sessionRepo := repositorysession.NewRepository(cfg.Redis)
	sessions := servicesession.NewService(sessionRepo, cfg.RefreshTokenTTL)
	result.sessionSvc, result.sessionRevoker, result.sessionIndex = sessions, sessions, sessionRepo
	result.sessionHdlr = httpsession.New(sessions, auditSvc)
	result.sessionHdlr.Events = delivery
	wireOTPService(cfg, &result)
	wireResetService(cfg, &result)
	return result
}

func wireOTPService(cfg config.Config, result *optionalServices) {
	m := config.OTPSender(cfg)
	if m == nil {
		return
	}
	service := serviceotp.NewService(repositoryotp.NewRepository(cfg.Redis), m, serviceotp.Config(cfg.OTP))
	result.otpSvc = service
	if _, ok := m.(serviceotp.VerificationMailer); ok && cfg.Verification.Method == "code" {
		result.verificationSvc = verificationService{code: service}
	}
}

func wireResetService(cfg config.Config, result *optionalServices) {
	m := config.ResetSender(cfg)
	if m == nil {
		return
	}
	service := servicereset.NewService(repositoryreset.NewRepository(cfg.Redis), m, servicereset.Config{TTL: cfg.Reset.TTL, Cooldown: cfg.Reset.Cooldown, RateWindow: cfg.Reset.RateWindow, RateLimit: cfg.Reset.RateLimit, Secret: cfg.Reset.Secret, URLTemplate: cfg.Reset.URLTemplate, VerifyURLTemplate: cfg.Verification.URL})
	result.resetSvc = service
	if _, ok := m.(servicereset.VerificationMailer); ok && cfg.Verification.Method == "link" {
		result.verificationSvc = verificationService{link: service}
	}
}
