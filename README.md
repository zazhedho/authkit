# authkit

Users, JWT authentication, sessions, RBAC, menus, audit trails and runtime app configuration for gin + GORM/Postgres services, as one importable Go module.

## Features

- Registration and login with email or phone and password, plus OIDC sign-in.
- Email verification by code or link, optional unique usernames, and a configurable password policy with a breach check.
- TOTP multi-factor authentication with backup codes, assurance levels and step-up for sensitive routes.
- Generic OIDC login for providers you allow-list (Google included), with single-use ID tokens and optional email linking.
- An async event sink for login, registration, MFA and session events.
- HS256 JWT access and refresh tokens with rotation, logout and a token blacklist.
- Optional registration OTP and password reset by e-mail (Redis and SMTP).
- Per-IP and per-account login throttling, register and auth-route rate limits, and Redis-backed session management.
- Roles, permissions and menus, with middleware to protect your own routes.
- User impersonation for support staff, with the original identity audited.
- Audit trail for every change, and an `AuditWriter` for your own handlers.
- Runtime feature flags stored in the database (`app_configs`).
- Embedded SQL migrations with their own version table, and a SQL generator for new modules.
- A ready-made HTTP route set, mounted on any gin router group.

## Install

```sh
go get github.com/zazhedho/authkit
```

Requires Go 1.27 (the `go` line of `go.mod`).

| Dependency | Needed for |
|---|---|
| PostgreSQL 13 or newer (required) | all data; migrations use `gen_random_uuid()` |
| Redis (`redis.UniversalClient`, optional; a plain `*redis.Client` works) | login limiter, register limiter, sessions, permission cache, OTP, e-mail password reset |
| SMTP (optional) | OTP and password reset e-mail; with Redis only, those two stay inactive |

Without Redis the module still works, but there is no login or register rate limiting, no session routes, and no OTP or e-mail password reset. `New` logs a warning in that case.

## Quick start

A complete service with Postgres only. Set `APP_NAME`, `JWT_KEY` (at least 32 characters) and `DATABASE_URL`, and optionally `APP_ENV`.

```go
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/zazhedho/authkit"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func main() {
	cfg, err := authkit.ConfigFromEnv() // the error names unparsable authkit variables
	if err != nil {
		log.Fatal(err)
	}

	db, err := gorm.Open(postgres.Open(os.Getenv("DATABASE_URL")), &gorm.Config{})
	if err != nil {
		log.Fatal(err)
	}
	cfg.DB = db

	kit, err := authkit.New(cfg) // validates the config; never touches the database
	if err != nil {
		log.Fatal(err)
	}
	if err := kit.Migrate(context.Background()); err != nil { // before your own migrations
		log.Fatal(err)
	}

	r := gin.New()
	r.Use(gin.Recovery(), authkit.RequestLogger())
	// The limiters and audit trail use the client IP; see Security notes.
	if err := r.SetTrustedProxies(nil); err != nil {
		log.Fatal(err)
	}

	api := r.Group("/api")
	if err := kit.Mount(api); err != nil { // /api/user/login, /api/roles, ...
		log.Fatal(err)
	}

	// Your own routes: any signed-in user, then one that holds trips:list.
	api.GET("/me", kit.Auth(), func(c *gin.Context) {
		scope := authkit.ScopeFrom(c.Request.Context())
		c.JSON(http.StatusOK, gin.H{"id": scope.UserID, "role": scope.Role})
	})
	api.GET("/trips", kit.Auth(), kit.Can("trips", "list"), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"trips": []string{}})
	})

	srv := &http.Server{Addr: ":8080", Handler: r, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	// Stop the server first, then let in-flight mail sends finish. The sends
	// run on a bounded pool: work offered while it is full, or after Close, is
	// dropped and logged, never queued.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Print(err)
	}
	if err := kit.Close(ctx); err != nil {
		log.Print(err)
	}
}
```

Order matters: `New`, then `Migrate`, then your own migrations (they may reference `users` and `roles`), then `Mount`. Call `Mount` once per group; mounting twice makes gin panic on duplicate routes.

No user is seeded. Register one, then promote it:

```sql
UPDATE users
SET role = 'superadmin', role_id = (SELECT id FROM roles WHERE name = 'superadmin')
WHERE email = 'you@example.com';
```

The superadmin passes every `Can` and `Role` check, so `/api/trips` works for it even before a `trips` permission exists; see [Migrations](#migrations-and-module-seed) to add one.

Add Redis and a mailer to the `Config` before `New`:

```go
package main

import (
	"github.com/redis/go-redis/v9"
	"github.com/zazhedho/authkit"
)

func withRedisAndMailer(cfg authkit.Config) (authkit.Config, error) {
	cfg.Redis = redis.NewClient(&redis.Options{Addr: "localhost:6379"})

	mailer, err := authkit.NewBrevoMailer(authkit.BrevoConfig{
		Host: "smtp-relay.brevo.com", // Host, Pass and From are required
		Port: 587,                    // default 587
		User: "login",                // default "apikey"
		Pass: "smtp-key",
		From: "no-reply@example.com",
	})
	if err != nil {
		return cfg, err
	}
	cfg.Mailer = mailer

	// Required once both Redis and a Mailer are set. Long random values.
	cfg.OTP.Secret = "..."
	cfg.Reset.Secret = "..."
	return cfg, nil
}

func main() {}
```

## Usage

### Authentication flows

Send the access token as `Authorization: Bearer <token>`. Token responses carry `access_token`, `token_type`, `expires_in` (seconds), `expires_in_hours` (whole hours, 0 below one hour) and, where a refresh token is issued, `refresh_token` and `refresh_expires_in_hours`.

- **Register.** `POST /user/register` with `name`, `email`, `phone`, `password` (8 to 64 characters with a lowercase letter, an uppercase letter, a digit and a symbol) and `otp_code`. The user gets `Config.DefaultRole`. It is allowed while the `auth.public_registration_enabled` flag is on (the default); otherwise it answers 403. `GET /user/register/status` reports `enabled`, `otp_enabled` and `otp_cooldown`. A taken e-mail or phone answers `409`, which reveals that it exists; see Security notes.
- **Registration OTP.** When the `auth.register_otp_enabled` flag is on, call `POST /user/register/otp/send` with `email` first; the 6 digit code is then required as `otp_code` on register. Needs Redis, a mailer and `OTP.Secret`; otherwise those routes answer 503.
- **Login.** `POST /user/login` with `identifier` (e-mail or phone, or the older `email` field) and `password`; the route has the per-IP `AuthRate` limit. Failures are counted per client IP and identifier, and after `Login.Limit` failures within `Login.Window` that pair is blocked for `Login.BlockDuration` (429 with `Retry-After`). Failures are also counted per identifier across all clients, but there the answer is a backoff, not a lockout: past `Login.Limit` each further failure delays that identifier for twice as long (1 s, 2 s, 4 s, ... up to `Login.BlockDuration`), so five requests from anywhere cannot lock a victim out. Needs Redis for the counters; the per-IP limit needs it too.
- **OIDC.** `POST /user/oidc/:provider/login` with `id_token` and `nonce`. Configure providers with `Config.OIDC` or `OIDC_PROVIDERS`. A first-time user is registered only while public registration is on. `POST /user/google/login` remains an alias for provider `google`.
- **Refresh.** `POST /user/refresh-token` with `refresh_token` issues a new pair and rotates. With Redis the session index is the one mechanism: the old token is claimed once, and a replay of a rotated token, or the loser of two concurrent rotations, revokes the whole session (its access tokens stop working too). Without Redis the blacklist claims each refresh token once.
- **Logout.** `POST /user/logout` blacklists the presented access token and destroys its session. An optional JSON body `{"refresh_token": "..."}` also blacklists that refresh token (only when it belongs to the caller). A session that cannot be destroyed or a token that cannot be blacklisted is an error, not a silent success.
- **Passwords.** `PUT /user/change/password` takes `current_password` and `new_password`. It has the per-IP `AuthRate` limit, and wrong current passwords are also counted per user (the `Login.Limit` pair rule, keyed by user). The new hash and the token cut-off are written in one statement, so every older token ends, and the response carries a fresh `access_token` and `refresh_token` (plus the `user`) issued after the cut-off. With Redis only the caller's session survives, re-issued with the new tokens. With the `auth.password_reset_email_enabled` flag on, `POST /user/forgot-password` with `email` mails a reset token (Redis, a mailer and `Reset.Secret` required). It always answers the same `200`, whether or not the e-mail is registered, throttled, deliverable or the flag is off; lookup, throttling and delivery run after the response on a bounded worker pool (work beyond its capacity is dropped and logged) and only log. `POST /user/reset-password` takes `token` and `new_password`: the password is validated first, the token is then consumed once, and the new password and the token cut-off are written in one statement and all sessions end. If the update fails the token is put back so the link can be retried. If `Reset.URLTemplate` is set, the mail links to it: `{token}` is replaced, otherwise `?token=` (or `&token=`) is appended.
- **Sessions** (Redis only). `GET /user/sessions` lists the caller's sessions, `DELETE /user/session/:session_id` revokes one, `POST /user/sessions/revoke-others` revokes all but the current one.
- **Admin-created users.** `POST /user` (`users:create`) takes a `role`; assigning one needs `users:assign_role`.

### Email verification

Enable the boolean app-config key `auth.email_verification_enabled` (missing or inactive defaults to false). Override its name with `Config.Flags.EmailVerification` or `CONFIG_EMAIL_VERIFICATION`. Verification needs Redis and a compatible mailer. Both routes use the per-IP `AuthRate` limiter when Redis is configured and return 503 when the feature or service is unavailable.

`POST /user/verify-email/send` accepts `{"email":"user@example.com"}` and returns the same response for registered and unknown addresses. `POST /user/verify-email` accepts `email` and `code` for code verification, or `token` for link verification. A valid credential marks the email verified and can be used once. Invalid credentials return a generic error.

Choose `Verification.Method` with `VERIFICATION_METHOD`: `code` (default) uses `OTP.Secret`, `OTP.TTL`, `OTP.Cooldown`, `OTP.RateLimit`, `OTP.RateWindow` and `OTP.MaxAttempts`. `link` uses the corresponding `Reset.Secret`, `Reset.TTL`, `Reset.Cooldown`, `Reset.RateLimit` and `Reset.RateWindow` settings. Link mode requires `Verification.URL` (`VERIFICATION_URL`); `{token}` is replaced, or a `token` query parameter is appended. Secrets must contain at least 32 characters. The built-in Brevo mailer supports both methods. A custom OTP mailer must also implement `SendVerifyEmail(context.Context, string, string, string, time.Duration) error` for code mode; a custom reset mailer must implement `SendVerifyEmailLink(context.Context, string, string, string, string, time.Duration) error` for link mode.

Set `Verification.RequireVerifiedEmail` or `REQUIRE_VERIFIED_EMAIL=true` to require verification for local password login while the app-config flag is enabled. Correct credentials for an unverified email return 403 with `email_not_verified`; wrong credentials keep the generic failure. This applies to email and enabled phone login. OIDC login marks the current email verified only when it matches the provider-verified email. Changing an email clears its verified timestamp, revokes existing tokens and ends sessions; when verification is enabled, a verification message is sent to the new address.

### OIDC login

`Config.OIDC` is an allow-list. Each provider has a lowercase `Name`, exact HTTPS `Issuer`, one or more `ClientIDs`, optional `Algs`, optional `HostedDomain`, and optional `LinkByEmail` (default `true`). Empty `Algs` defaults to `RS256`; supported algorithms are `RS256` and `ES256`.

`OIDC_PROVIDERS` accepts a JSON array with lowercase keys:

```json
[{"name":"work-id","issuer":"https://id.example.test","client_ids":["client-a"],"algs":["RS256"],"hosted_domain":"","link_by_email":false}]
```

Set `link_by_email` to `false` for providers whose email ownership you do not fully control. A verified matching email will not link an unlinked identity to an existing account; the user must sign in with that account's existing method. Omit the key to keep the current linking behavior.

Invalid JSON or provider configuration fails startup. Generate a fresh nonce in the client login flow and send it with the ID token. The nonce is required and must match the token claim. The host application owns the authorization-code flow; authkit verifies the ID token.

OIDC identities are stored in `user_credentials` as `type=oidc`, keyed by issuer and subject. Email is trusted only when the provider marks it verified. `GoogleClientIDs` or `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_IDS` adds the implicit `google` provider at `https://accounts.google.com` with `RS256`; do not combine those inputs with an explicit provider named `google`. The Google route accepts the same `{ "id_token": "...", "nonce": "..." }` body.

ID tokens are single-use when Redis is configured; Redis errors fail the login closed. Without Redis, OIDC login still works without replay protection and AuthKit logs one warning when wiring providers. The client supplies `nonce`; AuthKit checks it against the signed token, which binds that token to the client but is not a server-generated challenge. When a provider omits `auth_time` (as Google does), AuthKit uses `iat`. Account linking trusts the provider's verified-email claim, so configure only providers whose email verification you trust to prove ownership.

An MFA-enrolled user receives `403 mfa_required` after OIDC login, without access tokens, refresh tokens or a session. Complete the challenge with `POST /user/login/mfa`.

This is a breaking schema change: `users.google_subject` has been dropped. OIDC identities, including Google identities, use `user_credentials` instead.

**Security notes:** When registration OTP is disabled, an address is not proven at sign-up. Enable registration OTP to prevent pre-registration squatting. The per-address attempt cap lets a third party exhaust the attempts for a pending code. The link method provides a recovery path. The cap expires after the configured code lifetime, measured from the first attempt.

### Protecting routes

```go
package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/zazhedho/authkit"
)

func registerRoutes(api gin.IRouter, kit *authkit.Kit) {
	// Any signed-in user.
	api.GET("/trips/mine", kit.Auth(), listMine)

	// Signed in and holding the trips:create permission.
	api.POST("/trips", kit.Auth(), kit.Can("trips", "create"), createTrip)

	// Signed in and one of these roles.
	api.GET("/reports", kit.Auth(), kit.Role(authkit.RoleAdmin, authkit.RoleStaff), reports)

	// Permissions loaded but none required: the handler decides.
	api.GET("/trips", kit.Auth(), kit.LoadPermissions(), listTrips)
}

// listTrips shows the caller's trips, or everyone's with trips:list_any.
func listTrips(c *gin.Context) {
	scope := authkit.ScopeFrom(c.Request.Context())
	if scope.Has("trips", "list_any") {
		c.JSON(http.StatusOK, gin.H{"scope": "all"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"scope": "own", "user_id": scope.UserID})
}

func listMine(c *gin.Context)   { c.Status(http.StatusNoContent) }
func createTrip(c *gin.Context) { c.Status(http.StatusCreated) }
func reports(c *gin.Context)    { c.Status(http.StatusNoContent) }

func main() {}
```

- `Can`, `LoadPermissions` and `Role` must come after `Auth`.
- `Auth` verifies the token and checks it against the blacklist. After `Auth` alone, `ScopeFrom(ctx)` carries `UserID`, `Username`, `Role` and the impersonation fields, but an empty permission set, so `Has` is false for everyone except superadmin.
- `Can(resource, action)` loads the permissions and answers 403 without the permission. `LoadPermissions` loads them and never rejects for a missing permission, for handlers that branch on `Has` (own data versus a `<action>_any` permission).
- The superadmin role bypasses `Can` and `Role`, and `Has` is always true for it.
- Permissions are plain rows of (`resource`, `action`). `kit.Can("trips", "create")` checks `trips:create`. Add your own with `cmd/module-seed`.
- Permission checks for non-superadmin users are cached in Redis for `PermissionCacheTTL`. Grants changed through the API invalidate the cache; changes made directly in SQL can be stale for up to that long.
- `Scope`, `NewScope` and `WithScope` build a scope by hand, for tests: `authkit.WithScope(ctx, authkit.NewScope("u1", "Ada", authkit.RoleStaff, []string{"trips:view"}))`.
- `kit.IssueAccessToken(userID, name, role)` signs a session-less access token for tests and tooling; `Auth` still needs the user to exist.
- Roles: `RoleSuperAdmin`, `RoleAdmin`, `RoleStaff` and `RoleViewer` exist after `Migrate`. There is no built-in member role; create any other role yourself.

### Impersonation

`POST /user/:id/impersonate` (`users:impersonate`) returns an access token for the target user; no refresh token or session is created. The token records the original identity, so `Scope.IsImpersonated`, `OriginalUserID`, `OriginalUsername` and `OriginalRole` are set, and `ActorUserID()` and `ActorRole()` return the original actor. `Auth` holds the token to the same checks for both users: it stops working when either account is deleted or has its tokens revoked after the token was issued. `POST /user/stop-impersonation` blacklists that token, repeats those checks for the original user and returns a token for them. That token carries no session (`no_session`) so it works with Redis on; it lives for `AccessTokenTTL` and ends with the original user's token cut-off, not with a session being revoked. Nested impersonation, impersonating yourself and impersonating a superadmin as a non-superadmin (answered `404`) are refused. The audit trail records the actor and the impersonation metadata.

### Audit

Every route in the set writes audit entries. For your own handlers, build an `AuditWriter` from `kit.Audit()`; it fills the actor, request id, client IP and user agent from the request.

```go
package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/zazhedho/authkit"
)

func newTripHandler(kit *authkit.Kit) gin.HandlerFunc {
	audit := authkit.NewAuditWriter(kit.Audit(), "TripHandler")

	return func(c *gin.Context) {
		// ... create the trip ...
		audit.WriteAudit(c, authkit.AuditEvent{
			Action:     authkit.ActionCreate,
			Resource:   "trips",
			ResourceID: "trip-1",
			Status:     authkit.StatusSuccess,
			Message:    "Created trip",
			AfterData:  map[string]any{"name": "Bali"},
		})
		c.Status(http.StatusCreated)
	}
}

func main() {}
```

Actions are `ActionCreate`, `ActionUpdate`, `ActionDelete`, `ActionAssign`, `ActionLogin`, `ActionLogout` and `ActionRefresh`; statuses are `StatusSuccess` and `StatusFailed`. A failed store is logged and never fails the request. Entries are read through `GET /audits` and `GET /audit/:id`, or `kit.Audit()` directly.

### App config flags

`app_configs` holds runtime settings that admins change through `GET /configs`, `GET /config/:id` and `PUT /config/:id` (`value`, `is_active`). Three rows are seeded and drive the auth flows:

| Config key (default) | Seeded value | Effect |
|---|---|---|
| `auth.public_registration_enabled` | `true` | Public registration and first-time OIDC sign-up |
| `auth.register_otp_enabled` | `false` | Require an e-mailed OTP to register |
| `auth.password_reset_email_enabled` | `false` | Password reset by e-mail |

The key names are configurable through `Config.Flags` (`PublicRegistration`, `RegisterOTP`, `PasswordResetEmail`, `EmailVerification`). A row with `is_active = false`, or a missing row, falls back to its code default. Read your own settings from `kit.AppConfig()`:

```go
package main

import (
	"context"
	"time"

	"github.com/zazhedho/authkit"
)

func checkFlags(ctx context.Context, kit *authkit.Kit) error {
	cfg := kit.AppConfig()

	beta, err := cfg.IsEnabled(ctx, "trips.beta_enabled", false)
	if err != nil {
		return err
	}
	_ = beta

	limit, err := cfg.GetInt(ctx, "trips.max_per_user", 10)
	if err != nil {
		return err
	}
	_ = limit

	_, err = cfg.GetDuration(ctx, "trips.hold_time", 15*time.Minute)
	return err
}

func main() {}
```

`AppConfigService` also has `GetString`, `GetBool`, `DecodeJSON`, `GetByKey`, `GetByID`, `GetAll` and `Update`. Add your own rows with a migration.

### Events

Set `Config.Events` to an `authkit.EventSink` to receive authentication events asynchronously. Each event has a unique ID, type, user ID when known, UTC time, and an optional payload. Failed logins can have an empty user ID. Payloads contain no passwords, tokens, codes, or secrets.

Delivery is best-effort and uses a bounded background runner separate from mail. Work is dropped and logged when it is full; sink failures do not fail requests. Call `Kit.Close` after stopping the HTTP server to wait for accepted work. Sink implementations should honor context cancellation. Events are not durable.

Set `Config.BeforeRegister` to a function accepting a context and email to reject public registration, including OIDC sign-up; it does not apply to admin-created users. Returning an error or panicking denies the request; the error is not exposed to clients.

### Mailer

`Config.Mailer` is the `authkit.Mailer` interface. `NewBrevoMailer` returns a Brevo SMTP implementation (`BrevoConfig`: `Host`, `Port`, `User`, `Pass`, `From` and optional `OTPSubject`, `ResetSubject`, `AppName`). It requires STARTTLS on every host except loopback, so OTP codes and reset links never travel in clear text. To send through another provider, implement the interface:

```go
package main

import (
	"context"
	"time"

	"github.com/zazhedho/authkit"
)

type logMailer struct{}

// ctx carries the request and user ids for logs and ends the send; ttl is the
// configured OTP.TTL, so state it in the message.
func (logMailer) SendOTP(ctx context.Context, to, code, appName string, ttl time.Duration) error {
	return nil
}

// resetURL is Reset.URLTemplate with the token filled in, or empty.
func (logMailer) SendPasswordReset(ctx context.Context, to, token, appName, resetURL string, ttl time.Duration) error {
	return nil
}

var _ authkit.Mailer = logMailer{}

func main() {}
```

### Migrations and module-seed

`kit.Migrate(ctx)` applies the embedded migrations: the tables `users`, `blacklist`, `roles`, `permissions`, `menu_items`, `role_permissions`, `role_menus`, `audit_trails` and `app_configs`, plus seed rows for the system roles, menus, permissions and the three flags. It keeps its own version table, `authkit_schema_migrations` (the constant `authkit.MigrationsTable`), in the connection's current schema, so it never collides with your own `schema_migrations`. It is idempotent and safe on every start; instances starting together serialize on an advisory lock.

Migration files are named `<UTC YYYYMMDDHHMMSS>_<area>_<change>.{up,down}.sql`; a guard test enforces the pattern, an up and a down for each, and increasing unique versions. Every file is idempotent. A dirty version record returns `authkit.ErrMigrationsDirty`. authkit assumes it owns an empty `authkit_schema_migrations` history. Every timestamp column is `TIMESTAMPTZ`.

```go
package main

import (
	"context"
	"errors"
	"log"

	"github.com/zazhedho/authkit"
)

func migrate(ctx context.Context, kit *authkit.Kit) {
	err := kit.Migrate(ctx)
	switch {
	case errors.Is(err, authkit.ErrMigrationsDirty):
		log.Fatalf("repair authkit_schema_migrations by hand: %v", err)
	case err != nil:
		log.Fatal(err)
	}
}

func main() {}
```

- Use a direct database connection. The advisory lock is session-level and does not work through transaction-pooling proxies such as pgbouncer in transaction mode.
- `ctx` bounds the connection checkout, not the wait for another instance's lock or a running migration.
- If `ErrMigrationsDirty` is returned, repair the database by hand, set the record in `authkit_schema_migrations` to the last fully applied version and clear the dirty flag. Never delete the record.
- Keep your own tables in your own migrations, run after `Migrate`. Per-user extras fit in the `users.metadata` jsonb column; anything structured belongs in your own table with a foreign key to `users(id)`.

**New modules.** `cmd/module-seed` prints SQL that inserts a menu, its permissions and the role grants for a module. Put the output in your own migration. Names are checked because they end up inside a `DO $authkit$` block: `-name`, `-resource`, `-parent-name` and `-grant-roles` must match `^[a-z0-9_-]+$` and each action `^[a-z0-9_]+$`; anything else is rejected.

```sh
go run github.com/zazhedho/authkit/cmd/module-seed \
  -name trips -display-name Trips -path /trips
```

| Flag | Default | Meaning |
|---|---|---|
| `-name` | required | Menu and module name |
| `-display-name` | required | Menu display name |
| `-path` | required | Frontend path |
| `-resource` | `-name` | Permission resource |
| `-actions` | `list,view,create,update,delete` | Comma-separated actions |
| `-grant-roles` | `admin,superadmin` | Roles that receive the permissions; empty skips grants |
| `-icon` | `bi-folder` | Bootstrap icon name |
| `-order-index` | `900` | Menu order |
| `-parent-name` | empty | Parent menu |

### Routes

`kit.Mount(r)` registers these under `r` and returns an error if a module cannot be mounted. The permission is `resource:action`; "signed in" means `Auth` only; `AuthRate` is the per-IP limit of `Config.AuthRate` (Redis only).

| Method and path | Access |
|---|---|
| `GET /user/register/status` | public |
| `POST /user/register` | public, register rate limit |
| `POST /user/register/otp/send` | public, register rate limit |
| `POST /user/login` | public, `AuthRate` |
| `POST /user/google/login` | public, `AuthRate` |
| `POST /user/oidc/:provider/login` | public, `AuthRate` |
| `POST /user/refresh-token` | public, `AuthRate` |
| `POST /user/forgot-password` | public, `AuthRate` |
| `POST /user/reset-password` | public, `AuthRate` |
| `POST /user/verify-email/send` | public, `AuthRate` |
| `POST /user/verify-email` | public, `AuthRate` |
| `POST /user/logout` | signed in |
| `GET /user` | signed in |
| `PUT /user` | signed in |
| `PUT /user/change/password` | signed in, `AuthRate` |
| `DELETE /user` | signed in, needs `current_password` |
| `POST /user/stop-impersonation` | signed in (impersonation token) |
| `GET /user/:id` | `users:view` |
| `POST /user/:id/impersonate` | `users:impersonate` |
| `PUT /user/:id` | `users:update` |
| `DELETE /user/:id` | `users:delete`; your own id needs `current_password` and is refused while impersonating |
| `POST /user` | `users:create` |
| `GET /users` | `users:list` |
| `GET /user/sessions` | signed in, Redis only |
| `DELETE /user/session/:session_id` | signed in, Redis only |
| `POST /user/sessions/revoke-others` | signed in, Redis only |
| `GET /roles` | `roles:list` |
| `POST /role` | `roles:create` |
| `GET /role/:id` | `roles:view` |
| `PUT /role/:id` | `roles:update` |
| `DELETE /role/:id` | `roles:delete` |
| `POST /role/:id/permissions` | `roles:assign_permissions` |
| `GET /permissions` | `permissions:list` |
| `GET /permissions/me` | signed in |
| `POST /permission` | `permissions:create` |
| `GET /permission/:id` | `permissions:view` |
| `PUT /permission/:id` | `permissions:update` |
| `DELETE /permission/:id` | `permissions:delete` |
| `GET /menus/active` | signed in |
| `GET /menus/me` | signed in |
| `GET /menus` | `menus:list` |
| `GET /menu/:id` | `menus:view` |
| `PUT /menu/:id` | `menus:update` |
| `GET /configs` | `configs:list` |
| `GET /config/:id` | `configs:view` |
| `PUT /config/:id` | `configs:update` |
| `GET /audits` | `audits:list` |
| `GET /audit/:id` | `audits:view` |

List endpoints take `page`, `limit`, `search`, `order_by`, `order_direction` and `filters[<key>]`.

## MFA configuration

MFA is disabled by default. Set `MFA.Enabled` (or `MFA_ENABLED=true`) to assemble the MFA service. Redis is required. OTP and reset secrets are separate and required only when their mailers are configured.

Set `MFA.Issuer` (`MFA_ISSUER`) to the authenticator issuer; it defaults to `AppName`. Set `MFA.Keys` to a map of key IDs to standard base64-encoded 32-byte keys, and `MFA.CurrentKeyID` to the active ID. For environment configuration, use `MFA_KEYS=id:base64key,id2:base64key` and `MFA_CURRENT_KEY_ID=id`. Keys must be distinct; retain old keys while stored secrets still need them. Store keys in a secret manager and never log them.

### Login with MFA

When MFA is enabled and a user has a confirmed MFA credential, password and OIDC login return HTTP 403 with `mfa_required` and an `mfa_token` in the response data. No access token, refresh token, or session is created. Complete the challenge with `POST /user/login/mfa`.

### Managing MFA

Authenticated users can set up TOTP with `POST /user/mfa/totp/setup` and `{ "password": "current password" }`, then confirm it with `POST /user/mfa/totp/confirm` and `{ "password": "current password", "code": "123456" }` to receive backup codes once. Accounts whose `LoginProvider` is external may omit the password because they have no usable local password. Setup and confirmation still require fresh primary authentication. Users can also check MFA status, regenerate backup codes with a fresh TOTP code, or disable MFA with their current password and a fresh AAL 2 proof.

Enabling MFA signs the user out everywhere; they sign in again with the second factor.

When MFA is enabled, the configured `Mailer` must implement `authkit.SecurityNoticeMailer`. AuthKit sends notices for MFA enable, disable, administrator reset, backup-code use, and backup-code regeneration through its bounded asynchronous mail runner. Delivery failures are logged without failing the MFA operation. Notices include the application name, action, and time; they never include authentication codes or secrets.

### Step-up

With MFA enabled, enrolled users need a fresh AAL 2 session for `PUT /user/change/password`, `PUT /user` (including email or phone changes), and `DELETE /user`. Missing, stale, or impersonated proof returns `403` with `error: "step_up_required"`. MFA-disabled and non-enrolled users pass without step-up.

## Configuration

`authkit.Config` is explicit. `authkit.ConfigFromEnv() (Config, error)` fills it from the environment and is the only code in the module that reads it. `DB`, `Redis` and the mailers are never read from the environment. A typed nil `Redis` or mailer counts as unset.

- Zero or negative numbers and durations mean "use the default", so a limiter cannot be disabled by setting its variable to 0.
- Variables ending in `_SECONDS` are whole seconds. The duration-form variables (`OTP_TTL`, ...) accept `30s`, `5m`, `1h` or bare seconds, and win over their `_SECONDS` form when positive.
- A value that cannot be parsed falls back to its default, and `ConfigFromEnv()` returns an error naming every such authkit variable (never the host's); refuse to start on it.
- Printing a `Config` with `%v`, `%+v` or `%#v` reports `JWTKey`, `OTP.Secret` and `Reset.Secret` only as set or unset.
- `Config.Validate()` runs inside `New`; it applies the defaults to a copy first, so it also works on a hand-built `Config`.

| Config field | Env variable | Default | Required |
|---|---|---|---|
| `DB` | none | none | yes |
| `Redis` | none | nil | no |
| `Mailer` | none | nil | no |
| `OTPMailer`, `ResetMailer` | none | nil (`Mailer` is used) | no |
| `AppName` | `APP_NAME` | none | yes |
| `AppEnv` | `APP_ENV` | empty | no |
| `JWTKey` | `JWT_KEY` | none | yes, at least 32 characters |
| `AccessTokenTTL` | `JWT_EXP_MINUTES`, else `JWT_EXP` (hours) | 15m | no |
| `RefreshTokenTTL` | `REFRESH_TOKEN_EXP_HOURS` | 168h | no |
| `SessionMaxLifetime` | `SESSION_MAX_LIFETIME_HOURS` | 720h (30 days) | no |
| `FailClosedLimiters` | `LIMITER_FAIL_CLOSED` | false (fail open) | no |
| `PhoneLogin` | `LOGIN_WITH_PHONE` | false | no |
| `PasswordPolicy.MinLength`, `MaxLength` | `PASSWORD_MIN_LENGTH`, `PASSWORD_MAX_LENGTH` | 8, 64 characters | no |
| `PasswordPolicy.RequireComposition` | `PASSWORD_REQUIRE_COMPOSITION` | true | no |
| `PasswordPolicy.DenyPersonalInfo` | `PASSWORD_DENY_PERSONAL_INFO` | true | no |
| `PasswordPolicy.DenySequences` | `PASSWORD_DENY_SEQUENCES` | true | no |
| `PasswordPolicy.MaxRepeatedDigits` | `PASSWORD_MAX_REPEATED_DIGITS` | 2; 0 disables | no |
| `PasswordPolicy.BreachCheck` | `PASSWORD_BREACH_CHECK` | true | no |
| `PasswordPolicy.BreachFailClosed` | `PASSWORD_BREACH_FAIL_CLOSED` | false | no |
| `PasswordPolicy.Checker` | none | HIBP | no |
| `ReservedUsernames` | — | none | no |
| `DefaultRole` | none | `viewer` | no (not `superadmin` or `admin`) |
| `OIDC` | `OIDC_PROVIDERS` (JSON array; optional `link_by_email`, default true) | empty | no |
| `GoogleClientIDs` | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_IDS` (comma list) | none (implicit Google provider off) | no |
| `EmailAppName` | `AUTH_EMAIL_APP_NAME` | `AppName` | no |
| `PermissionCacheTTL` | `PERMISSION_CACHE_TTL`, `PERMISSION_CACHE_TTL_SECONDS` | 300s | no |
| `Login.Limit` | `LOGIN_ATTEMPT_LIMIT` | 5 (failures before a block or backoff starts) | no |
| `Login.Window` | `LOGIN_ATTEMPT_WINDOW_SECONDS` | 60s | no |
| `Login.BlockDuration` | `LOGIN_BLOCK_DURATION_SECONDS` | 300s (block of a client and identifier pair; cap of the per-identifier backoff) | no |
| `Register.Limit` | `REGISTER_RATE_LIMIT` | 5 | no |
| `Register.Window` | `REGISTER_RATE_WINDOW_SECONDS` | 60s | no |
| `AuthRate.Limit` | `AUTH_RATE_LIMIT` | 30 | no |
| `AuthRate.Window` | `AUTH_RATE_WINDOW_SECONDS` | 60s | no |
| `OTP.Secret` | `OTP_SECRET` | none | yes when Redis and an OTP mailer are set; at least 32 characters |
| `OTP.TTL` | `OTP_TTL`, `OTP_TTL_SECONDS` | 300s | no |
| `OTP.Cooldown` | `OTP_COOLDOWN`, `OTP_COOLDOWN_SECONDS` | 60s | no |
| `OTP.RateLimit` | `OTP_RATE_LIMIT` | 5 | no |
| `OTP.RateWindow` | `OTP_RATE_WINDOW`, `OTP_RATE_WINDOW_SECONDS` | `OTP.TTL` | no |
| `OTP.MaxAttempts` | `OTP_MAX_ATTEMPTS` | 5 | no |
| `Reset.Secret` | `RESET_SECRET` | none | yes when Redis and a reset mailer are set; at least 32 characters |
| `Reset.TTL` | `RESET_TTL`, `RESET_TTL_SECONDS` | 900s | no |
| `Reset.Cooldown` | `RESET_COOLDOWN`, `RESET_COOLDOWN_SECONDS` | 60s | no |
| `Reset.RateLimit` | `RESET_RATE_LIMIT` | 5 | no |
| `Reset.RateWindow` | `RESET_RATE_WINDOW`, `RESET_RATE_WINDOW_SECONDS` | `Reset.TTL` | no |
| `Reset.URLTemplate` | `RESET_URL_TEMPLATE`, else `RESET_URL` | empty | no |
| `Verification.Method` | `VERIFICATION_METHOD` | `code` | no |
| `Verification.URL` | `VERIFICATION_URL` | empty | required for link mode |
| `Verification.RequireVerifiedEmail` | `REQUIRE_VERIFIED_EMAIL` | false | no |
| `Flags.PublicRegistration` | `CONFIG_PUBLIC_REGISTRATION` | `auth.public_registration_enabled` | no |
| `Flags.RegisterOTP` | `CONFIG_REGISTER_OTP` | `auth.register_otp_enabled` | no |
| `Flags.PasswordResetEmail` | `CONFIG_PASSWORD_RESET_EMAIL` | `auth.password_reset_email_enabled` | no |
| `Flags.EmailVerification` | `CONFIG_EMAIL_VERIFICATION` | `auth.email_verification_enabled` | no |

Password policy boolean switches and `MaxRepeatedDigits` are pointers: nil uses the default, and a pointer to false or 0 disables the rule. Passwords also have a 72-byte bcrypt limit. The default breach checker sends only the first five SHA-1 hex characters to `api.pwnedpasswords.com`, with padding. Network errors are logged and allowed unless `BreachFailClosed` is set. Set `BreachCheck` to false for an air-gapped host, or supply a `PasswordChecker` implementation.

`Flags.*` are keys of rows in `app_configs`, not on/off values. Log output goes through `github.com/zazhedho/logus`: set the threshold (default info) with the `LOG_LEVEL` environment variable or `logus.SetLevel` before the first log line. Debug level logs request and response payloads, so keep it off in production.

## Security notes

Read these before exposing the routes.

- **Trusted proxies and client IP.** The per-IP limits (login, register, `AuthRate`), the per-client login counter, the audit trail's `ip_address` and the request log all use gin's `c.ClientIP()`. gin trusts every proxy by default and then believes `X-Forwarded-For` and `X-Real-IP`, so any client can pick its own IP: it dodges the limiters and forges audit IPs. Call `engine.SetTrustedProxies(nil)` when clients connect directly, or pass the CIDRs of your reverse proxies.
- **Rate limiting fails open by default.** If Redis is unreachable, the IP limiters let the request through and the login counters do not count failures; both only log. Set `FailClosedLimiters` to answer 503 instead (this includes a failed failure count). Without Redis there is no limiting at all. `AuthRate` covers login, OIDC login, the Google alias, refresh, forgot and reset password and change-password, per IP. Password reset and OTP requests return an error response instead of skipping their throttling. Permission-cache errors fall back to the database. Redis Cluster: limiter and permission-cache keys carry a hash tag so multi-key operations stay in one slot, and the permission cache is cleared on every master.
- **`limit=-1` and page size.** Every list caps the page size at 100. Only the small reference lists a UI loads whole, `GET /roles`, `/permissions` and `/menus`, accept `limit=-1`, which returns every matching row. On `/users`, `/configs` and `/audits`, `-1` and any limit above 100 are clamped to 100, and the response `limit` field reports the page size actually applied. The routes still need their `:list` permission.
- **CORS.** authkit sets no CORS headers. Configure CORS in your application and allow only your own origins. If you use gokit's `gokit.CORS()` helper, note that it answers `Access-Control-Allow-Origin: *` and allows only `GET, POST, PUT, DELETE`.
- **Permission-subset role rule.** An actor may update, delete or impersonate a user, or assign a role, only when every permission of the target's role (or of the assigned role) is also held by the actor; `roles:assign_permissions` can only grant permissions the actor holds and only on a role the actor covers (the call replaces the whole set). A superadmin is above everything. Nobody changes their own role, and the last superadmin can never be deleted or demoted. Deleting a user ends their tokens and sessions. A non-superadmin gets `404` for a superadmin on every route, so such an account is not revealed. The last-superadmin check and the write happen in one transaction under a row lock. A self-service change of email or phone needs the current password; an admin changing someone's email clears `email_verified_at`. A role that users still hold cannot be deleted, and a permission that a role holds cannot change its resource or action. Impersonation needs a `reason`, which is audited together with the start and stop events (those audit writes are strict: a failed write fails the request).
- **Trust model of `Auth`.** `Auth` verifies the HS256 signature (only HS256), `iss`, `aud`, a required `exp`, `iat` and the strict `Bearer ` prefix, then looks the user up: a deleted user is rejected, the role is the current one from the database (cached, dropped on change) and not the token's `role` claim, and a token issued at or before the user's `tokens_valid_after` is rejected. Tokens carry their issue time in milliseconds (`iat_ms`) and `tokens_valid_after` is set from the database clock in the same statement as the change (role, password, password reset, email, and phone when `PhoneLogin` is on), so a token issued in the same second as a revocation is still void while the caller's re-issued token, issued after the cut-off, is accepted. `iat` may be up to 30 s ahead of a node's clock (skew between nodes); `exp` has no leeway, and a revoked token stays in the blacklist for 30 s past its `exp`, so a purged row can never be accepted again. App nodes and the database need NTP-synced clocks: the cut-off comes from the database clock, and tokens issued after a revocation are floored past it. With Redis the token's session must still exist (looked up by the sha256 of the token), so revoking a session ends its access token. Deleting a user, changing their role or e-mail also ends their sessions. Logout and refresh blacklist tokens (hashed). Sessions end at `SessionMaxLifetime` from login however often they are refreshed. Impersonation tokens last at most 15 minutes, carry no session of their own, are held to the same checks for the original user, and end when the actor's session is gone (Redis) or the actor's access token was logged out (also without Redis; the actor's other devices are not affected), and cannot call change-password, profile update or account delete. Keep `AccessTokenTTL` short (default 15 minutes).
- **JWT key.** Tokens are HS256. `JWTKey` must be at least 32 characters (checked after trimming whitespace); use 32 or more random bytes, not a phrase, and keep it out of the repository. Tokens carry `AppName` as `iss` and `aud` and are rejected unless both match, so give each application its own `AppName`: a token from one application is then not accepted by another that shares a key. Changing `AppName` or `JWTKey` invalidates every issued token.
- **OTP and reset secrets.** Registration OTPs (6 digits) are stored in Redis as `HMAC-SHA256(OTP.Secret, "register" + email + code)` and reset tokens as `sha256(token + Reset.Secret)`, so the secrets are what keep a leaked Redis from being brute-forced. Both must be at least 32 characters (`Validate` rejects shorter ones, even when unused) and are required when Redis and the matching mailer are set. Use long random values, distinct from `JWTKey`, outside the repository. Changing one invalidates pending codes or tokens. Wrong OTP guesses are capped by `OTP.MaxAttempts` and the count carries over resends until its window ends.
- **Account enumeration.** `POST /user/register/otp/send` and `POST /user/forgot-password` always answer the same `200`; the work happens after the response. Login answers the same `400` for an unknown user and a wrong password and spends the same hashing time (a short legacy password gets the same answer, not a validation error). Registration is not closed: a taken e-mail or phone answers `409 email or phone already exists`, which still tells a caller the address exists, although it does not say which field and a taken and a free address cost the same time (the password is hashed before the duplicate check). Only the OTP flow, which answers before it checks, hides existence completely; enable it (`auth.register_otp_enabled`) if enumeration matters. Passwords are bcrypt cost 12 everywhere (older hashes are upgraded on login) and may be at most 72 bytes.
- **Phone numbers are unverified.** Login by phone is off unless `PhoneLogin` is set, because nothing proves a user owns the number they registered. Treat `phone` as contact data, not as an identity.
- **OIDC sign-in.** ID tokens are verified against cached provider keys (`iss`, `aud`, `azp`, `exp`, `nbf`, `iat`, and nonce), using only configured signing algorithms. Linked identities are stored in `user_credentials` by issuer and subject and can sign in when the current email is unverified. First-time linking and registration require a nonempty, provider-verified email. A user can link one subject per issuer. Linking an existing account whose email was never verified replaces its password with a random one and voids its tokens in the same statement, and ends its sessions.
- **`DefaultRole`.** It is what public registrations receive. It cannot be `superadmin` or `admin`, and registration fails if the role does not exist.
- **Redis keys are not namespaced.** Use a separate Redis database, or an ACL key prefix, per application. Sharing one shares the limiter counters and the OTP and reset throttling, and one application's permission-cache invalidation evicts the others'. There is no `KeyPrefix` option.
- **Stored tokens.** Blacklisted tokens and Redis session tokens are stored as their sha256, never as issued; session records hold hashes only.

## Versioning

authkit follows semantic versioning but is pre-1.0: a minor bump (`v0.x`) may break the API, and a patch release never will. The public API is the exported surface of the root package, pinned by `TestPublicAPI` against `testdata/public_api.golden`. Everything under `internal/` is not importable.

## Development

```sh
make test   # go test -race ./...
make lint   # golangci-lint v2.15.0; run `make lint-install` first
```

`Migrate` integration tests need a disposable PostgreSQL and are skipped unless `AUTHKIT_TEST_DATABASE_URL` is set, for example `postgres://postgres:test@127.0.0.1:55432/postgres?sslmode=disable`. Each test creates and drops its own schema.

### Internal layout

The root package is two files: `authkit.go` (aliases, constants and one-line wrappers) and `config.go`. All logic lives under `internal/`.

```text
internal/
  architecture/                 guard tests
  config/                       Config, defaults, validation, env parsing, redaction
  migrate/  migrations/         migration runner (advisory lock, dirty state); embedded SQL
  router/                       Wire builds repository -> service -> handler; Mount mounts the modules
    module/                     Deps (handlers, auth middleware, limiters) and Entry
    <module>/register.go        routes, middleware chains and permissions of one module
  domain/<module>/              entities, domain errors
  dto/<module>/                 request and response shapes
  services/<module>/            business logic, ports.go
  repositories/<module>/        database access
  handlers/http/<module>/       gin handlers, ports.go
  handlers/http/middleware/     Auth, Can, LoadPermissions, Role, RequestLogger
  infrastructure/               async, cache/permission, mailer, oidc, ratelimit, token
  moduleseed/                   `cmd/module-seed` logic
  testutil/                     test helpers
```

Everything depends inward on `domain` and `dto`; the middle layers never import each other. A consumer declares the interface it needs in `ports.go`, and `internal/router` is the one place that wires concrete types and mounts routes. Modules do not import each other apart from the shared `domain` and `dto` model.

`internal/architecture` guard tests enforce the import rule per layer, the list of known layers, the reserved `shared` directories, no module-to-module imports, the import alias convention (`domainuser`, `servicerole`, `repositoryshared`, `httpshared`, ...), package name equal to directory name, constructors returning concrete types, interfaces declared by their consumer without an `Interface` suffix, no `log.Fatal` or `os.Exit` outside `cmd/`, no package-level database or Redis clients, no `internal/` import of the root package, no layer importing `internal/router`, and `cmd/` importing only `internal/moduleseed`. Each guard has a test that proves it fires.

### Public API golden file

After an intended change to the exported API, regenerate the snapshot and review the diff as an API change:

```sh
go test -run TestPublicAPI -update .
```

## License

MIT. See [LICENSE](LICENSE).
