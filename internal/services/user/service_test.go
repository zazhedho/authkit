package user

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
	domainpermission "github.com/zazhedho/authkit/internal/domain/permission"
	domainrole "github.com/zazhedho/authkit/internal/domain/role"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtoshared "github.com/zazhedho/authkit/internal/dto/shared"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
	"github.com/zazhedho/authkit/internal/infrastructure/token"

	"golang.org/x/crypto/bcrypt"
)

func authActor(userID, username, role string, permissions ...string) domainauth.Actor {
	return domainauth.ActorOf(domainauth.New(userID, username, role, permissions))
}

func impersonatedActor(userID, username, role, originalUserID, originalUsername, originalRole string, permissions ...string) domainauth.Actor {
	scope := domainauth.New(userID, username, role, permissions)
	scope.IsImpersonated = true
	scope.OriginalUserID = originalUserID
	scope.OriginalUsername = originalUsername
	scope.OriginalRole = originalRole
	return domainauth.ActorOf(scope)
}

type userRepoMock struct {
	verifiedEmail string
	user          domainuser.Users
	usersByID     map[string]domainuser.Users
	users         []domainuser.Users
	updated       domainuser.Users
	deletedID     string
	emailUser     domainuser.Users
	emailErr      error
	phoneUser     domainuser.Users
	phoneErr      error
	storeErr      error
	updateErr     error
	deleteErr     error
	getAllErr     error

	excludedRole string
	subjectUser  domainuser.Users
	subjectErr   error
	superAdmins  int64
	fields       map[string]any
	fieldsID     string
	revoked      bool
	cutoff       time.Time
}

func (m *userRepoMock) Store(ctx context.Context, data domainuser.Users) error {
	m.user = data
	return m.storeErr
}
func (m *userRepoMock) GetByID(ctx context.Context, id string) (domainuser.Users, error) {
	if m.usersByID != nil {
		user, ok := m.usersByID[id]
		if !ok {
			return domainuser.Users{}, domainuser.ErrNotFound
		}
		return user, nil
	}
	return m.user, nil
}
func (m *userRepoMock) GetAll(ctx context.Context, req dtoshared.ListRequest) ([]domainuser.Users, int64, error) {
	if m.getAllErr != nil {
		return nil, 0, m.getAllErr
	}
	return append([]domainuser.Users{}, m.users...), int64(len(m.users)), nil
}
func (m *userRepoMock) GetAllExcludingRole(ctx context.Context, req dtoshared.ListRequest, role string) ([]domainuser.Users, int64, error) {
	if m.getAllErr != nil {
		return nil, 0, m.getAllErr
	}
	m.excludedRole = role
	var out []domainuser.Users
	for _, u := range m.users {
		if u.Role != role {
			out = append(out, u)
		}
	}
	return out, int64(len(out)), nil
}
func (m *userRepoMock) Delete(ctx context.Context, id string) error {
	m.deletedID = id
	if m.deleteErr != nil {
		return m.deleteErr
	}
	if current, ok := m.lookup(id); ok && current.Role == domainuser.RoleSuperAdmin && m.superAdmins <= 1 {
		return domainuser.ErrLastSuperAdmin
	}
	return nil
}
func (m *userRepoMock) SoftDelete(ctx context.Context, id, deletedBy string) error {
	m.deletedID = id
	return m.deleteErr
}
func (m *userRepoMock) lookup(id string) (domainuser.Users, bool) {
	if m.usersByID != nil {
		u, ok := m.usersByID[id]
		return u, ok
	}
	return m.user, true
}
func (m *userRepoMock) UpdateFields(ctx context.Context, id string, fields map[string]any) error {
	m.fieldsID = id
	if m.fields == nil {
		m.fields = map[string]any{}
	}
	for k, v := range fields {
		m.fields[k] = v
	}
	return m.updateErr
}

// UpdateFieldsRevoking records the fields like UpdateFields, applies them to
// updated (the row as stored) and stamps a cut-off.
func (m *userRepoMock) UpdateFieldsRevoking(ctx context.Context, id string, fields map[string]any) (time.Time, error) {
	if m.updateErr != nil {
		return time.Time{}, m.updateErr
	}
	current, _ := m.lookup(id)
	if role, ok := fields["role"].(string); ok && role != domainuser.RoleSuperAdmin && current.Role == domainuser.RoleSuperAdmin && m.superAdmins <= 1 {
		return time.Time{}, domainuser.ErrLastSuperAdmin
	}
	_ = m.UpdateFields(ctx, id, fields)
	m.revoked = true
	for k, v := range fields {
		switch k {
		case "name":
			current.Name = v.(string)
		case "email":
			current.Email = v.(string)
		case "phone":
			current.Phone = v.(string)
		case "role":
			current.Role = v.(string)
		case "password":
			current.Password = v.(string)
		case "password_changed_at":
			t := v.(time.Time)
			current.PasswordChangedAt = &t
		case "email_verified_at":
			current.EmailVerifiedAt = nil
		case "phone_verified_at":
			current.PhoneVerifiedAt = nil
		}
	}
	m.updated = current
	m.cutoff = time.Now()
	return m.cutoff, nil
}
func (m *userRepoMock) GetByGoogleSubject(ctx context.Context, subject string) (domainuser.Users, error) {
	if m.subjectErr != nil {
		return domainuser.Users{}, m.subjectErr
	}
	return m.subjectUser, nil
}
func (m *userRepoMock) GetByEmail(ctx context.Context, email string) (domainuser.Users, error) {
	if m.emailErr != nil {
		return domainuser.Users{}, m.emailErr
	}
	return m.emailUser, nil
}
func (m *userRepoMock) GetByPhone(ctx context.Context, phone string) (domainuser.Users, error) {
	if m.phoneErr != nil {
		return domainuser.Users{}, m.phoneErr
	}
	return m.phoneUser, nil
}

type authRepoMock struct {
	err       error
	existsErr error
	tokens    map[string]struct{}
	stored    domainauth.Blacklist
}

func (m *authRepoMock) Store(ctx context.Context, data domainauth.Blacklist) error {
	if m.err != nil {
		return m.err
	}
	m.stored = data
	if m.tokens == nil {
		m.tokens = make(map[string]struct{})
	}
	m.tokens[data.Token] = struct{}{}
	return nil
}
func (m *authRepoMock) ExistsByToken(ctx context.Context, token string) (bool, error) {
	if m.existsErr != nil {
		return false, m.existsErr
	}
	_, ok := m.tokens[token]
	return ok, nil
}

type roleRepoUserMock struct {
	roles map[string]domainrole.Role
}

func (m *roleRepoUserMock) Store(ctx context.Context, data domainrole.Role) error { return nil }
func (m *roleRepoUserMock) GetByID(ctx context.Context, id string) (domainrole.Role, error) {
	return domainrole.Role{}, errors.New("not implemented")
}
func (m *roleRepoUserMock) GetAll(ctx context.Context, req dtoshared.ListRequest) ([]domainrole.Role, int64, error) {
	return nil, 0, nil
}
func (m *roleRepoUserMock) Update(ctx context.Context, data domainrole.Role) error { return nil }
func (m *roleRepoUserMock) Delete(ctx context.Context, id string) error            { return nil }
func (m *roleRepoUserMock) SoftDelete(ctx context.Context, id, deletedBy string) error {
	return nil
}
func (m *roleRepoUserMock) GetByName(ctx context.Context, name string) (domainrole.Role, error) {
	role, ok := m.roles[name]
	if !ok {
		return domainrole.Role{}, errors.New("not found")
	}
	return role, nil
}
func (m *roleRepoUserMock) AssignPermissions(ctx context.Context, roleID string, permissionIDs []string) error {
	return nil
}
func (m *roleRepoUserMock) GetRolePermissions(ctx context.Context, roleID string) ([]string, error) {
	return nil, nil
}

type permissionRepoUserMock struct {
	userPermissions []domainpermission.Permission
	rolePermissions map[string][]domainpermission.Permission
	err             error
}

func (m *permissionRepoUserMock) GetByRoleName(ctx context.Context, role string) ([]domainpermission.Permission, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.rolePermissions[role], nil
}

func (m *permissionRepoUserMock) Store(ctx context.Context, data domainpermission.Permission) error {
	return nil
}
func (m *permissionRepoUserMock) GetByID(ctx context.Context, id string) (domainpermission.Permission, error) {
	return domainpermission.Permission{}, errors.New("not implemented")
}
func (m *permissionRepoUserMock) GetAll(ctx context.Context, req dtoshared.ListRequest) ([]domainpermission.Permission, int64, error) {
	return nil, 0, nil
}
func (m *permissionRepoUserMock) Update(ctx context.Context, data domainpermission.Permission) error {
	return nil
}
func (m *permissionRepoUserMock) Delete(ctx context.Context, id string) error { return nil }
func (m *permissionRepoUserMock) SoftDelete(ctx context.Context, id, deletedBy string) error {
	return nil
}
func (m *permissionRepoUserMock) GetByName(ctx context.Context, name string) (domainpermission.Permission, error) {
	return domainpermission.Permission{}, errors.New("not implemented")
}
func (m *permissionRepoUserMock) GetByResource(ctx context.Context, resource string) ([]domainpermission.Permission, error) {
	return nil, nil
}
func (m *permissionRepoUserMock) GetUserPermissions(ctx context.Context, userID string) ([]domainpermission.Permission, error) {
	if m.err != nil {
		return nil, m.err
	}
	return append([]domainpermission.Permission{}, m.userPermissions...), nil
}

func TestAdminCreateUserRequiresAssignRolePermissionForNonViewer(t *testing.T) {
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:        testUserTokens(t),
		UserRepo:      &userRepoMock{},
		BlacklistRepo: &authRepoMock{},
		RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
			domainuser.RoleStaff: {ID: "role-staff", Name: domainuser.RoleStaff},
		}},
		PermissionRepo: &permissionRepoUserMock{},
	}

	_, err := service.AdminCreateUser(context.Background(), authActor("creator-1", "Admin User", domainuser.RoleAdmin), dtouser.AdminCreateUser{
		Name:     "Jane Doe",
		Email:    "jane@example.com",
		Phone:    "08123456789",
		Password: "Password1!",
		Role:     domainuser.RoleStaff,
	})
	if !errors.Is(err, domainuser.ErrAccessDenied) {
		t.Fatalf("expected assign_role access error, got %v", err)
	}
}

func TestUpdateRequiresAssignRolePermissionWhenChangingRole(t *testing.T) {
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens: testUserTokens(t),
		UserRepo: &userRepoMock{
			user: domainuser.Users{ID: "user-1", Role: domainuser.RoleViewer},
		},
		BlacklistRepo: &authRepoMock{},
		RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
			domainuser.RoleStaff: {ID: "role-staff", Name: domainuser.RoleStaff},
		}},
		PermissionRepo: &permissionRepoUserMock{},
	}

	_, err := service.Update(context.Background(), authActor("editor-1", "Editor User", domainuser.RoleAdmin), "user-1", dtouser.Update{Role: domainuser.RoleStaff})
	if !errors.Is(err, domainuser.ErrAccessDenied) {
		t.Fatalf("expected assign_role access error, got %v", err)
	}
}

func TestUpdateRejectsSuperadminAssignmentForNonSuperadmin(t *testing.T) {
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens: testUserTokens(t),
		UserRepo: &userRepoMock{
			user: domainuser.Users{ID: "user-1", Role: domainuser.RoleViewer},
		},
		BlacklistRepo: &authRepoMock{},
		RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
			domainuser.RoleSuperAdmin: {ID: "role-superadmin", Name: domainuser.RoleSuperAdmin},
		}},
		PermissionRepo: &permissionRepoUserMock{
			userPermissions: []domainpermission.Permission{{Resource: "users", Action: "assign_role"}},
		},
	}

	_, err := service.Update(context.Background(), authActor("editor-1", "Editor User", domainuser.RoleAdmin, "users:assign_role"), "user-1", dtouser.Update{Role: domainuser.RoleSuperAdmin})
	if !errors.Is(err, domainuser.ErrRoleAboveActor) {
		t.Fatalf("expected superadmin assignment error, got %v", err)
	}
}

func TestRegisterUserNormalizesEmailToLowercase(t *testing.T) {
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:        testUserTokens(t),
		UserRepo:      &userRepoMock{},
		BlacklistRepo: &authRepoMock{},
		RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
			domainuser.RoleViewer: {ID: "role-viewer", Name: domainuser.RoleViewer},
		}},
		PermissionRepo: &permissionRepoUserMock{},
	}

	user, err := service.RegisterUser(context.Background(), dtouser.Register{
		Username: "  Sample_  ",
		Name:     "Jane Doe",
		Email:    "Jane.Doe@Example.COM",
		Phone:    "08123456789",
		Password: "Password1!",
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	if user.Username == nil || *user.Username != "sample_" {
		t.Fatalf("username = %v", user.Username)
	}
	if user.Email != "jane.doe@example.com" {
		t.Fatalf("expected normalized lowercase email, got %s", user.Email)
	}
}

func TestAdminCreateUserNormalizesEmailToLowercase(t *testing.T) {
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:        testUserTokens(t),
		UserRepo:      &userRepoMock{},
		BlacklistRepo: &authRepoMock{},
		RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
			domainuser.RoleStaff: {ID: "role-staff", Name: domainuser.RoleStaff},
		}},
		PermissionRepo: &permissionRepoUserMock{
			userPermissions: []domainpermission.Permission{{Resource: "users", Action: "assign_role"}},
		},
	}

	user, err := service.AdminCreateUser(context.Background(), authActor("creator-1", "Admin User", domainuser.RoleAdmin, "users:assign_role"), dtouser.AdminCreateUser{
		Username: "  Sample_  ",
		Name:     "Jane Doe",
		Email:    "Jane.Doe@Example.COM",
		Phone:    "08123456789",
		Password: "Password1!",
		Role:     domainuser.RoleStaff,
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	if user.Username == nil || *user.Username != "sample_" {
		t.Fatalf("username = %v", user.Username)
	}
	if user.Email != "jane.doe@example.com" {
		t.Fatalf("expected normalized lowercase email, got %s", user.Email)
	}
}

func TestUpdateNormalizesEmailToLowercase(t *testing.T) {
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens: testUserTokens(t),
		UserRepo: &userRepoMock{
			user: domainuser.Users{ID: "user-1", Role: domainuser.RoleViewer, Email: "old@example.com"},
		},
		BlacklistRepo:  &authRepoMock{},
		RoleRepo:       &roleRepoUserMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}

	user, err := service.Update(context.Background(), authActor("root", "Root", domainuser.RoleSuperAdmin), "user-1", dtouser.Update{
		Email: "Jane.Doe@Example.COM",
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	if user.Email != "jane.doe@example.com" {
		t.Fatalf("expected normalized lowercase email, got %s", user.Email)
	}
}

func TestLoginUserAcceptsEmailIdentifier(t *testing.T) {

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte("Password1!"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("failed to hash password: %v", err)
	}

	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens: testUserTokens(t),
		UserRepo: &userRepoMock{
			emailUser: domainuser.Users{
				ID:       "user-1",
				Name:     "Jane Doe",
				Email:    "jane.doe@example.com",
				Password: string(hashedPassword),
				Role:     domainuser.RoleViewer,
			},
		},
		BlacklistRepo:  &authRepoMock{},
		RoleRepo:       &roleRepoUserMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}

	token, err := service.LoginUser(context.Background(), dtouser.Login{
		Identifier: "Jane.Doe@Example.COM",
		Password:   "Password1!",
	}, dtouser.LoginMetadata{IP: "127.0.0.1", UserAgent: "test-agent"})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	if token == "" {
		t.Fatal("expected non-empty token")
	}
	if _, ok := service.UserRepo.(*userRepoMock).fields["last_login_at"]; !ok {
		t.Fatal("expected last login timestamp to be updated")
	}
}

func TestLoginUserAcceptsPhoneIdentifier(t *testing.T) {

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte("Password1!"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("failed to hash password: %v", err)
	}

	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:     testUserTokens(t),
		PhoneLogin: true,
		UserRepo: &userRepoMock{
			phoneUser: domainuser.Users{
				ID:       "user-1",
				Name:     "Jane Doe",
				Phone:    "628123456789",
				Password: string(hashedPassword),
				Role:     domainuser.RoleViewer,
			},
		},
		BlacklistRepo:  &authRepoMock{},
		RoleRepo:       &roleRepoUserMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}

	token, err := service.LoginUser(context.Background(), dtouser.Login{
		Identifier: "08123456789",
		Password:   "Password1!",
	}, dtouser.LoginMetadata{IP: "127.0.0.1", UserAgent: "test-agent"})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	if token == "" {
		t.Fatal("expected non-empty token")
	}
}

func TestLoginUserRejectsInvalidRandomIdentifier(t *testing.T) {
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:         testUserTokens(t),
		UserRepo:       &userRepoMock{},
		BlacklistRepo:  &authRepoMock{},
		RoleRepo:       &roleRepoUserMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}

	_, err := service.LoginUser(context.Background(), dtouser.Login{
		Identifier: "randomtext",
		Password:   "Password1!",
	}, dtouser.LoginMetadata{})
	if err == nil || err.Error() != "identifier must be a valid email or phone number" {
		t.Fatalf("expected invalid identifier error, got %v", err)
	}
}

func TestImpersonateUserGeneratesTokenWithOriginalUserClaims(t *testing.T) {

	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens: testUserTokens(t),
		UserRepo: &userRepoMock{
			usersByID: map[string]domainuser.Users{
				"admin-1": {ID: "admin-1", Role: domainuser.RoleAdmin},
				"target-1": {
					ID:    "target-1",
					Name:  "Target User",
					Role:  domainuser.RoleStaff,
					Email: "target@example.com",
				},
			},
		},
		BlacklistRepo:  &authRepoMock{},
		RoleRepo:       &roleRepoUserMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}

	token, err := service.ImpersonateUser(context.Background(), authActor("admin-1", "Admin User", domainuser.RoleAdmin), "target-1", "support case", domainuser.ActorBinding{})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	claims, err := testUserTokens(t).Claims(token)
	if err != nil {
		t.Fatalf("failed to parse token claims: %v", err)
	}

	if claims["user_id"] != "target-1" {
		t.Fatalf("expected target user id in claims, got %v", claims["user_id"])
	}
	if claims["is_impersonated"] != true {
		t.Fatalf("expected impersonation flag in claims, got %v", claims["is_impersonated"])
	}
	if claims["original_user_id"] != "admin-1" {
		t.Fatalf("expected original user id in claims, got %v", claims["original_user_id"])
	}
}

func TestImpersonateUserRejectsSuperadminTargetForNonSuperadmin(t *testing.T) {
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens: testUserTokens(t),
		UserRepo: &userRepoMock{
			usersByID: map[string]domainuser.Users{
				"admin-1": {ID: "admin-1", Role: domainuser.RoleAdmin},
				"target-1": {
					ID:   "target-1",
					Name: "Superadmin User",
					Role: domainuser.RoleSuperAdmin,
				},
			},
		},
		BlacklistRepo:  &authRepoMock{},
		RoleRepo:       &roleRepoUserMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}

	_, err := service.ImpersonateUser(context.Background(), authActor("admin-1", "Admin User", domainuser.RoleAdmin), "target-1", "support case", domainuser.ActorBinding{})
	if !errors.Is(err, domainuser.ErrNotFound) {
		t.Fatalf("a superadmin target must look absent to a non-superadmin, got %v", err)
	}
}

func TestStopImpersonationReturnsOriginalUserToken(t *testing.T) {

	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens: testUserTokens(t),
		UserRepo: &userRepoMock{
			usersByID: map[string]domainuser.Users{
				"admin-1": {
					ID:   "admin-1",
					Name: "Admin User",
					Role: domainuser.RoleAdmin,
				},
			},
		},
		BlacklistRepo:  &authRepoMock{},
		RoleRepo:       &roleRepoUserMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}

	token, err := service.StopImpersonation(context.Background(), impersonatedActor("target-1", "Target User", domainuser.RoleStaff, "admin-1", "Admin User", domainuser.RoleAdmin), 0)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	claims, err := testUserTokens(t).Claims(token)
	if err != nil {
		t.Fatalf("failed to parse token claims: %v", err)
	}

	if claims["user_id"] != "admin-1" {
		t.Fatalf("expected original user id in claims, got %v", claims["user_id"])
	}
	if _, exists := claims["is_impersonated"]; exists {
		t.Fatalf("expected impersonation flag to be absent after stop, got %v", claims["is_impersonated"])
	}
}

func TestLoginWithGoogleReturnsExistingUser(t *testing.T) {
	originalVerifier := googleIDTokenVerifier
	googleIDTokenVerifier = func(_ context.Context, idToken string, _ []string) (googleTokenInfo, error) {
		return googleTokenInfo{
			Email:         "Jane.Doe@Example.COM",
			EmailVerified: "true",
			Subject:       "google-sub-1",
			Name:          "Jane Doe",
			Audience:      "client-id",
		}, nil
	}
	defer func() { googleIDTokenVerifier = originalVerifier }()

	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens: testUserTokens(t),
		UserRepo: &userRepoMock{
			emailUser: domainuser.Users{
				ID:    "user-1",
				Name:  "Jane Doe",
				Email: "jane.doe@example.com",
				Role:  domainuser.RoleViewer,
			},
		},
		BlacklistRepo:  &authRepoMock{},
		RoleRepo:       &roleRepoUserMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}

	user, isNewUser, err := service.LoginWithGoogle(context.Background(), dtouser.GoogleLogin{IDToken: "token"}, dtouser.LoginMetadata{IP: "127.0.0.1", UserAgent: "test-agent"}, true)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if isNewUser {
		t.Fatal("expected existing user login, got isNewUser=true")
	}
	if user.ID != "user-1" {
		t.Fatalf("expected existing user, got %+v", user)
	}
}

func TestLoginWithGoogleCreatesNewViewerUser(t *testing.T) {
	originalVerifier := googleIDTokenVerifier
	googleIDTokenVerifier = func(_ context.Context, idToken string, _ []string) (googleTokenInfo, error) {
		return googleTokenInfo{
			Email:         "New.User@Example.COM",
			EmailVerified: "true",
			Subject:       "google-sub-2",
			Name:          "new user",
			Audience:      "client-id",
		}, nil
	}
	defer func() { googleIDTokenVerifier = originalVerifier }()

	userRepo := &userRepoMock{emailErr: domainuser.ErrNotFound}
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:        testUserTokens(t),
		UserRepo:      userRepo,
		BlacklistRepo: &authRepoMock{},
		RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
			domainuser.RoleViewer: {ID: "role-viewer", Name: domainuser.RoleViewer},
		}},
		PermissionRepo: &permissionRepoUserMock{},
	}

	user, isNewUser, err := service.LoginWithGoogle(context.Background(), dtouser.GoogleLogin{IDToken: "token"}, dtouser.LoginMetadata{IP: "127.0.0.1", UserAgent: "test-agent"}, true)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if !isNewUser {
		t.Fatal("expected new user registration, got isNewUser=false")
	}
	if user.Email != "new.user@example.com" {
		t.Fatalf("expected normalized email, got %s", user.Email)
	}
	if user.Role != domainuser.RoleViewer {
		t.Fatalf("expected viewer role, got %s", user.Role)
	}
	if userRepo.user.Password == "" {
		t.Fatal("expected generated password hash for google user")
	}
}

func TestLoginWithGoogleRejectsNewUserWhenPublicRegistrationDisabled(t *testing.T) {
	originalVerifier := googleIDTokenVerifier
	googleIDTokenVerifier = func(_ context.Context, idToken string, _ []string) (googleTokenInfo, error) {
		return googleTokenInfo{
			Email:         "new.user@example.com",
			EmailVerified: "true",
			Subject:       "google-sub-3",
			Name:          "new user",
			Audience:      "client-id",
		}, nil
	}
	defer func() { googleIDTokenVerifier = originalVerifier }()

	userRepo := &userRepoMock{emailErr: domainuser.ErrNotFound}
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:        testUserTokens(t),
		UserRepo:      userRepo,
		BlacklistRepo: &authRepoMock{},
		RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
			domainuser.RoleViewer: {ID: "role-viewer", Name: domainuser.RoleViewer},
		}},
		PermissionRepo: &permissionRepoUserMock{},
	}

	_, _, err := service.LoginWithGoogle(
		context.Background(),
		dtouser.GoogleLogin{IDToken: "token"},
		dtouser.LoginMetadata{IP: "127.0.0.1", UserAgent: "test-agent"},
		false,
	)
	if !errors.Is(err, domainuser.ErrPublicRegistrationDisabled) {
		t.Fatalf("expected domainuser.ErrPublicRegistrationDisabled, got %v", err)
	}
	if userRepo.user.ID != "" {
		t.Fatalf("expected no user to be created, got %+v", userRepo.user)
	}
}

func TestResetPasswordByEmailNormalizesEmailAndUpdatesPassword(t *testing.T) {
	oldPassword, err := bcrypt.GenerateFromPassword([]byte("OldPassword1!"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("failed to hash old password: %v", err)
	}

	userRepo := &userRepoMock{
		emailUser: domainuser.Users{
			ID:       "user-1",
			Email:    "jane.doe@example.com",
			Password: string(oldPassword),
			Role:     domainuser.RoleViewer,
		},
	}
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:         testUserTokens(t),
		UserRepo:       userRepo,
		BlacklistRepo:  &authRepoMock{},
		RoleRepo:       &roleRepoUserMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}

	if err := service.ResetPasswordByEmail(context.Background(), " Jane.Doe@Example.COM ", "NewPassword1!"); err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	if userRepo.fieldsID != "user-1" || !userRepo.revoked {
		t.Fatalf("the reset must write and revoke in one update, got id=%q revoked=%v", userRepo.fieldsID, userRepo.revoked)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(userRepo.updated.Password), []byte("NewPassword1!")); err != nil {
		t.Fatalf("expected password to be updated, got %v", err)
	}
}

func TestUserServicePassThroughAndFilteringMethods(t *testing.T) {
	userRepo := &userRepoMock{
		user:      domainuser.Users{ID: "user-1", Name: "Jane", Email: "jane@example.com", Phone: "628123456789", Role: domainuser.RoleViewer},
		emailUser: domainuser.Users{ID: "user-1", Email: "jane@example.com"},
		phoneUser: domainuser.Users{ID: "user-1", Phone: "628123456789"},
		users: []domainuser.Users{
			{ID: "user-1", Role: domainuser.RoleViewer},
			{ID: "user-2", Role: domainuser.RoleSuperAdmin},
		},
	}
	service := newTestUserService(t, userRepo, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{
		userPermissions: []domainpermission.Permission{{Name: "users.list", Resource: "users", Action: "list"}},
	})

	if got, err := service.GetUserByID(context.Background(), "user-1"); err != nil || got.ID != "user-1" {
		t.Fatalf("get by id: user=%+v err=%v", got, err)
	}
	if got, err := service.GetUserByEmail(context.Background(), "jane@example.com"); err != nil || got.ID != "user-1" {
		t.Fatalf("get by email: user=%+v err=%v", got, err)
	}
	if got, err := service.GetUserByPhone(context.Background(), "628123456789"); err != nil || got.ID != "user-1" {
		t.Fatalf("get by phone: user=%+v err=%v", got, err)
	}
	if got, err := service.GetUserByAuth(context.Background(), "user-1"); err != nil || got["id"] != "user-1" {
		t.Fatalf("get by auth: user=%+v err=%v", got, err)
	}

	users, total, err := service.GetAllUsers(context.Background(), authActor("viewer-1", "Viewer", domainuser.RoleViewer), dtoshared.ListRequest{})
	if err != nil || total != 1 || len(users) != 1 || users[0].Role == domainuser.RoleSuperAdmin {
		t.Fatalf("expected superadmin filtered for non-superadmin, users=%+v total=%d err=%v", users, total, err)
	}
	users, total, err = service.GetAllUsers(context.Background(), authActor("root", "Root", domainuser.RoleSuperAdmin), dtoshared.ListRequest{})
	if err != nil || total != 2 || len(users) != 2 {
		t.Fatalf("expected superadmin to see all users, users=%+v total=%d err=%v", users, total, err)
	}

	logoutToken, err := testUserTokens(t).Generate(userRepo.user.ID, userRepo.user.Name, userRepo.user.Role, time.Time{})
	if err != nil {
		t.Fatalf("generate logout token: %v", err)
	}
	if err := service.LogoutUser(context.Background(), logoutToken); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if err := service.Delete(context.Background(), authActor("root", "Root", domainuser.RoleSuperAdmin), "user-1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if userRepo.deletedID != "user-1" {
		t.Fatalf("expected delete delegation, got %q", userRepo.deletedID)
	}
}

func TestChangePasswordAndForgotResetPasswordFlows(t *testing.T) {
	oldPassword, err := bcrypt.GenerateFromPassword([]byte("OldPassword1!"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	userRepo := &userRepoMock{
		user:      domainuser.Users{ID: "user-1", Email: "jane@example.com", Password: string(oldPassword), Role: domainuser.RoleViewer},
		emailUser: domainuser.Users{ID: "user-1", Email: "jane@example.com", Password: string(oldPassword), Role: domainuser.RoleViewer},
	}
	authRepo := &authRepoMock{}
	service := newTestUserService(t, userRepo, authRepo, &roleRepoUserMock{}, &permissionRepoUserMock{})

	cutoff, err := service.ChangePassword(context.Background(), "user-1", dtouser.ChangePassword{CurrentPassword: "OldPassword1!", NewPassword: "NewPassword1!"})
	if err != nil || cutoff.IsZero() || !userRepo.revoked {
		t.Fatalf("change password: cutoff=%v revoked=%v err=%v", cutoff, userRepo.revoked, err)
	}

	if userRepo.updated.PasswordChangedAt == nil {
		t.Fatal("expected the password change to be stored")
	}
}

func TestRegisterUserValidationAndRepositoryErrors(t *testing.T) {
	service := newTestUserService(t, &userRepoMock{
		emailUser: domainuser.Users{ID: "existing-email"},
	}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	_, err := service.RegisterUser(context.Background(), dtouser.Register{
		Name:     "Jane Doe",
		Email:    "jane@example.com",
		Phone:    "08123456789",
		Password: "Password1!",
	})
	if !errors.Is(err, domainuser.ErrDuplicate) {
		t.Fatalf("expected duplicate email error, got %v", err)
	}

	service = newTestUserService(t, &userRepoMock{
		phoneUser: domainuser.Users{ID: "existing-phone"},
	}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	_, err = service.RegisterUser(context.Background(), dtouser.Register{
		Name:     "Jane Doe",
		Email:    "jane@example.com",
		Phone:    "08123456789",
		Password: "Password1!",
	})
	if !errors.Is(err, domainuser.ErrDuplicate) {
		t.Fatalf("expected duplicate phone error, got %v", err)
	}

	service = newTestUserService(t, &userRepoMock{}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	_, err = service.RegisterUser(context.Background(), dtouser.Register{
		Name:     "Jane Doe",
		Email:    "jane@example.com",
		Phone:    "08123456789",
		Password: "weak",
	})
	if err == nil || err.Error() != "password must be at least 8 characters long" {
		t.Fatalf("expected weak password error, got %v", err)
	}

	service = newTestUserService(t, &userRepoMock{storeErr: errors.New("insert failed")}, &authRepoMock{}, &roleRepoUserMock{roles: map[string]domainrole.Role{
		domainuser.RoleViewer: {ID: "role-viewer", Name: domainuser.RoleViewer},
	}}, &permissionRepoUserMock{})
	_, err = service.RegisterUser(context.Background(), dtouser.Register{
		Name:          "Jane Doe",
		Email:         "jane@example.com",
		Phone:         "08123456789",
		Password:      "Password1!",
		EmailVerified: true,
	})
	if err == nil || err.Error() != "insert failed" {
		t.Fatalf("expected store error, got %v", err)
	}
}

func TestAdminCreateUserValidationBranches(t *testing.T) {
	service := newTestUserService(t, &userRepoMock{emailUser: domainuser.Users{ID: "existing-email"}}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	_, err := service.AdminCreateUser(context.Background(), authActor("admin-1", "Admin", domainuser.RoleAdmin, "users:assign_role"), dtouser.AdminCreateUser{
		Name:     "Jane Doe",
		Email:    "jane@example.com",
		Phone:    "08123456789",
		Password: "Password1!",
		Role:     domainuser.RoleViewer,
	})
	if !errors.Is(err, domainuser.ErrDuplicate) {
		t.Fatalf("expected duplicate email, got %v", err)
	}

	service = newTestUserService(t, &userRepoMock{phoneUser: domainuser.Users{ID: "existing-phone"}}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	_, err = service.AdminCreateUser(context.Background(), authActor("admin-1", "Admin", domainuser.RoleAdmin, "users:assign_role"), dtouser.AdminCreateUser{
		Name:     "Jane Doe",
		Email:    "jane@example.com",
		Phone:    "08123456789",
		Password: "Password1!",
		Role:     domainuser.RoleViewer,
	})
	if !errors.Is(err, domainuser.ErrDuplicate) {
		t.Fatalf("expected duplicate phone, got %v", err)
	}

	service = newTestUserService(t, &userRepoMock{}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	_, err = service.AdminCreateUser(context.Background(), authActor("admin-1", "Admin", domainuser.RoleAdmin, "users:assign_role"), dtouser.AdminCreateUser{
		Name:     "Jane Doe",
		Email:    "jane@example.com",
		Phone:    "08123456789",
		Password: "Password1!",
		Role:     domainuser.RoleSuperAdmin,
	})
	if err == nil || !errors.Is(err, domainuser.ErrRoleAboveActor) {
		t.Fatalf("expected superadmin creation guard, got %v", err)
	}

	service = newTestUserService(t, &userRepoMock{}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{err: errors.New("permission lookup failed")})
	_, err = service.AdminCreateUser(context.Background(), authActor("admin-1", "Admin", domainuser.RoleAdmin), dtouser.AdminCreateUser{
		Name:     "Jane Doe",
		Email:    "jane@example.com",
		Phone:    "08123456789",
		Password: "Password1!",
		Role:     domainuser.RoleStaff,
	})
	if err == nil || err.Error() != "permission lookup failed" {
		t.Fatalf("expected permission repo error, got %v", err)
	}

	service = newTestUserService(t, &userRepoMock{storeErr: errors.New("insert failed")}, &authRepoMock{}, &roleRepoUserMock{roles: map[string]domainrole.Role{
		domainuser.RoleViewer: {ID: "role-viewer", Name: domainuser.RoleViewer},
	}}, &permissionRepoUserMock{})
	_, err = service.AdminCreateUser(context.Background(), authActor("admin-1", "Admin", domainuser.RoleAdmin), dtouser.AdminCreateUser{
		Name:     "Jane Doe",
		Email:    "jane@example.com",
		Phone:    "",
		Password: "Password1!",
		Role:     domainuser.RoleViewer,
	})
	if err == nil || err.Error() != "insert failed" {
		t.Fatalf("expected store error, got %v", err)
	}
}

func TestUserServiceLoginAndChangePasswordErrors(t *testing.T) {
	oldPassword, err := bcrypt.GenerateFromPassword([]byte("OldPassword1!"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}

	service := newTestUserService(t, &userRepoMock{
		emailUser: domainuser.Users{ID: "user-1", Email: "jane@example.com", Password: string(oldPassword), Role: domainuser.RoleViewer},
		updateErr: errors.New("update failed"),
	}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	_, err = service.LoginUser(context.Background(), dtouser.Login{Identifier: "jane@example.com", Password: "OldPassword1!"}, dtouser.LoginMetadata{})
	if err == nil || err.Error() != "update failed" {
		t.Fatalf("expected login update error, got %v", err)
	}

	service = newTestUserService(t, &userRepoMock{user: domainuser.Users{ID: "user-1", Password: string(oldPassword)}, updateErr: errors.New("update failed")}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	_, err = service.ChangePassword(context.Background(), "user-1", dtouser.ChangePassword{CurrentPassword: "OldPassword1!", NewPassword: "NewPassword1!"})
	if err == nil || err.Error() != "update failed" {
		t.Fatalf("expected password update error, got %v", err)
	}
}

func TestUserServiceUpdateErrorBranches(t *testing.T) {
	service := newTestUserService(t, &userRepoMock{user: domainuser.Users{ID: "root", Role: domainuser.RoleSuperAdmin}}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	_, err := service.Update(context.Background(), authActor("admin-1", "Admin", domainuser.RoleAdmin), "root", dtouser.Update{Name: "Root"})
	if err == nil || !errors.Is(err, domainuser.ErrNotFound) {
		t.Fatalf("expected superadmin modify guard, got %v", err)
	}

	service = newTestUserService(t, &userRepoMock{user: domainuser.Users{ID: "user-1", Role: domainuser.RoleViewer}}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	_, err = service.Update(context.Background(), authActor("admin-1", "Admin", domainuser.RoleAdmin), "user-1", dtouser.Update{Role: domainuser.RoleStaff})
	if !errors.Is(err, domainuser.ErrAccessDenied) {
		t.Fatalf("expected role assignment permission guard, got %v", err)
	}

	service = newTestUserService(t, &userRepoMock{user: domainuser.Users{ID: "user-1", Role: domainuser.RoleViewer}, updateErr: errors.New("update failed")}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	_, err = service.Update(context.Background(), authActor("user-1", "Jane", domainuser.RoleViewer), "user-1", dtouser.Update{Name: "Jane Updated"})
	if err == nil || err.Error() != "update failed" {
		t.Fatalf("expected update error, got %v", err)
	}
}

func TestUserServiceChangePasswordRejectsSamePassword(t *testing.T) {
	service := newTestUserService(t, &userRepoMock{}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	_, err := service.ChangePassword(context.Background(), "user-1", dtouser.ChangePassword{CurrentPassword: "SamePassword1!", NewPassword: "SamePassword1!"})
	if !errors.Is(err, domainuser.ErrSamePassword) {
		t.Fatalf("expected same password error, got %v", err)
	}
}

func TestUserServiceResetPasswordByEmailReturnsNotFound(t *testing.T) {
	service := newTestUserService(t, &userRepoMock{emailErr: domainuser.ErrNotFound}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	if err := service.ResetPasswordByEmail(context.Background(), "missing@example.com", "Password1!"); err == nil || err.Error() != "user not found" {
		t.Fatalf("expected reset by email missing user, got %v", err)
	}
}

func TestUserServiceLogoutAndListErrors(t *testing.T) {
	user := domainuser.Users{ID: "user-1", Email: "jane@example.com", Role: domainuser.RoleViewer}
	logoutToken, err := testUserTokens(t).Generate(user.ID, user.Name, user.Role, time.Time{})
	if err != nil {
		t.Fatalf("generate logout token: %v", err)
	}
	service := newTestUserService(t, &userRepoMock{}, &authRepoMock{err: errors.New("blacklist failed")}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	if err := service.LogoutUser(context.Background(), logoutToken); err == nil || err.Error() != "blacklist failed" {
		t.Fatalf("expected logout store error, got %v", err)
	}

	service = newTestUserService(t, &userRepoMock{getAllErr: errors.New("list failed")}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	if _, _, err := service.GetAllUsers(context.Background(), domainauth.Actor{}, dtoshared.ListRequest{}); err == nil || err.Error() != "list failed" {
		t.Fatalf("expected get all error, got %v", err)
	}
}

func TestImpersonationValidationBranches(t *testing.T) {
	service := newTestUserService(t, &userRepoMock{}, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	if _, err := service.ImpersonateUser(context.Background(), impersonatedActor("target-1", "Target", domainuser.RoleViewer, "admin-1", "Admin", domainuser.RoleAdmin), "target-2", "support case", domainuser.ActorBinding{}); !errors.Is(err, domainuser.ErrNestedImpersonation) {
		t.Fatalf("expected nested impersonation error, got %v", err)
	}
	if _, err := service.ImpersonateUser(context.Background(), authActor("user-1", "Jane", domainuser.RoleViewer), "", "support case", domainuser.ActorBinding{}); !errors.Is(err, domainuser.ErrTargetRequired) {
		t.Fatalf("expected missing target error, got %v", err)
	}
	if _, err := service.ImpersonateUser(context.Background(), authActor("user-1", "Jane", domainuser.RoleViewer), "user-1", "support case", domainuser.ActorBinding{}); !errors.Is(err, domainuser.ErrSelfImpersonation) {
		t.Fatalf("expected self impersonation error, got %v", err)
	}

	if _, err := service.StopImpersonation(context.Background(), authActor("user-1", "Jane", domainuser.RoleViewer), 0); !errors.Is(err, domainuser.ErrOriginalRequired) {
		t.Fatalf("expected missing original user error, got %v", err)
	}
	if _, err := service.StopImpersonation(context.Background(), impersonatedActor("user-1", "Jane", domainuser.RoleViewer, "user-1", "Jane", domainuser.RoleViewer), 0); !errors.Is(err, domainuser.ErrNotImpersonated) {
		t.Fatalf("expected not impersonated error, got %v", err)
	}
}

const testUserJWTKey = "test-secret-must-be-at-least-32-bytes"

func testUserTokens(t *testing.T) *token.Tokens {
	t.Helper()
	tokens, err := token.New(token.Config{Key: testUserJWTKey, AppName: "test-app", AccessTTL: time.Hour, RefreshTTL: 2 * time.Hour})
	if err != nil {
		t.Fatalf("failed to build tokens: %v", err)
	}
	return tokens
}

func newTestUserService(t *testing.T, userRepo Repository, blacklistRepo TokenRevocations, roleRepo RoleRepository, permissionRepo PermissionRepository) *Service {
	t.Helper()
	return NewService(userRepo, blacklistRepo, roleRepo, permissionRepo, Options{PasswordPolicy: legacyTestPolicy(), Tokens: testUserTokens(t)})
}

func TestRegisterUserUsesConfiguredDefaultRole(t *testing.T) {
	userRepo := &userRepoMock{}
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:      testUserTokens(t),
		DefaultRole: "Member",
		UserRepo:    userRepo,
		RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
			"member": {ID: "role-member", Name: "member"},
		}},
		BlacklistRepo:  &authRepoMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}

	user, err := service.RegisterUser(context.Background(), dtouser.Register{
		Name: "Jane Doe", Email: "jane@example.com", Phone: "08123456789", Password: "Password1!",
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if user.Role != "member" || user.RoleID == nil || *user.RoleID != "role-member" {
		t.Fatalf("expected configured default role, got role=%q roleId=%v", user.Role, user.RoleID)
	}
}

func TestAdminCreateUserDoesNotRequireAssignRoleForConfiguredDefaultRole(t *testing.T) {
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:      testUserTokens(t),
		DefaultRole: "member",
		UserRepo:    &userRepoMock{},
		RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
			"member":              {ID: "role-member", Name: "member"},
			domainuser.RoleViewer: {ID: "role-viewer", Name: domainuser.RoleViewer},
		}},
		BlacklistRepo:  &authRepoMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}
	req := dtouser.AdminCreateUser{Name: "Jane Doe", Email: "jane@example.com", Phone: "08123456789", Password: "Password1!"}

	req.Role = "member"
	if _, err := service.AdminCreateUser(context.Background(), authActor("creator-1", "Admin", domainuser.RoleAdmin), req); err != nil {
		t.Fatalf("expected default role to need no assign_role permission, got %v", err)
	}

	req.Email, req.Phone, req.Role = "other@example.com", "08123456780", domainuser.RoleViewer
	_, err := service.AdminCreateUser(context.Background(), authActor("creator-1", "Admin", domainuser.RoleAdmin), req)
	if !errors.Is(err, domainuser.ErrAccessDenied) {
		t.Fatalf("expected viewer to need assign_role when it is not the default role, got %v", err)
	}
}

func TestLoginWithGooglePassesConfiguredClientIDsAndDefaultRole(t *testing.T) {
	var gotIDs []string
	originalVerifier := googleIDTokenVerifier
	googleIDTokenVerifier = func(_ context.Context, _ string, clientIDs []string) (googleTokenInfo, error) {
		gotIDs = clientIDs
		return googleTokenInfo{Email: "new@example.com", EmailVerified: "true", Subject: "google-sub-2", Name: "New User", Audience: "client-a"}, nil
	}
	defer func() { googleIDTokenVerifier = originalVerifier }()

	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:          testUserTokens(t),
		DefaultRole:     "member",
		GoogleClientIDs: []string{"client-a", "client-b"},
		UserRepo:        &userRepoMock{emailErr: domainuser.ErrNotFound},
		RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
			"member": {ID: "role-member", Name: "member"},
		}},
		BlacklistRepo:  &authRepoMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}

	user, isNew, err := service.LoginWithGoogle(context.Background(), dtouser.GoogleLogin{IDToken: "token"}, dtouser.LoginMetadata{}, true)
	if err != nil || !isNew {
		t.Fatalf("expected new user, got isNew=%v err=%v", isNew, err)
	}
	if user.Role != "member" {
		t.Fatalf("expected configured default role for google signup, got %q", user.Role)
	}
	if len(gotIDs) != 2 || gotIDs[0] != "client-a" || gotIDs[1] != "client-b" {
		t.Fatalf("expected configured client ids to reach the verifier, got %v", gotIDs)
	}
}

func TestRegisterUserTreatsPrivilegedDefaultRoleAsViewer(t *testing.T) {
	for _, configured := range []string{"superadmin", "admin", " SuperAdmin ", "ADMIN"} {
		service := &Service{PasswordPolicy: legacyTestPolicy(),
			Tokens:      testUserTokens(t),
			DefaultRole: configured,
			UserRepo:    &userRepoMock{},
			RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
				domainuser.RoleViewer:     {ID: "role-viewer", Name: domainuser.RoleViewer},
				domainuser.RoleSuperAdmin: {ID: "role-superadmin", Name: domainuser.RoleSuperAdmin},
				domainuser.RoleAdmin:      {ID: "role-admin", Name: domainuser.RoleAdmin},
			}},
			BlacklistRepo:  &authRepoMock{},
			PermissionRepo: &permissionRepoUserMock{},
		}

		user, err := service.RegisterUser(context.Background(), dtouser.Register{
			Name: "Jane Doe", Email: "jane@example.com", Phone: "08123456789", Password: "Password1!",
		})
		if err != nil {
			t.Fatalf("DefaultRole %q: expected success, got %v", configured, err)
		}
		if user.Role != domainuser.RoleViewer || user.RoleID == nil || *user.RoleID != "role-viewer" {
			t.Fatalf("DefaultRole %q: expected a viewer, got role=%q roleId=%v", configured, user.Role, user.RoleID)
		}
	}
}

func TestPrivilegedDefaultRoleDoesNotSkipAssignRoleCheck(t *testing.T) {
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:      testUserTokens(t),
		DefaultRole: "admin",
		UserRepo:    &userRepoMock{},
		RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
			domainuser.RoleAdmin: {ID: "role-admin", Name: domainuser.RoleAdmin},
		}},
		BlacklistRepo:  &authRepoMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}
	_, err := service.AdminCreateUser(context.Background(), authActor("creator-1", "Admin", domainuser.RoleAdmin), dtouser.AdminCreateUser{
		Name: "Jane Doe", Email: "jane@example.com", Phone: "08123456789", Password: "Password1!", Role: domainuser.RoleAdmin,
	})
	if !errors.Is(err, domainuser.ErrAccessDenied) {
		t.Fatalf("expected assign_role to be required for admin even when configured as default, got %v", err)
	}
}

func TestRegisterUserFailsWhenDefaultRoleDoesNotExist(t *testing.T) {
	userRepo := &userRepoMock{}
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:         testUserTokens(t),
		DefaultRole:    "ghost",
		UserRepo:       userRepo,
		RoleRepo:       &roleRepoUserMock{roles: map[string]domainrole.Role{}},
		BlacklistRepo:  &authRepoMock{},
		PermissionRepo: &permissionRepoUserMock{},
	}

	_, err := service.RegisterUser(context.Background(), dtouser.Register{
		Name: "Jane Doe", Email: "jane@example.com", Phone: "08123456789", Password: "Password1!",
	})
	if err == nil || err.Error() != "role ghost is not configured" {
		t.Fatalf("expected missing default role error, got %v", err)
	}
	if userRepo.user.ID != "" {
		t.Fatalf("expected no user to be stored, got %+v", userRepo.user)
	}
}

func otherAppUserTokens(t *testing.T) *token.Tokens {
	t.Helper()
	tokens, err := token.New(token.Config{Key: testUserJWTKey, AppName: "other-app", AccessTTL: time.Hour, RefreshTTL: 2 * time.Hour})
	if err != nil {
		t.Fatalf("failed to build tokens: %v", err)
	}
	return tokens
}

func TestLogoutUserRejectsTokenFromOtherApp(t *testing.T) {
	user := domainuser.Users{ID: "user-1", Email: "jane@example.com", Role: domainuser.RoleViewer}
	foreign, err := otherAppUserTokens(t).Generate(user.ID, user.Name, user.Role, time.Time{})
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	authRepo := &authRepoMock{}
	service := newTestUserService(t, &userRepoMock{}, authRepo, &roleRepoUserMock{}, &permissionRepoUserMock{})
	if err := service.LogoutUser(context.Background(), foreign); err == nil {
		t.Fatal("expected logout to reject a token from another app")
	}
	if authRepo.stored.Token != "" {
		t.Fatal("expected a foreign token not to be written to the blacklist")
	}
}

func TestIsTokenRevokedAsksTheRevocationStore(t *testing.T) {
	repo := &authRepoMock{tokens: map[string]struct{}{"revoked": {}}}
	service := newTestUserService(t, &userRepoMock{}, repo, &roleRepoUserMock{}, &permissionRepoUserMock{})

	if ok, err := service.IsTokenRevoked(context.Background(), "revoked"); err != nil || !ok {
		t.Fatalf("expected revoked token, ok=%v err=%v", ok, err)
	}
	if ok, err := service.IsTokenRevoked(context.Background(), "fresh"); err != nil || ok {
		t.Fatalf("expected live token, ok=%v err=%v", ok, err)
	}
	repo.existsErr = errors.New("store down")
	if _, err := service.IsTokenRevoked(context.Background(), "x"); err == nil || err.Error() != "store down" {
		t.Fatalf("expected store error, got %v", err)
	}
}

func TestRegisterUserUsesInjectedIDGenerator(t *testing.T) {
	userRepo := &userRepoMock{}
	service := NewService(userRepo, &authRepoMock{}, &roleRepoUserMock{roles: map[string]domainrole.Role{
		"viewer": {ID: "role-viewer", Name: "viewer"},
	}}, &permissionRepoUserMock{}, Options{PasswordPolicy: legacyTestPolicy(), Tokens: testUserTokens(t), NewID: func() string { return "user-fixed" }})

	user, err := service.RegisterUser(context.Background(), dtouser.Register{
		Name: "Jane Doe", Email: "jane@example.com", Phone: "08123456789", Password: "Password1!",
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if user.ID != "user-fixed" {
		t.Fatalf("expected injected id, got %q", user.ID)
	}
}

// Regression: see TestRoleServiceCreateDoesNotTurnEntitiesIntoMarkup.
func TestRegisterUserDoesNotTurnEntitiesIntoMarkup(t *testing.T) {
	service := &Service{PasswordPolicy: legacyTestPolicy(),
		Tokens:        testUserTokens(t),
		UserRepo:      &userRepoMock{},
		BlacklistRepo: &authRepoMock{},
		RoleRepo: &roleRepoUserMock{roles: map[string]domainrole.Role{
			domainuser.RoleViewer: {ID: "role-viewer", Name: domainuser.RoleViewer},
		}},
		PermissionRepo: &permissionRepoUserMock{},
	}

	user, err := service.RegisterUser(context.Background(), dtouser.Register{
		Name:     "  &lt;script&gt;alert(1)&lt;/script&gt; ",
		Email:    "xss@example.com",
		Phone:    "08123456780",
		Password: "Password1!",
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if strings.Contains(user.Name, "<") || strings.Contains(user.Name, ">") {
		t.Fatalf("name must stay escaped text, got %q", user.Name)
	}
}

func TestGetAllUsersExcludesSuperadminsInTheQueryForOthers(t *testing.T) {
	repo := &userRepoMock{users: []domainuser.Users{{ID: "1", Role: "viewer"}, {ID: "2", Role: domainuser.RoleSuperAdmin}, {ID: "3", Role: "staff"}}}
	svc := newTestUserService(t, repo, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	users, total, err := svc.GetAllUsers(context.Background(), authActor("a", "A", domainuser.RoleAdmin), dtoshared.ListRequest{})
	if err != nil || len(users) != 2 || total != 2 {
		t.Fatalf("users=%d total=%d err=%v, want the total to agree with the rows", len(users), total, err)
	}
	if repo.excludedRole != domainuser.RoleSuperAdmin {
		t.Fatalf("the exclusion must happen in the query, got %q", repo.excludedRole)
	}
}

func TestGetUserForActorHidesSuperadmins(t *testing.T) {
	repo := &userRepoMock{user: domainuser.Users{ID: "root", Role: domainuser.RoleSuperAdmin}}
	svc := newTestUserService(t, repo, &authRepoMock{}, &roleRepoUserMock{}, &permissionRepoUserMock{})
	if _, err := svc.GetUserForActor(context.Background(), authActor("a", "A", domainuser.RoleAdmin), "root"); !errors.Is(err, domainuser.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound for a non-superadmin", err)
	}
	if got, err := svc.GetUserForActor(context.Background(), authActor("r", "R", domainuser.RoleSuperAdmin), "root"); err != nil || got.ID != "root" {
		t.Fatalf("a superadmin sees it: %v %v", got.ID, err)
	}
}

func (m *userRepoMock) MarkEmailVerified(_ context.Context, email string) error {
	m.verifiedEmail = email
	return nil
}
