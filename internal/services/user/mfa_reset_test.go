package user

import (
	"context"
	"errors"
	"testing"
	"time"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
	domainpermission "github.com/zazhedho/authkit/internal/domain/permission"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
)

type mfaResetUserRepository struct {
	Repository
	target domainuser.Users
	fields map[string]any
	cutoff time.Time
	calls  int
}

func (r *mfaResetUserRepository) GetByID(context.Context, string) (domainuser.Users, error) {
	return r.target, nil
}

func (r *mfaResetUserRepository) UpdateFieldsRevoking(_ context.Context, _ string, fields map[string]any) (time.Time, error) {
	r.calls++
	r.fields = fields
	return r.cutoff, nil
}

type mfaResetPermissionRepository struct {
	PermissionRepository
	actorPermissions  []domainpermission.Permission
	targetPermissions []domainpermission.Permission
}

func (r *mfaResetPermissionRepository) GetUserPermissions(context.Context, string) ([]domainpermission.Permission, error) {
	return r.actorPermissions, nil
}

func (r *mfaResetPermissionRepository) GetByRoleName(context.Context, string) ([]domainpermission.Permission, error) {
	return r.targetPermissions, nil
}

type mfaResetSessionRevoker struct {
	userIDs []string
	err     error
}

func (r *mfaResetSessionRevoker) DestroyAllUserSessions(_ context.Context, userID string) error {
	r.userIDs = append(r.userIDs, userID)
	return r.err
}

func TestCheckUserRoleCoverageUsesTargetRolePermissions(t *testing.T) {
	userRepo := &mfaResetUserRepository{target: domainuser.Users{ID: "target", Role: "team"}}
	permissionRepo := &mfaResetPermissionRepository{
		actorPermissions: []domainpermission.Permission{{Resource: "users", Action: "update"}},
		targetPermissions: []domainpermission.Permission{
			{Resource: "users", Action: "update"},
			{Resource: "reports", Action: "view"},
		},
	}
	service := &Service{UserRepo: userRepo, PermissionRepo: permissionRepo}
	checker, ok := any(service).(interface {
		CheckUserRoleCoverage(context.Context, domainauth.Actor, string) error
	})
	if !ok {
		t.Fatal("user service does not expose target-role coverage check")
	}
	actor := domainauth.ActorOf(domainauth.New("actor", "actor", "operator", nil))
	if err := checker.CheckUserRoleCoverage(context.Background(), actor, "target"); !errors.Is(err, domainuser.ErrRoleAboveActor) {
		t.Fatalf("subset violation error = %v, want %v", err, domainuser.ErrRoleAboveActor)
	}

	permissionRepo.targetPermissions = permissionRepo.targetPermissions[:1]
	if err := checker.CheckUserRoleCoverage(context.Background(), actor, "target"); err != nil {
		t.Fatalf("covered target role rejected: %v", err)
	}
}

func TestRevokeUserTokensBumpsCutoffAndDestroysSessions(t *testing.T) {
	cutoff := time.Now()
	userRepo := &mfaResetUserRepository{cutoff: cutoff}
	sessions := &mfaResetSessionRevoker{}
	service := &Service{UserRepo: userRepo, sessions: sessions}
	revoker, ok := any(service).(interface {
		RevokeUserTokens(context.Context, string) error
	})
	if !ok {
		t.Fatal("user service does not expose token and session revocation")
	}
	if err := revoker.RevokeUserTokens(context.Background(), "target"); err != nil {
		t.Fatalf("RevokeUserTokens: %v", err)
	}
	if userRepo.calls != 1 || len(userRepo.fields) != 0 {
		t.Fatalf("revoking writes = %d, fields = %#v", userRepo.calls, userRepo.fields)
	}
	if len(sessions.userIDs) != 1 || sessions.userIDs[0] != "target" {
		t.Fatalf("destroyed sessions for = %v", sessions.userIDs)
	}
}
