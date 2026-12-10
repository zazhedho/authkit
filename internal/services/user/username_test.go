package user

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"

	"golang.org/x/crypto/bcrypt"
)

func TestUsernameUpdateFormat(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		input, want string
		valid       bool
	}{
		{"sample_", "sample_", true}, {"_sample", "_sample", true}, {"a.b", "a.b", true}, {"abc", "abc", true},
		{"  SAMPLE  ", "sample", true}, {"a-b", "", false}, {".ab", "", false}, {"ab.", "", false},
		{"a..b", "", false}, {"ab", "", false}, {strings.Repeat("a", 31), "", false}, {"аbc", "", false}, {"Kbc", "", false},
		{"a bc", "", false}, {"admin", "", false}, {"root", "", false}, {"support", "", false}, {"system", "", false}, {"api", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			repo := &userRepoMock{user: domainuser.Users{ID: "u", Role: domainuser.RoleViewer, Password: string(hash)}}
			service := &Service{UserRepo: repo}
			var req dtouser.Update
			if err := json.Unmarshal([]byte(fmt.Sprintf(`{"username":%q,"current_password":"test-password"}`, tc.input)), &req); err != nil {
				t.Fatal(err)
			}
			_, err := service.Update(context.Background(), authActor("u", "u", domainuser.RoleViewer), "u", req)
			if tc.valid {
				if err != nil || repo.fields["username"] != tc.want {
					t.Fatalf("username = %v, error = %v; want %q", repo.fields["username"], err, tc.want)
				}
			} else if err == nil {
				t.Fatal("invalid username accepted")
			}
		})
	}
}

func TestUsernameUpdateRequiresPassword(t *testing.T) {
	repo := &userRepoMock{user: domainuser.Users{ID: "u", Role: domainuser.RoleViewer}}
	service := &Service{UserRepo: repo}
	var req dtouser.Update
	if err := json.Unmarshal([]byte(`{"username":"sample"}`), &req); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Update(context.Background(), authActor("u", "u", domainuser.RoleViewer), "u", req); err == nil {
		t.Fatal("username change accepted without password")
	}
}

func TestUsernameReservedConfig(t *testing.T) {
	service := &Service{ReservedUsernames: []string{"  Custom  "}}
	if _, err := service.normalizeUsername("CUSTOM"); err == nil {
		t.Fatal("configured reserved username accepted")
	}
}

func TestUsernameUpdateWrongPasswordAndNoRevocation(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("correct"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	repo := &userRepoMock{user: domainuser.Users{ID: "u", Role: domainuser.RoleViewer, Password: string(hash)}}
	service := &Service{UserRepo: repo}
	actor := authActor("u", "u", domainuser.RoleViewer)
	if _, err := service.Update(context.Background(), actor, "u", dtouser.Update{Username: "sample", CurrentPassword: "wrong"}); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, err := service.Update(context.Background(), actor, "u", dtouser.Update{Username: "sample", CurrentPassword: "correct"}); err != nil {
		t.Fatal(err)
	}
	if repo.revoked {
		t.Fatal("username change revoked tokens")
	}
}

func TestUsernameUpdateByAdminNeedsNoTargetPassword(t *testing.T) {
	repo := &userRepoMock{user: domainuser.Users{ID: "target", Role: domainuser.RoleViewer}}
	service := &Service{UserRepo: repo}
	actor := authActor("admin", "admin", domainuser.RoleSuperAdmin)
	if _, err := service.Update(context.Background(), actor, "target", dtouser.Update{Username: "sample"}); err != nil {
		t.Fatalf("admin username change: %v", err)
	}
	if repo.fields["username"] != "sample" {
		t.Fatalf("username = %v", repo.fields["username"])
	}
}
