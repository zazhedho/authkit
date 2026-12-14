package user

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	domainauth "github.com/zazhedho/authkit/internal/domain/auth"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
)

func TestPasswordPolicyContentRules(t *testing.T) {
	for _, tc := range []struct {
		name, password string
		reject         bool
	}{
		{"ascending digits", "Az!123zz", true},
		{"descending digits", "Az!321zz", true},
		{"ascending letters", "Xy!AbC47", true},
		{"descending letters", "Xy!CbA47", true},
		{"repeated digits", "Az!111zz", true},
		{"broken run", "Az!12a3z", false},
		{"skipped digits", "Az!13579", false},
		{"two digits", "Az!11zzz", false},
		{"repeated letters", "Az!aaa47", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := passwordPolicy{}
			p.Checker = fakePasswordChecker{}
			err := p.Validate(context.Background(), tc.password, PasswordContext{})
			if (err != nil) != tc.reject {
				t.Errorf("rejected = %v, want %v", err != nil, tc.reject)
			}
		})
	}
}

func TestPasswordPolicyPersonalInfo(t *testing.T) {
	for _, tc := range []struct {
		name, password string
		info           PasswordContext
		reject         bool
	}{
		{"unicode case", "ÄNNA!z47", PasswordContext{Name: "änna"}, true},
		{"name word", "Magic!47Stone", PasswordContext{Name: "Jane Stone"}, true},
		{"short name ignored", "Al!z4728", PasswordContext{Name: "Al Li"}, false},
		{"full short name", "Al Li!z47", PasswordContext{Name: "Al Li"}, true},
		{"email local part", "ShArk!4728", PasswordContext{Email: "shark@example.org"}, true},
		{"phone", "Az!5554728", PasswordContext{Phone: "5554728"}, true},
		{"username", "Fox_Tail!47", PasswordContext{Username: "fox_tail"}, true},
		{"username with trailing underscore", "Sample_!z47", PasswordContext{Username: "sample_"}, true},
		{"other username", "Xq!w9r47Lp", PasswordContext{Username: "fox_tail"}, false},
		{"empty username", "Xq!w9r47Lp", PasswordContext{}, false},
		{"phone in national form", "A!628147852963z", PasswordContext{Phone: "08147852963"}, true},
		{"one digit phone ignored", "Xq!w9r47Lp", PasswordContext{Phone: "(9)"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := passwordPolicy{}
			p.Checker = fakePasswordChecker{}
			err := p.Validate(context.Background(), tc.password, tc.info)
			if (err != nil) != tc.reject {
				t.Errorf("rejected = %v, want %v", err != nil, tc.reject)
			}
		})
	}
}

type fakePasswordChecker struct{}

func (fakePasswordChecker) Check(context.Context, string) (bool, error) { return false, nil }

func legacyTestPolicy() domainuser.PasswordPolicy {
	off := false
	return domainuser.PasswordPolicy{DenyPersonalInfo: &off, DenySequences: &off, MaxRepeatedDigits: new(int), Checker: fakePasswordChecker{}}
}

type failingChecker struct {
	breached bool
	err      error
}

func (f failingChecker) Check(context.Context, string) (bool, error) { return f.breached, f.err }

func TestPasswordPolicyBreachCheck(t *testing.T) {
	for _, tc := range []struct {
		name           string
		checker        failingChecker
		closed, reject bool
	}{
		{"breached", failingChecker{breached: true}, false, true},
		{"clean", failingChecker{}, false, false},
		{"fail open", failingChecker{err: errors.New("unavailable")}, false, false},
		{"fail closed", failingChecker{err: errors.New("unavailable")}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := passwordPolicy{}
			p.Checker = tc.checker
			p.BreachFailClosed = tc.closed
			err := p.Validate(context.Background(), "Az!4728q", PasswordContext{})
			if (err != nil) != tc.reject {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestHIBPChecker(t *testing.T) {
	password := "Az!4728q"
	encoded := "1A73C56C36C6C7A8A0CEEC8C94CB7E87EF5E23BF"
	for _, tc := range []struct {
		name, body     string
		status         int
		breached, fail bool
	}{
		{"found", encoded[5:] + ":42\r\n", http.StatusOK, true, false},
		{"padding", encoded[5:] + ":0\r\n", http.StatusOK, false, false},
		{"missing", strings.Repeat("F", 35) + ":1\r\n", http.StatusOK, false, false},
		{"bad status", "", http.StatusServiceUnavailable, false, true},
		{"malformed", "bad data\n", http.StatusOK, false, true},
		{"empty", "", http.StatusOK, false, true},
		{"oversized", strings.Repeat(strings.Repeat("F", 35)+":1\r\n", 60000), http.StatusOK, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/range/"+encoded[:5] || r.Header.Get("Add-Padding") != "true" {
					t.Errorf("request path %q, padding %q", r.URL.Path, r.Header.Get("Add-Padding"))
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			checker := hibpChecker{client: server.Client(), endpoint: server.URL + "/range/"}
			breached, err := checker.Check(context.Background(), password)
			if breached != tc.breached || (err != nil) != tc.fail {
				t.Fatalf("breached = %v, err = %v", breached, err)
			}
		})
	}
}

func TestPasswordPolicySwitches(t *testing.T) {
	off := false
	zero := 0
	tests := []struct {
		name, password string
		info           PasswordContext
		policy         domainuser.PasswordPolicy
	}{
		{"composition", "plain word", PasswordContext{}, domainuser.PasswordPolicy{RequireComposition: &off}},
		{"personal", "Jane!q4728", PasswordContext{Name: "Jane"}, domainuser.PasswordPolicy{DenyPersonalInfo: &off}},
		{"sequence", "Az!123qq", PasswordContext{}, domainuser.PasswordPolicy{DenySequences: &off}},
		{"repeated", "Az!111qq", PasswordContext{}, domainuser.PasswordPolicy{MaxRepeatedDigits: &zero}},
		{"breach", "Az!q4728", PasswordContext{}, domainuser.PasswordPolicy{BreachCheck: &off, Checker: failingChecker{breached: true}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.policy.Checker == nil {
				tc.policy.Checker = fakePasswordChecker{}
			}
			err := (passwordPolicy{tc.policy}).Validate(context.Background(), tc.password, tc.info)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPasswordPolicyUsesUserContextInAllFlows(t *testing.T) {
	existing := domainuser.Users{ID: "u", Name: "Jane", Email: "jane@example.test", Phone: "628778899", Password: hashAt(t, "Existing!q47", passwordCost)}
	repo := &userRepoMock{user: existing, emailUser: existing}
	svc := &Service{UserRepo: repo, PasswordPolicy: domainuser.PasswordPolicy{Checker: fakePasswordChecker{}}}
	password := "Jane!q4728"
	tests := []struct {
		name string
		run  func() error
	}{
		{"register", func() error {
			_, err := svc.RegisterUser(context.Background(), dtouser.Register{Name: "Jane", Email: "jane@example.test", Password: password})
			return err
		}},
		{"admin create", func() error {
			_, err := svc.AdminCreateUser(context.Background(), domainauth.Actor{}, dtouser.AdminCreateUser{Name: "Jane", Email: "jane@example.test", Password: password})
			return err
		}},
		{"change", func() error {
			_, err := svc.ChangePassword(context.Background(), "u", dtouser.ChangePassword{CurrentPassword: "Existing!q47", NewPassword: password})
			return err
		}},
		{"reset", func() error { return svc.ResetPasswordByEmail(context.Background(), existing.Email, password) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run()
			if !errors.Is(err, domainuser.ErrWeakPassword) {
				t.Fatalf("error = %v", err)
			}
			if strings.Contains(err.Error(), password) {
				t.Fatal("error exposed password")
			}
		})
	}
}

func TestRegisterRejectsPasswordContainingUsername(t *testing.T) {
	service := &Service{
		PasswordPolicy: domainuser.PasswordPolicy{Checker: fakePasswordChecker{}},
		Tokens:         testUserTokens(t),
		UserRepo:       &userRepoMock{},
		BlacklistRepo:  &authRepoMock{},
	}
	_, err := service.RegisterUser(context.Background(), dtouser.Register{
		Name:     "Jane Doe",
		Username: "fox_tail",
		Email:    "jane@example.com",
		Password: "Fox_tail1!A",
	})
	if err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("expected a weak password error, got %v", err)
	}
}
