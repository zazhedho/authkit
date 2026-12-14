package user

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	domaincredential "github.com/zazhedho/authkit/internal/domain/credential"
	domainrole "github.com/zazhedho/authkit/internal/domain/role"
	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	dtouser "github.com/zazhedho/authkit/internal/dto/user"
)

const oidcTestIssuer = "https://accounts.google.com"

func oidcIdentity(issuer, subject, email string, verified bool) OIDCIdentity {
	issuedAt := time.Now().Add(-time.Minute)
	return OIDCIdentity{
		Issuer:        issuer,
		Subject:       subject,
		Email:         email,
		EmailVerified: verified,
		Name:          "Jane Doe",
		Picture:       "https://example.test/avatar.png",
		IssuedAt:      issuedAt,
		AuthTime:      issuedAt,
		Audience:      "client-1",
	}
}

type oidcCredentialsMock struct {
	mu           sync.Mutex
	items        map[string]domaincredential.Credential
	createErr    error
	createCalls  int
	createdCount int
	observe      func() bool
	observed     []bool
}

func (m *oidcCredentialsMock) GetByIdentifier(_ context.Context, kind, identifier string) (domaincredential.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.items[credentialMapKey(kind, identifier)]
	if !ok {
		return domaincredential.Credential{}, domaincredential.ErrNotFound
	}
	return item, nil
}

func (m *oidcCredentialsMock) ListByUser(_ context.Context, userID string) ([]domaincredential.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var items []domaincredential.Credential
	for _, item := range m.items {
		if item.UserID == userID {
			items = append(items, item)
		}
	}
	return items, nil
}

func (m *oidcCredentialsMock) Create(_ context.Context, item *domaincredential.Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.createCalls++
	if m.observe != nil {
		m.observed = append(m.observed, m.observe())
	}
	if m.createErr != nil {
		return m.createErr
	}
	key := credentialMapKey(item.Type, item.Identifier)
	if _, exists := m.items[key]; exists {
		return domaincredential.ErrDuplicate
	}
	if item.Type == "oidc" {
		issuer, _, _ := strings.Cut(item.Identifier, "|")
		for _, current := range m.items {
			currentIssuer, _, _ := strings.Cut(current.Identifier, "|")
			if current.Type == "oidc" && current.UserID == item.UserID && currentIssuer == issuer {
				return domaincredential.ErrDuplicate
			}
		}
	}
	if m.items == nil {
		m.items = make(map[string]domaincredential.Credential)
	}
	m.createdCount++
	if item.ID == "" {
		item.ID = fmt.Sprintf("credential-%d", m.createdCount)
	}
	credentialCopy := *item
	credentialCopy.Config = append([]byte(nil), item.Config...)
	m.items[key] = credentialCopy
	return nil
}

func (m *oidcCredentialsMock) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, item := range m.items {
		if item.ID == id {
			delete(m.items, key)
		}
	}
	return nil
}

func (m *oidcCredentialsMock) seed(item domaincredential.Credential) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.items == nil {
		m.items = make(map[string]domaincredential.Credential)
	}
	m.items[credentialMapKey(item.Type, item.Identifier)] = item
}

func (m *oidcCredentialsMock) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.items)
}

func (m *oidcCredentialsMock) all() []domaincredential.Credential {
	m.mu.Lock()
	defer m.mu.Unlock()
	items := make([]domaincredential.Credential, 0, len(m.items))
	for _, item := range m.items {
		items = append(items, item)
	}
	return items
}

func credentialMapKey(kind, identifier string) string { return kind + "\x00" + identifier }

func oidcCredential(userID, issuer, subject string) domaincredential.Credential {
	return domaincredential.Credential{
		UserID:     userID,
		Type:       "oidc",
		Identifier: issuer + "|" + subject,
	}
}

type revokerDouble struct{ userIDs []string }

func (r *revokerDouble) DestroyAllUserSessions(_ context.Context, id string) error {
	r.userIDs = append(r.userIDs, id)
	return nil
}

func oidcService(t *testing.T, repo Repository, credentials OIDCCredentialRepository) (*Service, *revokerDouble) {
	t.Helper()
	svc := newTestUserService(t, repo, &authRepoMock{}, &roleRepoUserMock{roles: map[string]domainrole.Role{"viewer": {ID: "role-viewer", Name: "viewer"}}}, &permissionRepoUserMock{})
	svc.Credentials = credentials
	rev := &revokerDouble{}
	svc.sessions = rev
	return svc, rev
}

func TestOIDCLinkedIdentityLogsInAfterEmailChangesAndBecomesUnverified(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "sub-1", "new@example.com", false)
	credentials := &oidcCredentialsMock{}
	credentials.seed(oidcCredential("u1", identity.Issuer, identity.Subject))
	repo := &userRepoMock{user: domainuser.Users{ID: "u1", Email: "old@example.com", Role: "viewer"}}
	svc, _ := oidcService(t, repo, credentials)
	var authTime time.Time
	user, created, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{AuthTime: &authTime, IP: "127.0.0.1", UserAgent: "test-agent"}, false)
	if err != nil || created || user.ID != "u1" {
		t.Fatalf("user=%+v created=%v err=%v", user, created, err)
	}
	if !authTime.Equal(identity.AuthTime) {
		t.Fatalf("auth time = %v, want %v", authTime, identity.AuthTime)
	}
	if user.EmailVerifiedAt != nil || repo.fields["email_verified_at"] != nil {
		t.Fatal("login verified an email that no longer matches the identity")
	}
	if user.LoginProvider != "google" || repo.fields["login_provider"] != "google" || repo.fields["last_login_ip"] != "127.0.0.1" || repo.fields["last_login_user_agent"] != "test-agent" {
		t.Fatalf("login fields = %+v", repo.fields)
	}
}

func TestOIDCLinkByEmailDisabledDoesNotMutateExistingAccount(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "sub-unlinked", "jane@example.com", true)
	credentials := &oidcCredentialsMock{}
	local := domainuser.Users{ID: "u1", Name: "Jane", Email: "jane@example.com", Role: "viewer"}
	repo := &userRepoMock{emailUser: local}
	svc, revoker := oidcService(t, repo, credentials)

	_, created, err := svc.LoginWithOIDC(context.Background(), "work-id", identity, dtouser.LoginMetadata{}, true, false)
	if !errors.Is(err, domainuser.ErrOIDCLinkNotAllowed) || created {
		t.Fatalf("created=%v err=%v, want ErrOIDCLinkNotAllowed", created, err)
	}
	if len(repo.fields) != 0 || repo.revoked || len(revoker.userIDs) != 0 || credentials.createCalls != 0 || credentials.count() != 0 {
		t.Fatalf("link changed account: fields=%v revoked=%v sessions=%v credentialCalls=%d credentials=%d", repo.fields, repo.revoked, revoker.userIDs, credentials.createCalls, credentials.count())
	}
}

func TestOIDCLinkByEmailDisabledAllowsRegistrationAndLinkedLogin(t *testing.T) {
	t.Run("unknown email registers", func(t *testing.T) {
		identity := oidcIdentity(oidcTestIssuer, "sub-new", "new@example.com", true)
		repo := &userRepoMock{}
		credentials := &oidcCredentialsMock{}
		svc, _ := oidcService(t, repo, credentials)
		user, created, err := svc.LoginWithOIDC(context.Background(), "work-id", identity, dtouser.LoginMetadata{}, true, false)
		if err != nil || !created || user.Email != "new@example.com" || credentials.createCalls != 1 {
			t.Fatalf("user=%+v created=%v calls=%d err=%v", user, created, credentials.createCalls, err)
		}
	})

	t.Run("linked identity logs in", func(t *testing.T) {
		identity := oidcIdentity(oidcTestIssuer, "sub-linked", "changed@example.com", true)
		credentials := &oidcCredentialsMock{}
		credentials.seed(oidcCredential("u1", identity.Issuer, identity.Subject))
		repo := &userRepoMock{user: domainuser.Users{ID: "u1", Email: "jane@example.com", Role: "viewer"}}
		svc, _ := oidcService(t, repo, credentials)
		user, created, err := svc.LoginWithOIDC(context.Background(), "work-id", identity, dtouser.LoginMetadata{}, false, false)
		if err != nil || created || user.ID != "u1" {
			t.Fatalf("user=%+v created=%v err=%v", user, created, err)
		}
	})
}

func TestOIDCLinkByEmailDefaultsToTrue(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "sub-default", "jane@example.com", true)
	verifiedAt := time.Now()
	repo := &userRepoMock{emailUser: domainuser.Users{ID: "u1", Name: "Jane", Email: "jane@example.com", Role: "viewer", EmailVerifiedAt: &verifiedAt}}
	credentials := &oidcCredentialsMock{}
	svc, _ := oidcService(t, repo, credentials)
	user, created, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true)
	if err != nil || created || user.ID != "u1" || credentials.createCalls != 1 {
		t.Fatalf("user=%+v created=%v credentialCalls=%d err=%v", user, created, credentials.createCalls, err)
	}
}

func TestOIDCLinkedIdentityVerifiesOnlyMatchingProviderVerifiedEmail(t *testing.T) {
	for _, tc := range []struct {
		name, userEmail, identityEmail string
		verified, wantVerified         bool
	}{
		{name: "normalized match", userEmail: "jane@example.com", identityEmail: " JANE@EXAMPLE.COM ", verified: true, wantVerified: true},
		{name: "unverified", userEmail: "jane@example.com", identityEmail: "jane@example.com"},
		{name: "changed email", userEmail: "jane@example.com", identityEmail: "new@example.com", verified: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identity := oidcIdentity(oidcTestIssuer, "sub-1", tc.identityEmail, tc.verified)
			credentials := &oidcCredentialsMock{}
			credentials.seed(oidcCredential("u1", identity.Issuer, identity.Subject))
			repo := &userRepoMock{user: domainuser.Users{ID: "u1", Email: tc.userEmail}}
			svc, _ := oidcService(t, repo, credentials)
			user, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, false)
			if err != nil {
				t.Fatal(err)
			}
			if (user.EmailVerifiedAt != nil) != tc.wantVerified || (repo.fields["email_verified_at"] != nil) != tc.wantVerified {
				t.Fatalf("verification timestamp = %v, fields = %v", user.EmailVerifiedAt, repo.fields)
			}
		})
	}
}

func TestOIDCLinkedLoginDoesNotVerifyEmailChangedDuringLogin(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "sub-1", "old@example.com", true)
	credentials := &oidcCredentialsMock{}
	credentials.seed(oidcCredential("u1", identity.Issuer, identity.Subject))
	repo := &oidcProfileChangeBeforeLoginUpdate{userRepoMock: &userRepoMock{user: domainuser.Users{ID: "u1", Email: "old@example.com"}}}
	svc, _ := oidcService(t, repo, credentials)
	user, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, false)
	if err != nil || user.ID != "u1" {
		t.Fatalf("user=%+v err=%v, want linked login", user, err)
	}
	if user.EmailVerifiedAt != nil || repo.fields["email_verified_at"] != nil {
		t.Fatalf("email verified at=%v fields=%v, want no verification after concurrent change", user.EmailVerifiedAt, repo.fields)
	}
	if repo.fields["login_provider"] != "google" || repo.fields["last_login_at"] == nil {
		t.Fatalf("login fields = %v, want last-login update", repo.fields)
	}
}

func TestOIDCUnlinkedIdentityRequiresProviderVerifiedEmail(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "sub-1", "jane@example.com", false)
	repo := &userRepoMock{emailUser: domainuser.Users{ID: "u1", Email: "jane@example.com", EmailVerifiedAt: new(time.Now())}}
	credentials := &oidcCredentialsMock{}
	svc, _ := oidcService(t, repo, credentials)
	if _, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true); !errors.Is(err, domainuser.ErrOIDCEmailUnverified) {
		t.Fatalf("err = %v, want ErrOIDCEmailUnverified", err)
	}
	if credentials.count() != 0 {
		t.Fatal("unverified identity was linked")
	}
}

func TestOIDCUnlinkedIdentityRequiresEmail(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "sub-1", "", true)
	svc, _ := oidcService(t, &userRepoMock{}, &oidcCredentialsMock{})
	if _, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true); !errors.Is(err, domainuser.ErrOIDCEmailMissing) {
		t.Fatalf("err = %v, want ErrOIDCEmailMissing", err)
	}
}

func TestOIDCLinkRejectsDifferentSubjectFromSameIssuer(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "new-sub", "jane@example.com", true)
	credentials := &oidcCredentialsMock{}
	credentials.seed(oidcCredential("u1", oidcTestIssuer, "real-sub"))
	repo := &userRepoMock{emailUser: domainuser.Users{ID: "u1", Email: "jane@example.com", EmailVerifiedAt: new(time.Now())}}
	svc, _ := oidcService(t, repo, credentials)
	if _, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true); !errors.Is(err, domainuser.ErrOIDCTokenInvalid) {
		t.Fatalf("err = %v, want ErrOIDCTokenInvalid", err)
	}
	if credentials.createCalls != 0 {
		t.Fatal("different subject was linked")
	}
}

func TestOIDCLinkingVerifiedLocalAccountKeepsPassword(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "sub-1", "jane@example.com", true)
	repo := &userRepoMock{emailUser: domainuser.Users{ID: "u1", Email: "jane@example.com", Password: "keep", EmailVerifiedAt: new(time.Now())}}
	credentials := &oidcCredentialsMock{}
	svc, rev := oidcService(t, repo, credentials)
	if _, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true); err != nil {
		t.Fatal(err)
	}
	if repo.updated.ID != "" {
		t.Fatal("linking must not overwrite the whole user row")
	}
	if repo.fields["login_provider"] != "google" || repo.fields["password"] != nil {
		t.Errorf("link fields = %v", repo.fields)
	}
	if len(rev.userIDs) != 0 {
		t.Error("a verified account keeps its sessions")
	}
	if credentials.count() != 1 {
		t.Fatalf("credentials = %d, want 1", credentials.count())
	}
}

func TestOIDCLinkingUnverifiedLocalAccountNeutralizesCredentials(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "sub-1", "jane@example.com", true)
	repo := &userRepoMock{emailUser: domainuser.Users{ID: "u1", Email: "jane@example.com", Password: "squatter-known-hash"}}
	credentials := &oidcCredentialsMock{}
	svc, rev := oidcService(t, repo, credentials)
	credentials.observe = func() bool {
		_, passwordSet := repo.fields["password"].(string)
		return passwordSet && repo.revoked && len(rev.userIDs) == 1
	}
	if _, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true); err != nil {
		t.Fatal(err)
	}
	pw, _ := repo.fields["password"].(string)
	if pw == "" || pw == "squatter-known-hash" {
		t.Errorf("password hash was not replaced: %q", pw)
	}
	if _, ok := repo.fields["password_changed_at"].(time.Time); !ok {
		t.Error("password_changed_at was not written")
	}
	if !repo.revoked {
		t.Error("the link must revoke tokens in the same write")
	}
	if repo.fields["email_verified_at"] == nil {
		t.Error("email_verified_at was not set")
	}
	if len(rev.userIDs) != 1 || rev.userIDs[0] != "u1" {
		t.Errorf("sessions revoked for %v, want u1", rev.userIDs)
	}
	if len(credentials.observed) != 1 || !credentials.observed[0] {
		t.Error("unverified local account was not neutralized before identity link")
	}
}

func TestOIDCAccountCanLinkDifferentIssuer(t *testing.T) {
	issuerA := "https://accounts.google.com"
	issuerB := "https://login.example.com"
	identity := oidcIdentity(issuerB, "sub-2", "jane@example.com", true)
	credentials := &oidcCredentialsMock{}
	credentials.seed(oidcCredential("u1", issuerA, "sub-1"))
	repo := &userRepoMock{emailUser: domainuser.Users{ID: "u1", Email: "jane@example.com", Password: "keep", EmailVerifiedAt: new(time.Now())}}
	svc, _ := oidcService(t, repo, credentials)
	if _, _, err := svc.LoginWithOIDC(context.Background(), "other", identity, dtouser.LoginMetadata{}, true); err != nil {
		t.Fatal(err)
	}
	if credentials.count() != 2 {
		t.Fatalf("credentials = %d, want 2", credentials.count())
	}
}

func TestOIDCConcurrentDifferentSubjectsFromOneIssuerOnlyLinkOne(t *testing.T) {
	repo := &synchronizedOIDCUserRepo{userRepoMock: &userRepoMock{emailUser: domainuser.Users{ID: "u1", Email: "jane@example.com", EmailVerifiedAt: new(time.Now())}}}
	credentials := &oidcCredentialsMock{}
	barrier := &oidcListBarrierCredentials{oidcCredentialsMock: credentials, arrivals: make(chan struct{}, 2), release: make(chan struct{})}
	svc, _ := oidcService(t, repo, barrier)
	identities := []OIDCIdentity{
		oidcIdentity(oidcTestIssuer, "sub-1", "jane@example.com", true),
		oidcIdentity(oidcTestIssuer, "sub-2", "jane@example.com", true),
	}
	type result struct{ err error }
	results := make(chan result, len(identities))
	for _, identity := range identities {
		go func(identity OIDCIdentity) {
			_, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, false)
			results <- result{err: err}
		}(identity)
	}
	<-barrier.arrivals
	<-barrier.arrivals
	close(barrier.release)
	var successes, refused int
	for range identities {
		switch err := (<-results).err; {
		case err == nil:
			successes++
		case errors.Is(err, domainuser.ErrOIDCTokenInvalid):
			refused++
		default:
			t.Fatalf("login error = %v, want one success and one invalid token", err)
		}
	}
	if successes != 1 || refused != 1 || credentials.count() != 1 {
		t.Fatalf("successes=%d refused=%d credentials=%d, want 1/1/1", successes, refused, credentials.count())
	}
}

func TestOIDCLinkRefusesAccountWhoseEmailChangedDuringLink(t *testing.T) {
	repo := &userRepoMock{emailUser: domainuser.Users{ID: "u1", Email: "jane@example.com", EmailVerifiedAt: new(time.Now())}}
	base := &oidcCredentialsMock{}
	credentials := &oidcEmailChangeOnList{oidcCredentialsMock: base, repo: repo, nextEmail: "changed@example.com"}
	svc, _ := oidcService(t, repo, credentials)
	identity := oidcIdentity(oidcTestIssuer, "sub-1", "jane@example.com", true)
	if _, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, false); !errors.Is(err, domainuser.ErrOIDCTokenInvalid) {
		t.Fatalf("err = %v, want ErrOIDCTokenInvalid", err)
	}
	if base.count() != 0 || len(repo.fields) != 0 {
		t.Fatalf("credentials=%d user updates=%v, want no link or update", base.count(), repo.fields)
	}
}

func TestOIDCRegistrationCleansUpWhenWinnerLookupFails(t *testing.T) {
	lookupErr := errors.New("lookup unavailable")
	repo := &userRepoMock{emailErr: domainuser.ErrNotFound}
	credentials := &oidcSecondLookupFailure{
		oidcCredentialsMock: &oidcCredentialsMock{createErr: domaincredential.ErrDuplicate},
		err:                 lookupErr,
	}
	svc, _ := oidcService(t, repo, credentials)
	identity := oidcIdentity(oidcTestIssuer, "sub-1", "jane@example.com", true)
	if _, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true); !errors.Is(err, lookupErr) {
		t.Fatalf("err = %v, want lookup error", err)
	}
	if repo.deletedID == "" || repo.deletedID != repo.user.ID {
		t.Fatalf("deleted user = %q, stored user = %q", repo.deletedID, repo.user.ID)
	}
}

func TestOIDCRegistrationCleanupSurvivesCanceledRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	credentialErr := errors.New("credential insert failed")
	repo := &cancelAwareOIDCUserRepo{userRepoMock: &userRepoMock{emailErr: domainuser.ErrNotFound}}
	credentials := &cancelingOIDCCredentials{oidcCredentialsMock: &oidcCredentialsMock{}, cancel: cancel, err: credentialErr}
	svc, _ := oidcService(t, repo, credentials)
	identity := oidcIdentity(oidcTestIssuer, "sub-1", "jane@example.com", true)
	if _, _, err := svc.LoginWithOIDC(ctx, "google", identity, dtouser.LoginMetadata{}, true); !errors.Is(err, credentialErr) {
		t.Fatalf("err = %v, want credential insert error", err)
	}
	if repo.deletedID == "" || repo.deletedID != repo.user.ID {
		t.Fatalf("deleted user = %q, stored user = %q", repo.deletedID, repo.user.ID)
	}
}

type synchronizedOIDCUserRepo struct {
	*userRepoMock
	mu sync.Mutex
}

type oidcProfileChangeBeforeLoginUpdate struct{ *userRepoMock }

func (r *oidcProfileChangeBeforeLoginUpdate) UpdateFields(ctx context.Context, id string, fields map[string]any) error {
	r.user.Email = "new@example.com"
	r.user.EmailVerifiedAt = nil
	return r.userRepoMock.UpdateFields(ctx, id, fields)
}

func (r *synchronizedOIDCUserRepo) UpdateFields(ctx context.Context, id string, fields map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.userRepoMock.UpdateFields(ctx, id, fields)
}

func (r *synchronizedOIDCUserRepo) UpdateFieldsIfEmailMatches(ctx context.Context, id, email string, fields map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.userRepoMock.UpdateFieldsIfEmailMatches(ctx, id, email, fields)
}

type oidcListBarrierCredentials struct {
	*oidcCredentialsMock
	arrivals chan struct{}
	release  chan struct{}
}

func (r *oidcListBarrierCredentials) ListByUser(ctx context.Context, userID string) ([]domaincredential.Credential, error) {
	items, err := r.oidcCredentialsMock.ListByUser(ctx, userID)
	r.arrivals <- struct{}{}
	<-r.release
	return items, err
}

type oidcEmailChangeOnList struct {
	*oidcCredentialsMock
	repo      *userRepoMock
	nextEmail string
}

func (r *oidcEmailChangeOnList) ListByUser(ctx context.Context, userID string) ([]domaincredential.Credential, error) {
	r.repo.emailUser.Email = r.nextEmail
	return r.oidcCredentialsMock.ListByUser(ctx, userID)
}

type oidcSecondLookupFailure struct {
	*oidcCredentialsMock
	mu    sync.Mutex
	calls int
	err   error
}

type cancelAwareOIDCUserRepo struct{ *userRepoMock }

func (r *cancelAwareOIDCUserRepo) Delete(ctx context.Context, id string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return r.userRepoMock.Delete(ctx, id)
}

type cancelingOIDCCredentials struct {
	*oidcCredentialsMock
	cancel context.CancelFunc
	err    error
}

func (r *cancelingOIDCCredentials) Create(_ context.Context, _ *domaincredential.Credential) error {
	r.cancel()
	return r.err
}

func (r *oidcSecondLookupFailure) GetByIdentifier(ctx context.Context, kind, identifier string) (domaincredential.Credential, error) {
	r.mu.Lock()
	r.calls++
	calls := r.calls
	r.mu.Unlock()
	if calls == 2 {
		return domaincredential.Credential{}, r.err
	}
	return r.oidcCredentialsMock.GetByIdentifier(ctx, kind, identifier)
}

func TestOIDCRegistrationStoresIdentityCredential(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "sub-9", "new@example.com", true)
	repo := &userRepoMock{emailErr: domainuser.ErrNotFound}
	credentials := &oidcCredentialsMock{}
	svc, _ := oidcService(t, repo, credentials)
	user, created, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true)
	if err != nil || !created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	if user.EmailVerifiedAt == nil || user.LoginProvider != "google" || user.Email != "new@example.com" {
		t.Fatalf("registered user = %+v", user)
	}
	items := credentials.all()
	if len(items) != 1 || items[0].UserID != user.ID || items[0].Type != "oidc" || items[0].Identifier != oidcTestIssuer+"|sub-9" {
		t.Fatalf("credential = %+v", items)
	}
	var config map[string]string
	if err := json.Unmarshal(items[0].Config, &config); err != nil {
		t.Fatal(err)
	}
	if len(config) != 3 || config["issuer"] != oidcTestIssuer || config["subject"] != "sub-9" || config["provider"] != "google" {
		t.Fatalf("credential config = %v", config)
	}
}

func TestOIDCRegistrationDeletesUserWhenCredentialCreationFails(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "sub-9", "new@example.com", true)
	repo := &userRepoMock{emailErr: domainuser.ErrNotFound}
	credentials := &oidcCredentialsMock{createErr: errors.New("credential insert failed")}
	svc, _ := oidcService(t, repo, credentials)
	_, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true)
	if err == nil {
		t.Fatal("credential creation failure was ignored")
	}
	if repo.deletedID == "" || repo.deletedID != repo.user.ID {
		t.Fatalf("deleted user = %q, stored user = %q", repo.deletedID, repo.user.ID)
	}
}

type oidcRaceUserRepo struct {
	*userRepoMock
	mu           sync.RWMutex
	users        map[string]domainuser.Users
	afterStore   chan struct{}
	releaseStore chan struct{}
}

func newOIDCRaceUserRepo() *oidcRaceUserRepo {
	return &oidcRaceUserRepo{userRepoMock: &userRepoMock{}, users: make(map[string]domainuser.Users)}
}

func (r *oidcRaceUserRepo) Store(_ context.Context, data domainuser.Users) error {
	r.mu.Lock()
	for _, user := range r.users {
		if user.Email == data.Email {
			r.mu.Unlock()
			return domainuser.ErrDuplicate
		}
	}
	r.users[data.ID] = data
	afterStore, releaseStore := r.afterStore, r.releaseStore
	r.mu.Unlock()
	if afterStore != nil {
		afterStore <- struct{}{}
		<-releaseStore
	}
	return nil
}

func (r *oidcRaceUserRepo) GetByEmail(_ context.Context, email string) (domainuser.Users, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, user := range r.users {
		if user.Email == email {
			return user, nil
		}
	}
	return domainuser.Users{}, domainuser.ErrNotFound
}

func (r *oidcRaceUserRepo) GetByID(_ context.Context, id string) (domainuser.Users, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	user, ok := r.users[id]
	if !ok {
		return domainuser.Users{}, domainuser.ErrNotFound
	}
	return user, nil
}

func (r *oidcRaceUserRepo) UpdateFields(_ context.Context, id string, fields map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	user, ok := r.users[id]
	if !ok {
		return domainuser.ErrNotFound
	}
	if value, ok := fields["login_provider"].(string); ok {
		user.LoginProvider = value
	}
	if value, ok := fields["last_login_at"].(time.Time); ok {
		user.LastLoginAt = &value
	}
	r.users[id] = user
	return nil
}

func (r *oidcRaceUserRepo) Delete(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.users, id)
	return nil
}

func (r *oidcRaceUserRepo) count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.users)
}

func TestOIDCConcurrentFirstLoginCreatesOneUserAndCredential(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "racing-sub", "new@example.com", true)
	users := newOIDCRaceUserRepo()
	credentials := &oidcCredentialsMock{}
	svc := newTestUserService(t, users, &authRepoMock{}, &roleRepoUserMock{roles: map[string]domainrole.Role{"viewer": {ID: "role-viewer", Name: "viewer"}}}, &permissionRepoUserMock{})
	svc.Credentials = credentials
	start := make(chan struct{})
	type result struct {
		user    domainuser.Users
		created bool
		err     error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			<-start
			user, created, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true)
			results <- result{user: user, created: created, err: err}
		}()
	}
	close(start)
	first, second := <-results, <-results
	for _, got := range []result{first, second} {
		if got.err != nil || got.user.ID == "" {
			t.Fatalf("login result = %+v", got)
		}
	}
	if first.user.ID != second.user.ID || first.created == second.created {
		t.Fatalf("users = %q, %q; created = %v, %v", first.user.ID, second.user.ID, first.created, second.created)
	}
	if users.count() != 1 || credentials.count() != 1 {
		t.Fatalf("users=%d credentials=%d, want one each", users.count(), credentials.count())
	}
}

func TestOIDCConcurrentFirstLoginWithChangedEmailKeepsOneUser(t *testing.T) {
	users := newOIDCRaceUserRepo()
	users.afterStore = make(chan struct{}, 2)
	users.releaseStore = make(chan struct{})
	credentials := &oidcCredentialsMock{}
	svc := newTestUserService(t, users, &authRepoMock{}, &roleRepoUserMock{roles: map[string]domainrole.Role{"viewer": {ID: "role-viewer", Name: "viewer"}}}, &permissionRepoUserMock{})
	svc.Credentials = credentials
	identities := []OIDCIdentity{
		oidcIdentity(oidcTestIssuer, "racing-sub", "first@example.com", true),
		oidcIdentity(oidcTestIssuer, "racing-sub", "changed@example.com", true),
	}
	type result struct {
		user    domainuser.Users
		created bool
		err     error
	}
	results := make(chan result, len(identities))
	for _, identity := range identities {
		identity := identity
		go func() {
			user, created, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true)
			results <- result{user: user, created: created, err: err}
		}()
	}
	<-users.afterStore
	<-users.afterStore
	close(users.releaseStore)
	first, second := <-results, <-results
	for _, got := range []result{first, second} {
		if got.err != nil || got.user.ID == "" {
			t.Fatalf("login result = %+v", got)
		}
	}
	if first.user.ID != second.user.ID || first.created == second.created {
		t.Fatalf("users = %q, %q; created = %v, %v", first.user.ID, second.user.ID, first.created, second.created)
	}
	if users.count() != 1 || credentials.count() != 1 {
		t.Fatalf("users=%d credentials=%d, want one each", users.count(), credentials.count())
	}
}

func TestOIDCRejectsMalformedIssuerOrSubject(t *testing.T) {
	for name, identity := range map[string]OIDCIdentity{
		"issuer with separator": oidcIdentity("https://a|b", "sub-1", "jane@example.com", true),
		"padded issuer":         oidcIdentity(" "+oidcTestIssuer, "sub-1", "jane@example.com", true),
		"blank subject":         oidcIdentity(oidcTestIssuer, "  ", "jane@example.com", true),
	} {
		t.Run(name, func(t *testing.T) {
			credentials := &oidcCredentialsMock{}
			svc, _ := oidcService(t, &userRepoMock{}, credentials)
			if _, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true); !errors.Is(err, domainuser.ErrOIDCTokenInvalid) {
				t.Fatalf("err = %v, want ErrOIDCTokenInvalid", err)
			}
			if credentials.createCalls != 0 {
				t.Fatal("credential created for malformed identity")
			}
		})
	}
}

// duplicateOnStoreRepo hides the local account from the first lookup and then
// reports it as a duplicate, as a concurrent registration would.
type duplicateOnStoreRepo struct {
	*userRepoMock
	existing domainuser.Users
	lookups  int
}

func (r *duplicateOnStoreRepo) GetByEmail(context.Context, string) (domainuser.Users, error) {
	r.lookups++
	if r.lookups == 1 {
		return domainuser.Users{}, domainuser.ErrNotFound
	}
	return r.existing, nil
}

func (r *duplicateOnStoreRepo) Store(context.Context, domainuser.Users) error {
	return domainuser.ErrDuplicate
}

func TestOIDCRegistrationRaceDoesNotLinkWhenEmailLinkingIsOff(t *testing.T) {
	identity := oidcIdentity(oidcTestIssuer, "sub-race", "jane@example.com", true)
	credentials := &oidcCredentialsMock{}
	repo := &duplicateOnStoreRepo{userRepoMock: &userRepoMock{}, existing: domainuser.Users{ID: "u1", Email: "jane@example.com"}}
	svc, _ := oidcService(t, repo, credentials)
	_, _, err := svc.LoginWithOIDC(context.Background(), "google", identity, dtouser.LoginMetadata{}, true, false)
	if !errors.Is(err, domainuser.ErrOIDCLinkNotAllowed) {
		t.Fatalf("err = %v, want ErrOIDCLinkNotAllowed", err)
	}
	if credentials.createCalls != 0 {
		t.Fatal("identity was linked after the registration race")
	}
}
