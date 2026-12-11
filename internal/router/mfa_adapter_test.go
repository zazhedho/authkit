package router

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zazhedho/logus"

	domainuser "github.com/zazhedho/authkit/internal/domain/user"
	"github.com/zazhedho/authkit/internal/infrastructure/async"
	servicemfa "github.com/zazhedho/authkit/internal/services/mfa"
	serviceuser "github.com/zazhedho/authkit/internal/services/user"
)

type securityNoticeCall struct {
	to, appName, event string
}

type capturingSecurityNoticeMailer struct {
	recordingMailer
	mu    sync.Mutex
	calls []securityNoticeCall
	err   error
}

func (m *capturingSecurityNoticeMailer) SendSecurityNotice(_ context.Context, to, appName, event string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, securityNoticeCall{to: to, appName: appName, event: event})
	return m.err
}

func (m *capturingSecurityNoticeMailer) notices() []securityNoticeCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]securityNoticeCall(nil), m.calls...)
}

type securityNoticeUsers struct {
	serviceuser.Repository
	mu         sync.Mutex
	user       domainuser.Users
	err        error
	panicValue any
	started    chan struct{}
	release    chan struct{}
}

func (u *securityNoticeUsers) GetByID(context.Context, string) (domainuser.Users, error) {
	if u.panicValue != nil {
		panic(u.panicValue)
	}
	if u.started != nil {
		u.started <- struct{}{}
	}
	if u.release != nil {
		<-u.release
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.user, u.err
}

func TestMFANotifierSendsOneSecurityNoticeForEachEvent(t *testing.T) {
	ctx := context.Background()
	mailer := &capturingSecurityNoticeMailer{}
	users := &securityNoticeUsers{user: domainuser.Users{ID: "u1", Email: "mfa@example.test"}}
	runner := async.New(8, time.Second)
	notifier := mfaNotifier{users: users, mailer: mailer, appName: "AuthKit", runner: runner}
	events := []struct {
		want   string
		notify func(context.Context, string)
	}{
		{servicemfa.SecurityNoticeMFAEnabled, notifier.Enabled},
		{servicemfa.SecurityNoticeMFADisabled, notifier.Disabled},
		{servicemfa.SecurityNoticeMFAReset, notifier.Reset},
		{servicemfa.SecurityNoticeBackupCodeUsed, notifier.BackupCodeUsed},
		{servicemfa.SecurityNoticeBackupCodesRegenerated, notifier.BackupCodesRegenerated},
	}
	for _, event := range events {
		event.notify(ctx, "u1")
	}
	if err := runner.Wait(ctx); err != nil {
		t.Fatalf("wait for notices: %v", err)
	}
	calls := mailer.notices()
	if len(calls) != len(events) {
		t.Fatalf("notice count = %d, want %d", len(calls), len(events))
	}
	counts := make(map[string]int, len(calls))
	for _, call := range calls {
		if call.to != "mfa@example.test" || call.appName != "AuthKit" {
			t.Errorf("notice = %#v, want user's email and application name", call)
		}
		counts[call.event]++
	}
	for _, event := range events {
		if counts[event.want] != 1 {
			t.Errorf("event %q count = %d, want 1", event.want, counts[event.want])
		}
	}
}

func TestMFANotifierDoesNotPropagateLookupOrMailerFailures(t *testing.T) {
	for _, tc := range []struct {
		name      string
		userErr   error
		mailerErr error
		wantCalls int
	}{
		{name: "lookup", userErr: errors.New("lookup secret detail")},
		{name: "mailer", mailerErr: errors.New("mailer secret detail"), wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			mailer := &capturingSecurityNoticeMailer{err: tc.mailerErr}
			users := &securityNoticeUsers{user: domainuser.Users{ID: "u1", Email: "mfa@example.test"}, err: tc.userErr}
			runner := async.New(1, time.Second)
			notifier := mfaNotifier{users: users, mailer: mailer, appName: "AuthKit", runner: runner}
			notifier.Enabled(ctx, "u1")
			if err := runner.Wait(ctx); err != nil {
				t.Fatalf("wait for notice: %v", err)
			}
			if got := len(mailer.notices()); got != tc.wantCalls {
				t.Fatalf("notice calls = %d, want %d", got, tc.wantCalls)
			}
		})
	}
}

func TestMFANotifierDoesNotBlockOnUserLookup(t *testing.T) {
	mailer := &capturingSecurityNoticeMailer{}
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	users := &securityNoticeUsers{
		user:    domainuser.Users{ID: "u1", Email: "mfa@example.test"},
		started: started,
		release: release,
	}
	runner := async.New(1, time.Second)
	notifier := mfaNotifier{users: users, mailer: mailer, appName: "AuthKit", runner: runner}
	done := make(chan struct{})
	go func() {
		notifier.Enabled(context.Background(), "u1")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("notification blocked on user lookup")
	}
	<-started
	close(release)
	if err := runner.Wait(context.Background()); err != nil {
		t.Fatalf("wait for notice: %v", err)
	}
}

func TestMFANotifierDoesNotLogPanicDetails(t *testing.T) {
	var output bytes.Buffer
	logus.SetOutput(&output)
	t.Cleanup(func() { logus.SetOutput(nil) })
	const detail = "private-code-secret-detail"
	mailer := &capturingSecurityNoticeMailer{}
	users := &securityNoticeUsers{panicValue: detail}
	runner := async.New(1, time.Second)
	notifier := mfaNotifier{users: users, mailer: mailer, appName: "AuthKit", runner: runner}
	notifier.Enabled(context.Background(), "u1")
	if err := runner.Wait(context.Background()); err != nil {
		t.Fatalf("wait for notice: %v", err)
	}
	if strings.Contains(output.String(), detail) {
		t.Fatalf("panic details reached logs: %s", output.String())
	}
	if !strings.Contains(output.String(), "mfa notification: delivery failed") {
		t.Fatalf("missing generic panic log: %s", output.String())
	}
}
