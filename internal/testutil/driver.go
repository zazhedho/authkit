// Package testutil provides a fake database/sql driver for tests.
package testutil

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// Driver is a tiny database/sql driver that answers the queries the kit
// issues from an in-memory model, so route tests run without a database.
type Driver struct {
	mu sync.Mutex

	// users maps user id to its model.
	users map[string]*User
	// loginUsers maps a lower-case email to a user id.
	loginUsers map[string]string
	// enabledConfigs holds the app-config keys that read as active and "true".
	enabledConfigs map[string]string
	// queries records every statement, for diagnostics.
	queries []string
}

// User is a user row the fake driver can serve.
type User struct {
	MFAEnabled   bool
	ID           string
	Email        string
	Role         string
	PasswordHash string
	Permissions  []string // "resource:action"
}

// NewDriver returns an empty Driver.
func NewDriver() *Driver {
	return &Driver{
		users:          map[string]*User{},
		loginUsers:     map[string]string{},
		enabledConfigs: map[string]string{},
	}
}

// AddUser registers u so login and permission lookups find it.
func (d *Driver) AddUser(u User) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.users[u.ID] = &u
	if u.Email != "" {
		d.loginUsers[strings.ToLower(u.Email)] = u.ID
	}
}

// Queries returns a copy of every statement the driver has answered so far.
func (d *Driver) Queries() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.queries...)
}

// SetConfig makes the app-config key read as active with the given value.
func (d *Driver) SetConfig(key, value string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.enabledConfigs[key] = value
}

type fakeResult struct {
	cols []string
	rows [][]driver.Value
}

// answerRule maps a lowercased query to the canned reply for it. The first
// matching rule wins.
type answerRule struct {
	match func(q string) bool
	reply func(d *Driver, args []driver.NamedValue) fakeResult
}

func contains(sub string) func(string) bool {
	return func(q string) bool { return strings.Contains(q, sub) }
}

var answerRules = []answerRule{
	{contains("count("), func(*Driver, []driver.NamedValue) fakeResult {
		return fakeResult{cols: []string{"count"}, rows: [][]driver.Value{{int64(0)}}}
	}},
	{func(q string) bool {
		return strings.Contains(q, `update "users"`) && strings.Contains(q, "returning")
	}, func(*Driver, []driver.NamedValue) fakeResult {
		return fakeResult{cols: []string{"tokens_valid_after"}, rows: [][]driver.Value{{time.Now()}}}
	}},
	{contains("select role, tokens_valid_after"), (*Driver).replyAuthState},
	{contains("select role_id, role"), (*Driver).replyRoleOfUser},
	{contains("from permissions p"), (*Driver).replyPermissions},
	{contains(`from "app_configs"`), (*Driver).replyConfig},
	{contains(`from user_credentials`), (*Driver).replyCredential},
	{contains(`from "roles"`), func(_ *Driver, args []driver.NamedValue) fakeResult {
		name := argStr(args, 0)
		return fakeResult{cols: []string{"id", "name", "created_at"}, rows: [][]driver.Value{{"role-" + name, name, time.Now()}}}
	}},
	{func(q string) bool { return strings.Contains(q, `from "users"`) && strings.Contains(q, "email") }, (*Driver).replyLoginUser},
	{contains(`from "users"`), (*Driver).replyUserByID},
}

func (d *Driver) replyCredential(args []driver.NamedValue) fakeResult {
	u := d.users[argStr(args, 0)]
	if u == nil || !u.MFAEnabled || argStr(args, 1) != "totp" {
		return fakeResult{}
	}
	return fakeResult{cols: []string{"id", "user_id", "type", "confirmed_at"}, rows: [][]driver.Value{{"credential", u.ID, "totp", time.Now()}}}
}

func (d *Driver) answer(query string, args []driver.NamedValue) fakeResult {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.queries = append(d.queries, query)
	q := strings.ToLower(query)
	for _, rule := range answerRules {
		if rule.match(q) {
			return rule.reply(d, args)
		}
	}
	return fakeResult{}
}

// argStr is the i-th bound argument when it is a string, else "".
func argStr(args []driver.NamedValue, i int) string {
	if i < len(args) {
		if s, ok := args[i].Value.(string); ok {
			return s
		}
	}
	return ""
}

func (d *Driver) replyAuthState(args []driver.NamedValue) fakeResult {
	if u, ok := d.users[argStr(args, 0)]; ok {
		return fakeResult{cols: []string{"role", "tokens_valid_after"}, rows: [][]driver.Value{{u.Role, nil}}}
	}
	return fakeResult{}
}

func (d *Driver) replyRoleOfUser(args []driver.NamedValue) fakeResult {
	if u, ok := d.users[argStr(args, 0)]; ok {
		return fakeResult{cols: []string{"role_id", "role"}, rows: [][]driver.Value{{"role-" + u.ID, u.Role}}}
	}
	return fakeResult{}
}

func (d *Driver) replyPermissions(args []driver.NamedValue) fakeResult {
	roleID := argStr(args, 0)
	for _, u := range d.users {
		if "role-"+u.ID != roleID {
			continue
		}
		var rows [][]driver.Value
		for _, p := range u.Permissions {
			parts := strings.SplitN(p, ":", 2)
			rows = append(rows, []driver.Value{p, parts[0], parts[1], time.Now()})
		}
		return fakeResult{cols: []string{"id", "resource", "action", "created_at"}, rows: rows}
	}
	return fakeResult{}
}

func (d *Driver) replyConfig(args []driver.NamedValue) fakeResult {
	for _, a := range args {
		key, ok := a.Value.(string)
		if !ok {
			continue
		}
		if value, found := d.enabledConfigs[key]; found {
			return fakeResult{
				cols: []string{"id", "config_key", "value", "is_active", "created_at"},
				rows: [][]driver.Value{{"cfg-" + key, key, value, true, time.Now()}},
			}
		}
	}
	return fakeResult{}
}

func (d *Driver) replyLoginUser(args []driver.NamedValue) fakeResult {
	id, ok := d.loginUsers[strings.ToLower(argStr(args, 0))]
	if !ok {
		return fakeResult{}
	}
	u := d.users[id]
	return fakeResult{
		cols: []string{"id", "name", "email", "password", "role", "created_at"},
		rows: [][]driver.Value{{u.ID, "Fake " + u.ID, u.Email, u.PasswordHash, u.Role, time.Now()}},
	}
}

func (d *Driver) replyUserByID(args []driver.NamedValue) fakeResult {
	u, ok := d.users[argStr(args, 0)]
	if !ok {
		return fakeResult{}
	}
	return fakeResult{
		cols: []string{"id", "name", "email", "password", "role", "created_at"},
		rows: [][]driver.Value{{u.ID, "Fake " + u.ID, u.Email, u.PasswordHash, u.Role, time.Now()}},
	}
}

type fakeConnector struct{ d *Driver }

func (c fakeConnector) Connect(context.Context) (driver.Conn, error) { return &fakeConn{d: c.d}, nil }
func (c fakeConnector) Driver() driver.Driver                        { return fakeSQLDriver(c) }

type fakeSQLDriver struct{ d *Driver }

func (f fakeSQLDriver) Open(string) (driver.Conn, error) { return &fakeConn{d: f.d}, nil }

type fakeConn struct{ d *Driver }

func (c *fakeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare not supported")
}
func (c *fakeConn) Close() error              { return nil }
func (c *fakeConn) Begin() (driver.Tx, error) { return fakeTx{}, nil }
func (c *fakeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return fakeTx{}, nil
}

func (c *fakeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	res := c.d.answer(query, args)
	return &fakeRows{res: res}, nil
}

func (c *fakeConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.d.answer(query, args)
	return driver.RowsAffected(1), nil
}

type fakeTx struct{}

func (fakeTx) Commit() error   { return nil }
func (fakeTx) Rollback() error { return nil }

type fakeRows struct {
	res fakeResult
	i   int
}

func (r *fakeRows) Columns() []string { return r.res.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.i >= len(r.res.rows) {
		return io.EOF
	}
	copy(dest, r.res.rows[r.i])
	r.i++
	return nil
}

// NewDB returns a gorm DB backed by the fake driver.
func NewDB(t *testing.T) (*gorm.DB, *Driver) {
	t.Helper()
	d := NewDriver()
	sqlDB := sql.OpenDB(fakeConnector{d})
	t.Cleanup(func() { _ = sqlDB.Close() })

	db, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB, PreferSimpleProtocol: true}), &gorm.Config{
		SkipDefaultTransaction: true,
	})
	if err != nil {
		t.Fatalf("open gorm: %v", err)
	}
	return db, d
}

// MustHash returns a low-cost bcrypt hash of password, failing t on error.
func MustHash(t *testing.T, password string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	return string(h)
}
