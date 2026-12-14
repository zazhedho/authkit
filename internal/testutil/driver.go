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
	// credentials stores credential rows created by assembled route tests.
	credentials map[string]testCredential
	// queries records every statement, for diagnostics.
	queries []string
}

// User is a user row the fake driver can serve.
type User struct {
	MFAEnabled   bool
	ID           string
	Name         string
	Email        string
	Role         string
	PasswordHash string
	Permissions  []string // "resource:action"
}

type testCredential struct {
	id, userID, kind, identifier string
	confirmedAt                  any
}

// NewDriver returns an empty Driver.
func NewDriver() *Driver {
	return &Driver{
		users:          map[string]*User{},
		loginUsers:     map[string]string{},
		enabledConfigs: map[string]string{},
		credentials:    map[string]testCredential{},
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
	if strings.Contains(q, `insert into "users"`) {
		return d.insertUser(query, args)
	}
	if strings.Contains(q, "insert into user_credentials") {
		d.insertCredential(args)
		return fakeResult{}
	}
	if strings.Contains(q, "from user_credentials") {
		return d.replyStoredCredential(q, args)
	}
	for _, rule := range answerRules {
		if rule.match(q) {
			return rule.reply(d, args)
		}
	}
	return fakeResult{}
}

func (d *Driver) insertUser(query string, args []driver.NamedValue) fakeResult {
	columnsEnd := strings.Index(strings.ToLower(query), ") values")
	if columnsEnd < 0 {
		return fakeResult{}
	}
	columnsStart := strings.LastIndex(query[:columnsEnd], "(")
	if columnsStart < 0 {
		return fakeResult{}
	}
	columns := strings.Split(query[columnsStart+1:columnsEnd], ",")
	values := make(map[string]any, len(columns))
	for i, column := range columns {
		if i < len(args) {
			values[strings.Trim(strings.TrimSpace(column), `"`)] = args[i].Value
		}
	}
	u := &User{
		ID:           valueString(values["id"]),
		Name:         valueString(values["name"]),
		Email:        valueString(values["email"]),
		Role:         valueString(values["role"]),
		PasswordHash: valueString(values["password"]),
	}
	if previous := d.users[u.ID]; previous != nil {
		u.MFAEnabled = previous.MFAEnabled
	}
	d.users[u.ID] = u
	if u.Email != "" {
		d.loginUsers[strings.ToLower(u.Email)] = u.ID
	}
	return fakeResult{cols: []string{"id"}, rows: [][]driver.Value{{u.ID}}}
}

func (d *Driver) insertCredential(args []driver.NamedValue) {
	if len(args) < 8 {
		return
	}
	credential := testCredential{
		id:          valueString(args[0].Value),
		userID:      valueString(args[1].Value),
		kind:        valueString(args[2].Value),
		identifier:  valueString(args[3].Value),
		confirmedAt: args[6].Value,
	}
	d.credentials[credential.kind+"|"+credential.identifier] = credential
}

func valueString(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case []byte:
		return string(v)
	default:
		return ""
	}
}

func (d *Driver) replyStoredCredential(query string, args []driver.NamedValue) fakeResult {
	if strings.Contains(query, "where type =") && strings.Contains(query, "identifier =") {
		return d.replyCredentialByIdentifier(args)
	}
	if strings.Contains(query, "where user_id =") && strings.Contains(query, "type =") {
		return d.replyCredentialByUserAndType(args)
	}
	if strings.Contains(query, "where user_id =") {
		return d.replyCredentialsByUser(args)
	}
	return fakeResult{}
}

func (d *Driver) replyCredentialByIdentifier(args []driver.NamedValue) fakeResult {
	credential, ok := d.credentials[valueString(args[0].Value)+"|"+valueString(args[1].Value)]
	if !ok {
		return fakeResult{}
	}
	return credentialResult(credential)
}

func (d *Driver) replyCredentialByUserAndType(args []driver.NamedValue) fakeResult {
	userID, kind := valueString(args[0].Value), valueString(args[1].Value)
	for _, credential := range d.credentials {
		if credential.userID == userID && credential.kind == kind {
			return credentialResult(credential)
		}
	}
	if user := d.users[userID]; user != nil && user.MFAEnabled && kind == "totp" {
		return fakeResult{cols: credentialColumns(), rows: [][]driver.Value{{"credential", userID, "totp", "", []byte("{}"), "", time.Now(), nil}}}
	}
	return fakeResult{}
}

func (d *Driver) replyCredentialsByUser(args []driver.NamedValue) fakeResult {
	var rows [][]driver.Value
	for _, credential := range d.credentials {
		if credential.userID == valueString(args[0].Value) {
			rows = append(rows, credentialValues(credential))
		}
	}
	return fakeResult{cols: credentialColumns(), rows: rows}
}

func credentialColumns() []string {
	return []string{"id", "user_id", "type", "identifier", "config", "name", "confirmed_at", "last_used_at"}
}

func credentialValues(credential testCredential) []driver.Value {
	return []driver.Value{credential.id, credential.userID, credential.kind, credential.identifier, []byte("{}"), "", credential.confirmedAt, nil}
}

func credentialResult(credential testCredential) fakeResult {
	return fakeResult{cols: credentialColumns(), rows: [][]driver.Value{credentialValues(credential)}}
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
		rows: [][]driver.Value{{u.ID, userName(u), u.Email, u.PasswordHash, u.Role, time.Now()}},
	}
}

func (d *Driver) replyUserByID(args []driver.NamedValue) fakeResult {
	u, ok := d.users[argStr(args, 0)]
	if !ok {
		return fakeResult{}
	}
	return fakeResult{
		cols: []string{"id", "name", "email", "password", "role", "created_at"},
		rows: [][]driver.Value{{u.ID, userName(u), u.Email, u.PasswordHash, u.Role, time.Now()}},
	}
}

func userName(user *User) string {
	if user.Name != "" {
		return user.Name
	}
	return "Fake " + user.ID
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
