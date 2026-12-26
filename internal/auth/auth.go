// Package auth signs people and scripts in and decides what they may do.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/store"
)

// Permission is something a role allows.
type Permission string

// Permissions. RequestChanges and ApproveChanges are separate so that a team
// can keep them with different people. Nothing uses them yet.
const (
	View              Permission = "view"
	TestConnections   Permission = "connections.test"
	ManageConnections Permission = "connections.manage"
	RunScans          Permission = "scans.run"
	ManageUsers       Permission = "users.manage"
	ReadAudit         Permission = "audit.read"
	RequestChanges    Permission = "changes.request"
	ApproveChanges    Permission = "changes.approve"
	AcknowledgeAlerts Permission = "alerts.acknowledge" // stops an alert from escalating
	ManageAlerts      Permission = "alerts.manage"
)

// Roles maps each role to its permissions.
var Roles = map[string][]Permission{
	"viewer":   {View},
	"operator": {View, TestConnections, RunScans, RequestChanges, AcknowledgeAlerts},
	"approver": {View, ReadAudit, ApproveChanges, AcknowledgeAlerts},
	"admin": {View, TestConnections, ManageConnections, RunScans, ManageUsers, ReadAudit, RequestChanges, ApproveChanges,
		AcknowledgeAlerts, ManageAlerts},
}

// personOnly lists what an API token may never do, whatever its owner's role:
// these decisions need a signed-in person.
var personOnly = []Permission{ManageUsers, ManageConnections, ApproveChanges, AcknowledgeAlerts, ManageAlerts}

// PersonOnly reports whether a permission can never be given to an API token.
func PersonOnly(perm Permission) bool { return slices.Contains(personOnly, perm) }

// Session lifetimes.
const (
	SessionLifetime = 12 * time.Hour
	SessionIdle     = time.Hour
	MaxTokenDays    = 365
)

// Errors that callers turn into specific answers.
var (
	ErrCredentials = errors.New("The username or password is wrong.")
	ErrNotFound    = errors.New("Not found.")
	ErrSetupDone   = errors.New("Keyphoenix is already set up.")
	ErrSetupToken  = errors.New("The setup token is wrong.")
)

// InputError is a mistake in a request. Its text is shown to the person.
type InputError struct{ msg string }

func (e *InputError) Error() string { return e.msg }

// Invalid returns an InputError.
func Invalid(msg string) error { return &InputError{msg} }

func inputError(err error) error {
	if err == nil {
		return nil
	}
	return &InputError{err.Error()}
}

// User is a person who can sign in.
type User struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	Role        string    `json:"role"`
	Disabled    bool      `json:"disabled"`
	CreatedAt   time.Time `json:"created_at"`
}

// Principal is who makes a request.
type Principal struct {
	Tenant string
	User   User
	// TokenID is set when a script signed in with an API token.
	TokenID, TokenName string
	// tokenScope is what the token was given when it was created.
	tokenScope []Permission
	secretHash []byte
}

// Can reports whether the principal has a permission.
func (p *Principal) Can(perm Permission) bool {
	return slices.Contains(p.Permissions(), perm)
}

// Permissions lists everything the principal may do. A person has their
// role's permissions. A token has those it was given, as far as its owner's
// role still includes them, and never one that needs a person.
func (p *Principal) Permissions() []Permission {
	return slices.DeleteFunc(slices.Clone(Roles[p.User.Role]), func(perm Permission) bool {
		return p.TokenID != "" && (PersonOnly(perm) || !slices.Contains(p.tokenScope, perm))
	})
}

// Actor names the principal in the audit log.
func (p *Principal) Actor() audit.Actor {
	if p.TokenID != "" {
		return audit.Actor{Type: "token", ID: p.TokenID, Name: p.User.Username + " (API token " + p.TokenName + ")"}
	}
	return audit.Actor{Type: "user", ID: p.User.ID, Name: p.User.Username}
}

// Token is an API token without its value.
type Token struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Permissions []Permission `json:"permissions"`
	CreatedAt   time.Time    `json:"created_at"`
	ExpiresAt   time.Time    `json:"expires_at"`
	LastUsedAt  *time.Time   `json:"last_used_at"`
}

// Service manages users, sessions and tokens.
type Service struct {
	db         *store.DB
	log        *audit.Log
	setupToken string
	now        func() time.Time
	failures   failureLog
}

// MaxFailureEntries is how many failed sign-ins a minute get an audit entry
// of their own. Strangers cause these entries, and each one extends the chain
// under the lock that orders all audited actions. Beyond the limit, failures
// are counted and the next entry reports how many were left out.
const MaxFailureEntries = 30

type failureLog struct {
	mu      sync.Mutex
	window  time.Time
	written int
	skipped int
}

// record reports whether this failure gets its own entry, and how many
// earlier ones did not.
func (f *failureLog) record(now time.Time) (write bool, skipped int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if now.Sub(f.window) >= time.Minute {
		f.window, f.written = now, 0
	}
	if f.written >= MaxFailureEntries {
		f.skipped++
		return false, 0
	}
	f.written++
	skipped, f.skipped = f.skipped, 0
	return true, skipped
}

// New returns a Service. An empty setupToken turns first-run setup off.
func New(db *store.DB, log *audit.Log, setupToken string) *Service {
	return &Service{db: db, log: log, setupToken: setupToken, now: time.Now}
}

const userColumns = `u.id::text, u.username, u.display_name, u.role, u.disabled, u.created_at`

func (u *User) fields() []any {
	return []any{&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.Disabled, &u.CreatedAt}
}

func hash(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// Session and token values start with their tenant, so the lookup can be
// confined to it. Naming another tenant only makes the lookup fail.
func newSecret(prefix, tenant string) string {
	return prefix + tenant + "." + rand.Text() + rand.Text()
}

var tenantID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func tenantOf(secret string) (string, bool) {
	t, _, ok := strings.Cut(secret, ".")
	return t, ok && tenantID.MatchString(t) && len(secret) < 200
}

// NeedsSetup reports whether there is no user yet.
func (s *Service) NeedsSetup(ctx context.Context) (needs bool, err error) {
	err = s.db.InTenant(ctx, s.db.DefaultTenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM users)`).Scan(&needs)
	})
	return needs, err
}

// SetupEnabled reports whether the operator supplied a setup token.
func (s *Service) SetupEnabled() bool { return s.setupToken != "" }

// Setup creates the first administrator. The setup token proves that the
// request comes from whoever installed the server, not from its first visitor.
func (s *Service) Setup(ctx context.Context, setupToken, username, displayName, password string) error {
	if s.setupToken == "" || subtle.ConstantTimeCompare(hash(setupToken), hash(s.setupToken)) != 1 {
		return ErrSetupToken
	}
	return s.db.InTenant(ctx, s.db.DefaultTenant, func(tx pgx.Tx) error {
		if err := store.Lock(ctx, tx, store.LockUsers); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrSetupDone
		}
		u, err := insertUser(ctx, tx, username, displayName, "admin", password)
		if err != nil {
			return err
		}
		return s.log.Append(ctx, tx, audit.Event{Category: "user", Action: "user.first_admin_created", Outcome: audit.Success,
			Actor: audit.Actor{Type: "user", ID: u.ID, Name: u.Username}, TargetType: "user", TargetID: u.ID,
			Details: map[string]any{"username": u.Username}})
	})
}

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{1,63}$`)

func insertUser(ctx context.Context, tx pgx.Tx, username, displayName, role, password string) (User, error) {
	u := User{Username: strings.ToLower(strings.TrimSpace(username)), Role: role}
	if !usernamePattern.MatchString(u.Username) {
		return u, &InputError{"Use 2 to 64 letters, digits, dots, dashes, underscores or @ for the username."}
	}
	var err error
	if u.DisplayName, err = CleanName(displayName); err != nil {
		return u, err
	}
	if Roles[role] == nil {
		return u, &InputError{"Choose a role: viewer, operator, approver or admin."}
	}
	if err := validatePassword(password, u.Username); err != nil {
		return u, inputError(err)
	}
	err = tx.QueryRow(ctx, `INSERT INTO users (username, display_name, role, password_hash) VALUES ($1, $2, $3, $4)
		RETURNING id::text, created_at`, u.Username, u.DisplayName, u.Role, hashPassword(password)).Scan(&u.ID, &u.CreatedAt)
	if store.IsUnique(err) {
		return u, &InputError{"This username is taken."}
	}
	return u, err
}

// CleanName checks a name that people will see: one line, up to 100 characters.
func CleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 100 || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", &InputError{"Enter a name of 1 to 100 characters."}
	}
	return name, nil
}

// SignIn checks a password and starts a session. It returns the session value,
// which is not stored.
func (s *Service) SignIn(ctx context.Context, username, password, ip string) (string, error) {
	tenant := s.db.DefaultTenant
	username = strings.ToLower(strings.TrimSpace(username))
	var u User
	stored := nobody
	err := s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT `+userColumns+`, u.password_hash FROM users u WHERE username = $1`, username).
			Scan(append(u.fields(), &stored)...)
	})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	// Outside a transaction: hashing is slow on purpose.
	if len(password) > 1000 || !checkPassword(stored, password) || u.ID == "" || u.Disabled {
		e := audit.Event{Category: "sign_in", Action: "sign_in.failed", Outcome: audit.Failure, Actor: audit.Anonymous,
			TargetType: "user", TargetID: u.ID, Details: map[string]any{"ip": ip}}
		if u.ID == "" {
			// People type passwords into the username box, so what was entered is not recorded.
			e.Details["reason"] = "unknown username"
		} else {
			e.Details["username"] = u.Username
		}
		if write, skipped := s.failures.record(s.now()); write {
			if skipped > 0 {
				e.Details["earlier_failures_not_listed"] = skipped
			}
			if err := s.log.Write(ctx, tenant, e); err != nil {
				return "", err
			}
		}
		return "", ErrCredentials
	}
	session := newSecret("", tenant)
	err = s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		// The password or the account may have changed while hashing.
		tag, err := tx.Exec(ctx, `INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, expires_at)
			SELECT $1, id, $3, $3, $4 FROM users WHERE id = $2 AND password_hash = $5 AND NOT disabled FOR SHARE`,
			hash(session), u.ID, s.now(), s.now().Add(SessionLifetime), stored)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrCredentials
		}
		return s.log.Append(ctx, tx, audit.Event{Category: "sign_in", Action: "sign_in.succeeded", Outcome: audit.Success,
			Actor: audit.Actor{Type: "user", ID: u.ID, Name: u.Username}, TargetType: "user", TargetID: u.ID, Details: map[string]any{"ip": ip}})
	})
	return session, err
}

// Session returns the principal of a session value, or nil.
func (s *Service) Session(ctx context.Context, value string) (*Principal, error) {
	tenant, ok := tenantOf(value)
	if !ok {
		return nil, nil
	}
	p := &Principal{Tenant: tenant, secretHash: hash(value)}
	err := s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		var seen time.Time
		now := s.now()
		err := tx.QueryRow(ctx, `SELECT `+userColumns+`, s.last_seen_at FROM sessions s JOIN users u ON u.id = s.user_id
			WHERE s.token_hash = $1 AND s.expires_at > $2 AND s.last_seen_at > $3 AND NOT u.disabled`,
			p.secretHash, now, now.Add(-SessionIdle)).Scan(append(p.User.fields(), &seen)...)
		if err != nil || now.Sub(seen) < time.Minute {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE sessions SET last_seen_at = $2 WHERE token_hash = $1`, p.secretHash, now)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

// SignOut ends the principal's session.
func (s *Service) SignOut(ctx context.Context, p *Principal) error {
	return s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, p.secretHash); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, audit.Event{Category: "sign_in", Action: "sign_in.ended", Outcome: audit.Success,
			Actor: p.Actor(), TargetType: "user", TargetID: p.User.ID})
	})
}

// ChangePassword replaces the principal's own password and ends every other
// session and all API tokens.
func (s *Service) ChangePassword(ctx context.Context, p *Principal, current, next string) error {
	if err := validatePassword(next, p.User.Username); err != nil {
		return inputError(err)
	}
	var stored string
	err := s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1`, p.User.ID).Scan(&stored)
	})
	if err != nil {
		return err
	}
	if !checkPassword(stored, current) {
		if err := s.log.Write(ctx, p.Tenant, audit.Event{Category: "user", Action: "user.password_changed", Outcome: audit.Failure,
			Actor: p.Actor(), TargetType: "user", TargetID: p.User.ID}); err != nil {
			return err
		}
		return &InputError{"The current password is wrong."}
	}
	return s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		return s.setPassword(ctx, tx, p, p.User.ID, next, "user.password_changed")
	})
}

func (s *Service) setPassword(ctx context.Context, tx pgx.Tx, by *Principal, userID, password, action string) error {
	if _, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2 WHERE id = $1`, userID, hashPassword(password)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, userID, by.secretHash); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM api_tokens WHERE user_id = $1`, userID); err != nil {
		return err
	}
	return s.log.Append(ctx, tx, audit.Event{Category: "user", Action: action, Outcome: audit.Success,
		Actor: by.Actor(), TargetType: "user", TargetID: userID})
}

// Users lists everyone.
func (s *Service) Users(ctx context.Context, p *Principal) (users []User, err error) {
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+userColumns+` FROM users u ORDER BY username`)
		if err != nil {
			return err
		}
		users, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (u User, err error) { return u, row.Scan(u.fields()...) })
		return err
	})
	return users, err
}

// CreateUser adds a person.
func (s *Service) CreateUser(ctx context.Context, p *Principal, username, displayName, role, password string) (u User, err error) {
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) (err error) {
		if u, err = insertUser(ctx, tx, username, displayName, role, password); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, audit.Event{Category: "user", Action: "user.created", Outcome: audit.Success,
			Actor: p.Actor(), TargetType: "user", TargetID: u.ID, Details: map[string]any{"username": u.Username, "role": u.Role}})
	})
	return u, err
}

// UserChange lists what to change. A nil field stays as it is.
type UserChange struct {
	Role     *string `json:"role"`
	Disabled *bool   `json:"disabled"`
	Password *string `json:"password"`
}

// UpdateUser changes another person's role, access or password.
func (s *Service) UpdateUser(ctx context.Context, p *Principal, id string, c UserChange) (u User, err error) {
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := store.Lock(ctx, tx, store.LockUsers); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users u WHERE id::text = $1`, id).Scan(u.fields()...)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if c.Password != nil {
			if id == p.User.ID {
				return &InputError{"Change your own password on your account page."}
			}
			if err := validatePassword(*c.Password, u.Username); err != nil {
				return inputError(err)
			}
			if err := s.setPassword(ctx, tx, p, id, *c.Password, "user.password_reset"); err != nil {
				return err
			}
		}
		before := u
		if c.Role != nil {
			if Roles[*c.Role] == nil {
				return &InputError{"Choose a role: viewer, operator, approver or admin."}
			}
			u.Role = *c.Role
		}
		if c.Disabled != nil {
			u.Disabled = *c.Disabled
		}
		if u == before {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET role = $2, disabled = $3 WHERE id = $1`, id, u.Role, u.Disabled); err != nil {
			return err
		}
		var admins int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE role = 'admin' AND NOT disabled`).Scan(&admins); err != nil {
			return err
		}
		if admins == 0 {
			return &InputError{"At least one administrator must stay active."}
		}
		// A person with a changed role signs in again; a disabled one cannot.
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, id); err != nil {
			return err
		}
		// Tokens act with the owner's role, so an old one must not gain a new role.
		if _, err := tx.Exec(ctx, `DELETE FROM api_tokens WHERE user_id = $1`, id); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, audit.Event{Category: "user", Action: "user.changed", Outcome: audit.Success,
			Actor: p.Actor(), TargetType: "user", TargetID: id, Details: map[string]any{"username": u.Username,
				"role_before": before.Role, "role_after": u.Role, "disabled_before": before.Disabled, "disabled_after": u.Disabled}})
	})
	return u, err
}

const tokenPrefix = "kpx_"

// tokenScope checks the permissions asked for a new token. A token can always
// view, and can otherwise do only what was asked: nothing its owner cannot do,
// and nothing that needs a person.
func tokenScope(p *Principal, asked []string) ([]Permission, error) {
	scope := []Permission{View}
	for _, a := range asked {
		perm := Permission(a)
		switch {
		case PersonOnly(perm) && slices.Contains(Roles[p.User.Role], perm):
			return nil, &InputError{"An API token can never have the permission " + a + ". It needs a signed-in person."}
		case !slices.Contains(Roles[p.User.Role], perm):
			return nil, &InputError{"Your role does not include every permission you chose."}
		case !slices.Contains(scope, perm):
			scope = append(scope, perm)
		}
	}
	return scope, nil
}

// CreateToken makes an API token limited to the permissions asked for; with
// none, it can only view. The value is returned once and not stored.
func (s *Service) CreateToken(ctx context.Context, p *Principal, name string, days int, permissions []string) (t Token, value string, err error) {
	if t.Name, err = CleanName(name); err != nil {
		return t, "", err
	}
	if t.Permissions, err = tokenScope(p, permissions); err != nil {
		return t, "", err
	}
	if days < 1 || days > MaxTokenDays {
		return t, "", &InputError{"Choose a lifetime of 1 to 365 days."}
	}
	value = newSecret(tokenPrefix, p.Tenant)
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		now := s.now()
		err := tx.QueryRow(ctx, `INSERT INTO api_tokens (user_id, name, token_hash, created_at, expires_at, permissions) VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id::text, created_at, expires_at`, p.User.ID, t.Name, hash(strings.TrimPrefix(value, tokenPrefix)), now, now.AddDate(0, 0, days), t.Permissions).
			Scan(&t.ID, &t.CreatedAt, &t.ExpiresAt)
		if err != nil {
			return err
		}
		return s.log.Append(ctx, tx, audit.Event{Category: "user", Action: "api_token.created", Outcome: audit.Success,
			Actor: p.Actor(), TargetType: "api_token", TargetID: t.ID, Details: map[string]any{"name": t.Name, "expires_at": t.ExpiresAt, "permissions": t.Permissions}})
	})
	return t, value, err
}

// Tokens lists the principal's own API tokens.
func (s *Service) Tokens(ctx context.Context, p *Principal) (tokens []Token, err error) {
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, name, permissions, created_at, expires_at, last_used_at FROM api_tokens WHERE user_id = $1 ORDER BY created_at`, p.User.ID)
		if err != nil {
			return err
		}
		tokens, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (t Token, err error) {
			return t, row.Scan(&t.ID, &t.Name, &t.Permissions, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt)
		})
		return err
	})
	return tokens, err
}

// DeleteToken revokes one of the principal's own API tokens.
func (s *Service) DeleteToken(ctx context.Context, p *Principal, id string) error {
	return s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `DELETE FROM api_tokens WHERE id::text = $1 AND user_id = $2 RETURNING name`, id, p.User.ID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		return s.log.Append(ctx, tx, audit.Event{Category: "user", Action: "api_token.revoked", Outcome: audit.Success,
			Actor: p.Actor(), TargetType: "api_token", TargetID: id, Details: map[string]any{"name": name}})
	})
}

// Token returns the principal of an API token, or nil.
func (s *Service) Token(ctx context.Context, value string) (*Principal, error) {
	value, ok := strings.CutPrefix(value, tokenPrefix)
	tenant, valid := tenantOf(value)
	if !ok || !valid {
		return nil, nil
	}
	p := &Principal{Tenant: tenant}
	err := s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `WITH t AS (UPDATE api_tokens SET last_used_at = $2 WHERE token_hash = $1 AND expires_at > $2 RETURNING id, name, user_id, permissions)
			SELECT `+userColumns+`, t.id::text, t.name, t.permissions FROM t JOIN users u ON u.id = t.user_id WHERE NOT u.disabled`,
			hash(value), s.now()).Scan(append(p.User.fields(), &p.TokenID, &p.TokenName, &p.tokenScope)...)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

// Cleanup deletes sessions and tokens that have ended.
func (s *Service) Cleanup(ctx context.Context, tenant string) error {
	return s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		now := s.now()
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE expires_at < $1 OR last_seen_at < $2`, now, now.Add(-SessionIdle)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM api_tokens WHERE expires_at < $1`, now.AddDate(0, 0, -30))
		return err
	})
}
