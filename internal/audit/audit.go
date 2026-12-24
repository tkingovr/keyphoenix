// Package audit keeps a tamper-evident record of what happened and who did it.
//
// Each tenant has its own chain. Every entry carries an HMAC over its own content and the previous entry's
// HMAC. The key comes from the master key, which is not in the database, so
// someone who controls only the database cannot rebuild the chain. Removing the
// newest entries leaves a valid shorter chain; checkpoints kept elsewhere
// expose that.
package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/store"
)

// Outcomes of an audited action.
const (
	Success = "success"
	Failure = "failure"
	Denied  = "denied"
)

// Actor is who caused an event.
type Actor struct {
	Type string `json:"type"` // user, token, system or anonymous
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Actors that are not people.
var (
	System    = Actor{Type: "system", ID: "keyphoenix", Name: "Keyphoenix"}
	Anonymous = Actor{Type: "anonymous", Name: "Not signed in"}
)

// Event describes something that happened.
type Event struct {
	Category   string // sign_in, user, connection, api_operation, access
	Action     string // such as connection.created
	Outcome    string
	Actor      Actor
	TargetType string
	TargetID   string
	Details    map[string]any
}

// Record is a stored event.
type Record struct {
	Seq        int64           `json:"seq"`
	At         time.Time       `json:"at"`
	Category   string          `json:"category"`
	Action     string          `json:"action"`
	Outcome    string          `json:"outcome"`
	Actor      Actor           `json:"actor"`
	TargetType string          `json:"target_type"`
	TargetID   string          `json:"target_id"`
	Details    json.RawMessage `json:"details"`
	Hash       string          `json:"hash"`

	tenant   string
	details  string
	keyID    string
	prevHash []byte
	hash     []byte
}

// Log appends to and checks the audit trail.
type Log struct {
	db    *store.DB
	key   []byte
	keyID string
}

// New returns a Log keyed from the master key.
func New(db *store.DB, masterKey []byte) (*Log, error) {
	key, err := secretbox.DeriveKey(masterKey, "audit-chain")
	if err != nil {
		return nil, err
	}
	id, err := secretbox.KeyID(masterKey)
	if err != nil {
		return nil, err
	}
	return &Log{db, key, id}, nil
}

// Append adds an event inside the caller's transaction, so a change and its
// audit entry are saved together or not at all. Call it last: it holds a lock
// that orders entries until the transaction ends.
func (l *Log) Append(ctx context.Context, tx pgx.Tx, e Event) error {
	if e.Details == nil {
		e.Details = map[string]any{}
	}
	details, err := json.Marshal(e.Details)
	if err != nil {
		return err
	}
	if details, err = redact(details); err != nil {
		return err
	}
	if err := store.Lock(ctx, tx, store.LockAudit); err != nil {
		return err
	}
	r := Record{Category: e.Category, Action: e.Action, Outcome: e.Outcome, Actor: e.Actor,
		TargetType: e.TargetType, TargetID: e.TargetID, details: string(details), keyID: l.keyID, prevHash: []byte{}}
	if r.tenant, err = store.TenantOf(ctx, tx); err != nil {
		return err
	}
	err = tx.QueryRow(ctx, `SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&r.Seq, &r.prevHash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	r.Seq++
	r.At = time.Now().UTC().Truncate(time.Microsecond) // PostgreSQL's precision
	r.hash = l.sum(r)
	_, err = tx.Exec(ctx, `INSERT INTO audit_events
		(seq, at, category, action, outcome, actor_type, actor_id, actor_name, target_type, target_id, details, key_id, prev_hash, hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
		r.Seq, r.At, r.Category, r.Action, r.Outcome, r.Actor.Type, r.Actor.ID, r.Actor.Name,
		r.TargetType, r.TargetID, r.details, r.keyID, r.prevHash, r.hash)
	return err
}

// Write appends an event that accompanies no other change.
func (l *Log) Write(ctx context.Context, tenant string, e Event) error {
	return l.db.InTenant(ctx, tenant, func(tx pgx.Tx) error { return l.Append(ctx, tx, e) })
}

func (l *Log) sum(r Record) []byte {
	mac := hmac.New(sha256.New, l.key)
	var n [8]byte
	field := func(b []byte) { // the length prefix keeps neighbouring fields apart
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		mac.Write(n[:])
		mac.Write(b)
	}
	binary.BigEndian.PutUint64(n[:], uint64(r.Seq))
	mac.Write(n[:])
	for _, s := range []string{r.tenant, r.At.UTC().Format(time.RFC3339Nano), r.Category, r.Action, r.Outcome,
		r.Actor.Type, r.Actor.ID, r.Actor.Name, r.TargetType, r.TargetID, r.details, r.keyID} {
		field([]byte(s))
	}
	field(r.prevHash)
	return mac.Sum(nil)
}

const selectRecords = `SELECT tenant_id::text, seq, at, category, action, outcome, actor_type, actor_id, actor_name,
	target_type, target_id, details, key_id, prev_hash, hash FROM audit_events `

func scanRecord(rows pgx.CollectableRow) (Record, error) {
	var r Record
	err := rows.Scan(&r.tenant, &r.Seq, &r.At, &r.Category, &r.Action, &r.Outcome, &r.Actor.Type, &r.Actor.ID, &r.Actor.Name,
		&r.TargetType, &r.TargetID, &r.details, &r.keyID, &r.prevHash, &r.hash)
	r.At = r.At.UTC()
	r.Hash = hex.EncodeToString(r.hash)
	if json.Valid([]byte(r.details)) {
		r.Details = json.RawMessage(r.details)
	} else { // only possible after tampering
		r.Details = json.RawMessage(`null`)
	}
	return r, err
}

// List returns up to limit events older than before, newest first. A before of
// 0 starts at the newest.
func (l *Log) List(ctx context.Context, tenant string, before int64, limit int) (records []Record, err error) {
	err = l.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, selectRecords+`WHERE $1 = 0 OR seq < $1 ORDER BY seq DESC LIMIT $2`, before, limit)
		if err != nil {
			return err
		}
		records, err = pgx.CollectRows(rows, scanRecord)
		return err
	})
	return records, err
}

// Checkpoint is the chain's newest entry at one moment. A copy kept outside
// the database shows later whether entries were removed.
type Checkpoint struct {
	Tenant string    `json:"tenant"`
	Seq    int64     `json:"seq"`
	Hash   string    `json:"hash"`
	At     time.Time `json:"at"`
}

// Checkpoint returns the current end of the chain.
func (l *Log) Checkpoint(ctx context.Context, tenant string) (Checkpoint, error) {
	c := Checkpoint{Tenant: tenant, At: time.Now().UTC().Truncate(time.Second)}
	err := l.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT seq, encode(hash, 'hex') FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&c.Seq, &c.Hash)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return c, err
}

// Report is the result of checking the whole chain.
type Report struct {
	Intact      bool   `json:"intact"`
	Events      int64  `json:"events"`
	Checkpoints int    `json:"checkpoints_checked"`
	Problem     string `json:"problem,omitempty"`
	// ProblemSeq is the first entry that is wrong or missing.
	ProblemSeq int64 `json:"problem_seq,omitempty"`
}

// Verify recomputes every hash and compares the chain with the tenant's own
// checkpoints. Checkpoints of other tenants are ignored.
func (l *Log) Verify(ctx context.Context, tenant string, checkpoints []Checkpoint) (Report, error) {
	var rep Report
	want := map[int64][]string{}
	for _, c := range checkpoints {
		if c.Tenant != tenant {
			continue
		}
		rep.Checkpoints++
		if c.Seq > 0 {
			want[c.Seq] = append(want[c.Seq], c.Hash)
		}
	}
	err := l.db.InTenant(ctx, tenant, func(tx pgx.Tx) error { return l.verify(ctx, tx, want, &rep) })
	rep.Intact = err == nil && rep.Problem == ""
	return rep, err
}

func (l *Log) verify(ctx context.Context, tx pgx.Tx, want map[int64][]string, rep *Report) error {
	fail := func(seq int64, format string, args ...any) error {
		rep.Problem, rep.ProblemSeq = fmt.Sprintf(format, args...), seq
		return nil
	}
	rows, err := tx.Query(ctx, selectRecords+`ORDER BY seq`)
	if err != nil {
		return err
	}
	defer rows.Close()
	prev := []byte{}
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return err
		}
		next := rep.Events + 1
		if r.Seq != next {
			return fail(next, "Entry %d is missing.", next)
		}
		if !hmac.Equal(r.prevHash, prev) || !hmac.Equal(r.hash, l.sum(r)) {
			return fail(r.Seq, "Entry %d was changed after it was written.", r.Seq)
		}
		for _, hash := range want[r.Seq] {
			if hash != r.Hash {
				return fail(r.Seq, "Entry %d does not match its checkpoint.", r.Seq)
			}
		}
		delete(want, r.Seq)
		prev = r.hash
		rep.Events++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(want) > 0 {
		return fail(rep.Events+1, "Entries after %d are missing: a checkpoint shows there were more.", rep.Events)
	}
	return nil
}

// ParseCheckpoints reads one JSON checkpoint per line.
func ParseCheckpoints(data string) ([]Checkpoint, error) {
	var out []Checkpoint
	for i, line := range strings.Split(data, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var c Checkpoint
		if err := json.Unmarshal([]byte(line), &c); err != nil || c.Tenant == "" {
			return nil, fmt.Errorf("line %d is not a checkpoint", i+1)
		}
		out = append(out, c)
	}
	return out, nil
}

// Redaction is a safety net. Callers must not pass secrets in the first place.
// The last value pattern is the form of client secrets that Entra creates.
var (
	sensitiveKey   = regexp.MustCompile(`(?i)(password|secret|token|private_?key|assertion|authorization|cookie|hint)`)
	sensitiveValue = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.|-----BEGIN [A-Z ]*PRIVATE KEY|(?i:bearer )\S{8,}|kpx_\S+|[A-Za-z0-9_~.-]{3}\dQ~[A-Za-z0-9_~.-]{20,}`)
)

const redacted = "[redacted]"

func redact(details []byte) ([]byte, error) {
	var v any
	if err := json.Unmarshal(details, &v); err != nil {
		return nil, err
	}
	var walk func(any) any
	walk = func(v any) any {
		switch v := v.(type) {
		case map[string]any:
			for k, inner := range v {
				if _, yesNo := inner.(bool); inner != nil && !yesNo && sensitiveKey.MatchString(k) {
					v[k] = redacted
				} else {
					v[k] = walk(inner)
				}
			}
			return v
		case []any:
			for i := range v {
				v[i] = walk(v[i])
			}
			return v
		case string:
			if sensitiveValue.MatchString(v) {
				return redacted
			}
		}
		return v
	}
	return json.Marshal(walk(v))
}
