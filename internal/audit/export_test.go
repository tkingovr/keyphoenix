package audit

import (
	"context"
	"crypto/ed25519"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// NewVerifierForTest returns a public verifier over the same database as l.
func NewVerifierForTest(l *Log, public ed25519.PublicKey) *Log { return NewVerifier(l.db, public) }

// RehashForTest does what someone with full control of the database, and no
// key, can do after editing an entry: recompute the public hashes from that
// entry on. The MACs stay as they were.
func RehashForTest(ctx context.Context, pool *pgxpool.Pool, tenant string, from int64) error {
	rows, err := pool.Query(ctx, selectRecords+`WHERE tenant_id = $1 ORDER BY seq`, tenant)
	if err != nil {
		return err
	}
	records, err := pgx.CollectRows(rows, scanRecord)
	if err != nil {
		return err
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER ALL`); err != nil {
		return err
	}
	prev := []byte{}
	for _, r := range records {
		if r.Seq >= from {
			r.prevHash = prev
			r.hash = sum(r)
			if _, err := pool.Exec(ctx, `UPDATE audit_events SET prev_hash = $3, hash = $4 WHERE tenant_id = $1 AND seq = $2`, tenant, r.Seq, r.prevHash, r.hash); err != nil {
				return err
			}
		}
		prev = r.hash
	}
	_, err = pool.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER ALL`)
	return err
}
