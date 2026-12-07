package app

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestHeartbeatCredentialPipelineReadsRevocationAfterThePolicyBarrier(t *testing.T) {
	for name, lock := range map[string]func(context.Context, pgx.Tx, string, []byte) (string, error){
		"status": lockDeviceCredential,
		"heartbeat_comparison": func(ctx context.Context, tx pgx.Tx, device string, digest []byte) (string, error) {
			return lockHeartbeatCredential(ctx, tx, device, digest, newHeartbeatComparison(nil, nil))
		},
	} {
		t.Run(name, func(t *testing.T) { checkHeartbeatCredentialPipelineRevocation(t, lock) })
	}
}

func TestDeviceCredentialLockAllowsForeignKeyProjectionReads(t *testing.T) {
	for name, lock := range map[string]func(context.Context, pgx.Tx, string, []byte) (string, error){
		"status": lockDeviceCredential,
		"heartbeat_comparison": func(ctx context.Context, tx pgx.Tx, device string, digest []byte) (string, error) {
			return lockHeartbeatCredential(ctx, tx, device, digest, newHeartbeatComparison(nil, nil))
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, pool := newPresenceReadmodelFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
			seedPresenceReadmodel(t, p, at, 1, "synthetic-lock.example.invalid", "observed", "presence")
			var digest []byte
			if err := p.admin.QueryRow(ctx, `SELECT credential_hash FROM devices WHERE id=$1`, p.device).Scan(&digest); err != nil {
				t.Fatal(err)
			}
			producer, err := tenantTx(ctx, p.a.db, p.org)
			if err != nil {
				t.Fatal(err)
			}
			defer producer.Rollback(ctx)
			if status, err := lock(ctx, producer, p.device, digest); err != nil || status != "approved" {
				t.Fatal(status, err)
			}
			if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
				t.Fatal("a live credential lock unnecessarily blocked FK-safe publication", result, err)
			}
			var visits int
			if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum(visits),0)::integer FROM readmodel_presence_hours WHERE organization_id=$1 AND device_id=$2`, p.org, p.device).Scan(&visits); err != nil || visits != 1 {
				t.Fatal("compatible publication changed acknowledged source", visits, err)
			}
		})
	}
}

func TestDeviceCredentialLockStillPinsStatusCredentialsAndDeletion(t *testing.T) {
	for name, lock := range map[string]func(context.Context, pgx.Tx, string, []byte) (string, error){
		"status": lockDeviceCredential,
		"heartbeat_comparison": func(ctx context.Context, tx pgx.Tx, device string, digest []byte) (string, error) {
			return lockHeartbeatCredential(ctx, tx, device, digest, newHeartbeatComparison(nil, nil))
		},
	} {
		for number, mutation := range []string{
			`UPDATE devices SET status='revoked' WHERE id=$1`,
			`UPDATE devices SET credential_hash=decode(repeat('33',32),'hex') WHERE id=$1`,
			`DELETE FROM devices WHERE id=$1`,
		} {
			t.Run(fmt.Sprintf("%s/%d", name, number), func(t *testing.T) {
				p := newProjectionFixture(t)
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				// Use an unreferenced device: the source facts intentionally restrict deletion.
				if err := p.admin.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'','test','0.5.0','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&p.device); err != nil {
					t.Fatal(err)
				}

				var digest []byte
				if err := p.admin.QueryRow(ctx, `SELECT credential_hash FROM devices WHERE id=$1`, p.device).Scan(&digest); err != nil {
					t.Fatal(err)
				}
				producer, err := tenantTx(ctx, p.a.db, p.org)
				if err != nil {
					t.Fatal(err)
				}
				defer producer.Rollback(ctx)
				if status, err := lock(ctx, producer, p.device, digest); err != nil || status != "approved" {
					t.Fatal(status, err)
				}
				writer, err := p.admin.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer writer.Rollback(ctx)
				if _, err = writer.Exec(ctx, `SET LOCAL lock_timeout='50ms'`); err != nil {
					t.Fatal(err)
				}
				_, err = writer.Exec(ctx, mutation, p.device)
				var failure *pgconn.PgError
				if !errors.As(err, &failure) || failure.Code != "55P03" {
					t.Fatal("device authority changed before its credential transaction finished", err)
				}
				if err = writer.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				if err = producer.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if tag, err := p.admin.Exec(ctx, mutation, p.device); err != nil || tag.RowsAffected() != 1 {
					t.Fatal("device mutation did not resume after credential commit", tag, err)
				}
			})
		}
	}
}

func checkHeartbeatCredentialPipelineRevocation(t *testing.T, lock func(context.Context, pgx.Tx, string, []byte) (string, error)) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var digest []byte
	if err := p.admin.QueryRow(ctx, `SELECT credential_hash FROM devices WHERE organization_id=$1 AND id=$2`, p.org, p.device).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	for _, valid := range []bool{true, false} {
		read, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		key := digest
		if !valid {
			key = hash("synthetic-unrelated-device-credential")
		}
		status, err := lock(ctx, read, p.device, key)
		_ = read.Rollback(ctx)
		if valid && (err != nil || status != "approved") || !valid && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("credential pipeline changed live authorization", valid, status, err)
		}
	}
	holder, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(context.Background())
	if _, err = holder.Exec(ctx, `SELECT pg_advisory_lock(7069202)`); err != nil {
		t.Fatal(err)
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		status string
		err    error
	}
	done := make(chan outcome, 1)
	finished := make(chan struct{})
	pid := int64(read.Conn().PgConn().PID())
	go func() {
		defer close(finished)
		status, err := lock(ctx, read, p.device, digest)
		done <- outcome{status, err}
	}()
	defer func() {
		cancel()
		cleanup, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		_ = holder.Close(cleanup)
		select {
		case <-finished:
			_ = read.Rollback(cleanup)
		case <-cleanup.Done():
			t.Error("credential pipeline did not release its canceled transaction")
		}
	}()
	for {
		var waiting bool
		if err = p.a.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock')`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case result := <-done:
			t.Fatal("device status was read before the policy barrier", result.status, result.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	// A pipeline must not pre-lock the device or retain its pre-barrier status.
	if _, err = p.admin.Exec(ctx, `UPDATE devices SET status='revoked' WHERE organization_id=$1 AND id=$2`, p.org, p.device); err != nil {
		t.Fatal("credential pipeline locked the device before the policy barrier", err)
	}
	if _, err = holder.Exec(ctx, `SELECT pg_advisory_unlock(7069202)`); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-done:
		if result.err != nil || result.status != "revoked" {
			t.Fatal("credential pipeline authorized a post-barrier revocation", result.status, result.err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
