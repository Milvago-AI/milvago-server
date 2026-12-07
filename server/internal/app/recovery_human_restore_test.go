package app

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type recoveryHumanTargetFactory interface {
	humanReplayTarget() recoveryJournalReplayTarget
}

func requireRecoveryHumanTarget(t *testing.T, base *recoveryJournalPostgresTarget) recoveryJournalReplayTarget {
	t.Helper()
	factory, ok := any(base).(recoveryHumanTargetFactory)
	if !ok {
		t.Fatal("atomic human graph target is unavailable")
	}
	return factory.humanReplayTarget()
}

func recoveryHumanRestoreFixture(t *testing.T, count int, seed ...func(*projectionFixture)) (*projectionFixture, *recoveryJournalIntentStore, *recoveryJournalPostgresTarget, recoveryJournalReplayTarget, recoveryJournalReplayCursor, recoveryJournalRecord, recoveryHumanGraph) {
	t.Helper()
	if _, ok := any(&recoveryJournalPostgresTarget{}).(recoveryHumanTargetFactory); !ok {
		t.Fatal("atomic human graph target is unavailable")
	}
	p, store, base, head, records := recoveryHumanReplayFixture(t, count, seed...)
	replay := &recoveryJournalReplay{source: store.client, target: base, instance: base.instance, signingKey: base.signingKey, publicKeys: base.publicKeys, decryptionKeys: base.erasureKeys}
	ctx := context.Background()
	var pass recoveryJournalReplayPass
	for attempt := 0; attempt < 32; attempt++ {
		var err error
		pass, err = replay.batch(ctx, 8)
		if err != nil {
			break
		}
	}
	if pass.Ready || pass.Cursor.Sequence != head.GenesisSequence-1 {
		t.Fatal("fixture did not stop at the immutable complete commit", pass)
	}
	graph, err := store.snapshotHumanGraph(ctx, base.boot)
	if err != nil {
		t.Fatal(err)
	}
	return p, store, base, requireRecoveryHumanTarget(t, base), pass.Cursor, records[len(records)-1], graph
}

func recoveryHumanRestoreApply(t *testing.T, base *recoveryJournalPostgresTarget, target recoveryJournalReplayTarget, cursor recoveryJournalReplayCursor, record recoveryJournalRecord) error {
	t.Helper()
	digest, err := verifyRecoveryJournalRecord(base.publicKeys[record.SigningKey], record.SigningKey, base.instance, record.Sequence, cursor.Hash, record)
	if err != nil {
		t.Fatal(err)
	}
	fact, err := openRecoveryJournalFact(base.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	return target.applyRecovery(context.Background(), cursor, record, digest, fact)
}

func recoveryHumanRestoreGraphBytes(t *testing.T, store *recoveryJournalIntentStore, boot string) []byte {
	t.Helper()
	graph, err := store.snapshotHumanGraph(context.Background(), boot)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := encodeRecoveryHumanGraph(graph)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func recoveryHumanRestoreState(t *testing.T, base *recoveryJournalPostgresTarget, expected recoveryJournalReplayCursor, bindings int) {
	t.Helper()
	tx := mustRecoveryCheckpointTransaction(t, base)
	defer rollbackReadmodelWork(tx)
	if cursor, err := base.cursor(context.Background(), tx); err != nil || cursor != expected {
		t.Fatal("human recovery advanced an unexpected checkpoint", cursor, err)
	}
	var count int
	var closed bool
	if err := tx.QueryRow(context.Background(), `SELECT count(*) FROM public.recovery_human_genesis_binding WHERE instance=$1`, base.instance).Scan(&count); err != nil || count != bindings {
		t.Fatal("human graph binding is not atomic with its checkpoint", count, err)
	}
	if err := tx.QueryRow(context.Background(), `SELECT blocked AND identity_verified_at IS NULL AND head IS NULL FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&closed); err != nil || !closed {
		t.Fatal("human graph application opened traffic", err)
	}
	if err := validateMembershipRecoveryGenerationGuard(context.Background(), tx); err != nil {
		t.Fatal("human recovery left the generation guard disabled", err)
	}
}

func TestRecoveryHumanRestoreAppliesEightThousandPrincipalsAndExactAuthorityAtomically(t *testing.T) {
	seed := func(p *projectionFixture) {
		ctx := context.Background()
		if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET require_mfa=true WHERE organization_id=$1;
 UPDATE public.app_config SET bootstrap_email='Synthetic-Owner@Example.Invalid',bootstrap_consumed=true WHERE singleton;
 UPDATE public.users SET pending_invitation_until=CASE subject WHEN 'synthetic-replay-1' THEN '1969-12-31 23:59:59.999999+00'::timestamptz WHEN 'synthetic-replay-2' THEN '1970-01-01 00:00:00+00'::timestamptz END;
 INSERT INTO public.sso_domains(organization_id,domain,challenge,verified_at,created_at)
 VALUES($1,'example.invalid',repeat('a',32),'1970-01-01 00:00:00+00','1969-12-31 23:59:59.999999+00')`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
			t.Fatal(err)
		}
		directory := directoryConfig{Name: "Synthetic directory", Vendor: "ad", ConnectionURL: "ldaps://directory.example.invalid", UsersDN: "dc=example,dc=invalid", UsernameAttribute: "uid", RDNAttribute: "uid", UUIDAttribute: "entryUUID", UserObjectClasses: "person", SearchScope: 2, AuthType: "none", UseTruststore: "always", Pagination: true}
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if err := saveDirectory(ctx, tx, p.org, "synthetic-restore-component", directory); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	p, store, base, target, cursor, record, graph := recoveryHumanRestoreFixture(t, 8000, seed)
	expected, err := encodeRecoveryHumanGraph(graph)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.memberships WHERE organization_id=$1 AND user_id IN(SELECT id FROM public.users WHERE subject LIKE 'synthetic-replay-%');
 DELETE FROM public.users WHERE subject LIKE 'synthetic-replay-%';
 UPDATE public.roles SET permissions='{}' WHERE organization_id=$1;
 UPDATE public.settings SET require_mfa=false WHERE organization_id=$1;
 UPDATE public.app_config SET bootstrap_email='old@example.invalid',bootstrap_consumed=false WHERE singleton;
 DELETE FROM public.ldap_directories WHERE organization_id=$1;
 DELETE FROM public.sso_domains WHERE organization_id=$1`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	if err := recoveryHumanRestoreApply(t, base, target, cursor, record); err != nil {
		t.Fatal("complete authenticated graph was not applied", err)
	}
	if after := recoveryHumanRestoreGraphBytes(t, store, base.boot); !bytes.Equal(after, expected) {
		t.Fatal("restoration did not preserve exact identities, permissions, generations, leases and policies")
	}
	digest, err := verifyRecoveryJournalRecord(base.publicKeys[record.SigningKey], record.SigningKey, base.instance, record.Sequence, cursor.Hash, record)
	if err != nil {
		t.Fatal(err)
	}
	recovered := recoveryJournalReplayCursor{Sequence: record.Sequence, Hash: digest}
	recoveryHumanRestoreState(t, base, recovered, 1)
	base.boot = strings.Repeat("6", 32)
	replay := &recoveryJournalReplay{source: store.client, target: target, instance: base.instance, signingKey: base.signingKey, publicKeys: base.publicKeys, decryptionKeys: base.erasureKeys}
	pass, err := replay.batch(ctx, 1)
	if err == nil || pass.Ready || pass.Applied != 0 || pass.Cursor != recovered {
		t.Fatal("reboot reapplied a grant or treated graph restoration as current identity", pass, err)
	}
	t.Logf("HUMAN-RESTORE-APPLIED principals=%d memberships=%d exact_graph=true blocked=true", len(graph.Principals), len(graph.Memberships))
}

func TestRecoveryHumanRestoreFinalCheckpointFailureRollsBackGraphBindingAndGenerationGuard(t *testing.T) {
	p, store, base, target, cursor, record, _ := recoveryHumanRestoreFixture(t, 0)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.users SET display_name='Older restored metadata'`); err != nil {
		t.Fatal(err)
	}
	before := recoveryHumanRestoreGraphBytes(t, store, base.boot)
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_checkpoint DROP CONSTRAINT recovery_journal_checkpoint_sequence_check;
 ALTER TABLE public.recovery_journal_checkpoint ADD CONSTRAINT recovery_journal_checkpoint_sequence_check CHECK(sequence<$1)`, pgx.QueryExecModeSimpleProtocol, record.Sequence); err != nil {
		t.Fatal(err)
	}
	if err := recoveryHumanRestoreApply(t, base, target, cursor, record); err == nil {
		t.Fatal("injected final checkpoint failure committed the human graph")
	}
	if after := recoveryHumanRestoreGraphBytes(t, store, base.boot); !bytes.Equal(after, before) {
		t.Fatal("failed checkpoint committed part of the human graph")
	}
	recoveryHumanRestoreState(t, base, cursor, 0)
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_checkpoint DROP CONSTRAINT recovery_journal_checkpoint_sequence_check;
 ALTER TABLE public.recovery_journal_checkpoint ADD CONSTRAINT recovery_journal_checkpoint_sequence_check CHECK(sequence>=0)`); err != nil {
		t.Fatal(err)
	}
	if err := recoveryHumanRestoreApply(t, base, target, cursor, record); err != nil {
		t.Fatal("exact commit could not resume after rollback", err)
	}
}

func TestRecoveryHumanRestoreRejectsMissingFragmentAndUnretiredScopeBeforeAnyGrant(t *testing.T) {
	for _, damage := range []string{"missing_fragment", "extra_principal", "extra_organization", "foreign_realm_membership"} {
		if damage == "extra_organization" && Edition != "commercial" {
			continue
		}
		t.Run(damage, func(t *testing.T) {
			var seed []func(*projectionFixture)
			if damage == "foreign_realm_membership" {
				seed = append(seed, func(p *projectionFixture) {
					if _, err := p.admin.Exec(context.Background(), `UPDATE public.users SET realm='synthetic-untrusted-realm' WHERE id=$1`, p.user); err != nil {
						t.Fatal(err)
					}
				})
			}
			p, store, base, target, cursor, record, _ := recoveryHumanRestoreFixture(t, 0, seed...)
			ctx := context.Background()
			switch damage {
			case "missing_fragment":
				tx := mustRecoveryCheckpointTransaction(t, base)
				defer rollbackReadmodelWork(tx)
				if _, err := tx.Exec(ctx, `ALTER TABLE public.recovery_human_replay_cache DISABLE TRIGGER recovery_human_replay_cache_no_rewrite`); err != nil {
					t.Fatal(err)
				}
				if tag, err := tx.Exec(ctx, `DELETE FROM public.recovery_human_replay_cache WHERE instance=$1 AND part=0`, base.instance); err != nil || tag.RowsAffected() != 1 {
					t.Fatal("fixture did not remove exactly one accepted fragment", err)
				}
				if _, err := tx.Exec(ctx, `ALTER TABLE public.recovery_human_replay_cache ENABLE ALWAYS TRIGGER recovery_human_replay_cache_no_rewrite`); err != nil {
					t.Fatal(err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			case "extra_principal":
				if _, err := p.admin.Exec(ctx, `INSERT INTO public.users(subject,email,display_name) VALUES('synthetic-retirement-required','retired@example.invalid','Historical principal')`); err != nil {
					t.Fatal(err)
				}
			case "extra_organization":
				tx, err := p.admin.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackReadmodelWork(tx)
				var child string
				if err := tx.QueryRow(ctx, `INSERT INTO public.organizations(name,parent_id) VALUES('Historical organization',$1) RETURNING id::text`, p.org).Scan(&child); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true); INSERT INTO public.settings(organization_id) VALUES($1)`, pgx.QueryExecModeSimpleProtocol, child); err != nil {
					t.Fatal(err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}
			before := recoveryHumanRestoreGraphBytes(t, store, base.boot)
			err := recoveryHumanRestoreApply(t, base, target, cursor, record)
			if err == nil {
				t.Fatal("incomplete proof or unresolved authority scope applied a grant")
			}
			if after := recoveryHumanRestoreGraphBytes(t, store, base.boot); !bytes.Equal(after, before) {
				t.Fatal("refused scope changed human metadata")
			}
			recoveryHumanRestoreState(t, base, cursor, 0)
		})
	}
}

type recoveryHumanRestoreBarrier struct {
	once    sync.Once
	reached chan uint32
	resume  chan struct{}
}

func (barrier *recoveryHumanRestoreBarrier) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if data.SQL == `ALTER TABLE public.memberships ENABLE ALWAYS TRIGGER membership_recovery_generation` {
		barrier.once.Do(func() {
			barrier.reached <- conn.PgConn().PID()
			select {
			case <-barrier.resume:
			case <-ctx.Done():
			}
		})
	}
	return ctx
}
func (*recoveryHumanRestoreBarrier) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func TestRecoveryHumanRestoreBackendDeathRestoresGuardAndBlocksConcurrentRuntimeWriter(t *testing.T) {
	p, store, base, target, cursor, record, _ := recoveryHumanRestoreFixture(t, 0)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.users SET display_name='Older pre-crash metadata'`); err != nil {
		t.Fatal(err)
	}
	before := recoveryHumanRestoreGraphBytes(t, store, base.boot)
	barrier := &recoveryHumanRestoreBarrier{reached: make(chan uint32, 1), resume: make(chan struct{})}
	config := p.admin.Config()
	config.ConnConfig.Tracer = barrier
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	base.pool = pool
	completed := make(chan error, 1)
	go func() {
		digest, _ := verifyRecoveryJournalRecord(base.publicKeys[record.SigningKey], record.SigningKey, base.instance, record.Sequence, cursor.Hash, record)
		fact, _ := openRecoveryJournalFact(base.erasureKeys[record.Envelope.KeyID], record.Envelope)
		completed <- target.applyRecovery(ctx, cursor, record, digest, fact)
	}()
	var pid uint32
	select {
	case pid = <-barrier.reached:
	case err := <-completed:
		t.Fatal("restore stopped before the guarded transaction barrier", err)
	case <-time.After(20 * time.Second):
		t.Fatal("restore barrier timed out")
	}
	var unblock sync.Once
	defer unblock.Do(func() { close(barrier.resume) })
	writer, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if err := boundStorageTransaction(ctx, writer); err != nil {
		rollbackReadmodelWork(writer)
		t.Fatal(err)
	}
	_, err = writer.Exec(ctx, `UPDATE public.memberships SET role=role WHERE organization_id=$1 AND user_id=$2`, p.org, p.user)
	rollbackReadmodelWork(writer)
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "55P03" {
		t.Fatal("runtime wrote while the generation guard was privately disabled", err)
	}
	var killed bool
	if err := p.admin.QueryRow(ctx, `SELECT pg_catalog.pg_terminate_backend($1,5000)`, pid).Scan(&killed); err != nil || !killed {
		t.Fatal("owned restore backend was not terminated", err)
	}
	unblock.Do(func() { close(barrier.resume) })
	select {
	case err := <-completed:
		if err == nil {
			t.Fatal("terminated restore claimed success")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("terminated restore did not stop")
	}
	base.pool = p.admin
	if after := recoveryHumanRestoreGraphBytes(t, store, base.boot); !bytes.Equal(after, before) {
		t.Fatal("backend death retained part of the new human graph")
	}
	recoveryHumanRestoreState(t, base, cursor, 0)
	if err := recoveryHumanRestoreApply(t, base, target, cursor, record); err != nil {
		t.Fatal("exact restore could not resume after backend death", err)
	}
	t.Log("HUMAN-RESTORE-FAULT backend_terminated=true writer_blocked=true guard_restored=true exact_retry=true")
}
