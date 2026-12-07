package app

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"strings"
	"sync"
	"testing"
	"time"
)

type bootAnchorAPI interface {
	initializeBootAnchor(context.Context, string) error
	applyCurrentFact(context.Context, recoveryJournalReplayCursor, recoveryJournalRecord, string, recoveryJournalFact) error
}

func requireBootAnchor(t *testing.T, target *recoveryJournalPostgresTarget) bootAnchorAPI {
	t.Helper()
	api, ok := any(target).(bootAnchorAPI)
	if !ok {
		t.Fatal("immutable boot anchor and independent current fact application are unavailable")
	}
	return api
}

type bootAnchorFixture struct {
	p       *projectionFixture
	store   *recoveryJournalIntentStore
	creator *recoveryJournalIntentCreator
	target  *recoveryJournalPostgresTarget
	api     bootAnchorAPI
	cursor  recoveryJournalReplayCursor
	next    int
}

func newBootAnchorFixture(t *testing.T, ready bool) *bootAnchorFixture {
	t.Helper()
	requireBootAnchor(t, &recoveryJournalPostgresTarget{})
	p, store, creator, fact := newRecoveryJournalProducerFixture(t)
	target := &recoveryJournalPostgresTarget{pool: p.admin, instance: store.instance, boot: strings.Repeat("5", 32), signingKey: store.client.signingKey, publicKeys: store.client.publicKeys, erasureKeys: store.decryptionKeys, applyFact: applyRecoveryJournalCredentialRevocation,
		// Synthetic identity boundary only; this fixture is not live Keycloak recovery.
		identity: func(context.Context) error { return nil }}
	bindBootCurrentSource(target, store.client)
	cursor, err := target.beginRecovery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f := &bootAnchorFixture{p, store, creator, target, requireBootAnchor(t, target), cursor, 1000000}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE IF EXISTS public.recovery_journal_boot_anchors; DROP FUNCTION IF EXISTS public.refuse_recovery_journal_boot_anchor_change(); DROP FUNCTION IF EXISTS public.recovery_journal_boot_proof(text,text)`); err != nil {
			t.Error(err)
		}
	})
	for range 2 {
		if err = f.api.initializeBootAnchor(context.Background(), p.a.config.RuntimeRole); err != nil {
			t.Fatal("boot anchor schema did not initialize or resume", err)
		}
	}
	record, digest := f.accepted(t, "revoke_identity", fact)
	if err = target.applyRecovery(context.Background(), f.cursor, record, digest, fact); err != nil {
		t.Fatal(err)
	}
	f.cursor = recoveryJournalReplayCursor{Sequence: record.Sequence, Hash: digest}
	if ready {
		f.release(t)
	}
	return f
}
func (f *bootAnchorFixture) accepted(t *testing.T, kind string, fact recoveryJournalFact) (recoveryJournalRecord, string) {
	t.Helper()
	f.next++
	id := fmt.Sprintf("b007%028x", f.next)
	tx := recoveryJournalProducerTx(t, f.p)
	if _, err := f.creator.stage(context.Background(), tx, f.p.org, id, kind, fact); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	delivery, err := f.store.send(context.Background(), id)
	if err != nil || !delivery.Saved {
		t.Fatal("independent journal did not accept fixture fact", err)
	}
	digest, err := verifyRecoveryJournalRecord(f.target.publicKeys[delivery.Record.SigningKey], delivery.Record.SigningKey, f.target.instance, f.cursor.Sequence+1, f.cursor.Hash, delivery.Record)
	if err != nil {
		t.Fatal(err)
	}
	return delivery.Record, digest
}
func (f *bootAnchorFixture) proof() recoveryBootProof {
	return recoveryBootProof{Instance: f.target.instance, Boot: f.target.boot, Signing: f.target.signingKey, PublicHex: hex.EncodeToString(f.target.publicKeys[f.target.signingKey])}
}
func (f *bootAnchorFixture) open(t *testing.T, proof recoveryBootProof, want bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pool, err := OpenRuntimeDatabase(ctx, Config{Role: RoleAPI, RuntimeRole: f.p.a.config.RuntimeRole, DatabaseURL: f.p.a.config.DatabaseURL, recoveryBoot: &proof})
	if pool != nil {
		pool.Close()
	}
	if want {
		if err != nil || pool == nil {
			t.Fatal("current fact invalidated its immutable boot admission", err)
		}
	} else if pool != nil || !errors.Is(err, errRecoveryBootProof) {
		t.Fatal("unready or foreign boot admitted a serving pool", err)
	}
}
func (f *bootAnchorFixture) readyHead(t *testing.T) recoveryJournalHead {
	t.Helper()
	if err := f.target.reconcileCurrentIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	head, err := f.store.client.head(context.Background(), f.cursor.Sequence, f.cursor.Hash)
	if err != nil {
		t.Fatal(err)
	}
	return head
}
func (f *bootAnchorFixture) release(t *testing.T) {
	t.Helper()
	head := f.readyHead(t)
	if err := f.target.finishRecovery(context.Background(), f.cursor, head); err != nil {
		t.Fatal("verified release did not capture its exact immutable boot anchor", err)
	}
}
func (f *bootAnchorFixture) snapshot(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	tx, err := f.target.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, f.p.org); err != nil {
		t.Fatal(err)
	}
	var state string
	err = tx.QueryRow(ctx, `SELECT jsonb_build_array(c.sequence,encode(c.record_hash,'hex'),c.boot,c.blocked,encode(c.head,'hex'),c.identity_verified_at,c.updated_at,
 (SELECT array_agg(jsonb_build_array(boot,sequence,encode(record_hash,'hex'),encode(head,'hex'),identity_verified_at,released_at) ORDER BY boot) FROM public.recovery_journal_boot_anchors WHERE instance=c.instance),
 (SELECT retained_after FROM public.conversation_read_floors WHERE organization_id=$2))::text FROM public.recovery_journal_checkpoint c WHERE singleton AND instance=$1`, f.target.instance, f.p.org).Scan(&state)
	if err != nil {
		t.Fatal(err)
	}
	return state
}
func (f *bootAnchorFixture) floor(t *testing.T) int64 {
	t.Helper()
	tx, err := tenantTx(context.Background(), f.p.admin, f.p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var micros int64
	if err = tx.QueryRow(context.Background(), `SELECT (extract(epoch FROM retained_after)*1000000)::bigint FROM public.conversation_read_floors WHERE organization_id=$1`, f.p.org).Scan(&micros); err != nil {
		t.Fatal(err)
	}
	return micros
}

const bootAnchorContractFixtureSQL = `CREATE TEMP TABLE recovery_journal_boot_anchors (
 instance text NOT NULL CHECK(instance ~ '^[0-9a-f]{32}$'),
 boot text NOT NULL CHECK(boot ~ '^[0-9a-f]{32}$') CHECK(boot<>repeat('0',32)),
 sequence bigint NOT NULL CHECK(sequence>=0),
 record_hash bytea NOT NULL CHECK(octet_length(record_hash)=32),
 head bytea NOT NULL CHECK(octet_length(head) BETWEEN 2 AND 4096),
 identity_verified_at timestamptz NOT NULL CHECK(isfinite(identity_verified_at)),
 released_at timestamptz NOT NULL CHECK(isfinite(released_at)),
 PRIMARY KEY(instance,boot),
 CHECK((sequence=0)=(record_hash=decode(repeat('0',64),'hex'))),
 CHECK(identity_verified_at<=released_at AND identity_verified_at>=released_at-interval '5 seconds'),
 CHECK(((convert_from(head,'UTF8')::jsonb)->>'instance') IS NOT DISTINCT FROM instance),
 CHECK((((convert_from(head,'UTF8')::jsonb)->>'sequence')::bigint) IS NOT DISTINCT FROM sequence),
 CHECK(((convert_from(head,'UTF8')::jsonb)->>'hash') IS NOT DISTINCT FROM encode(record_hash,'hex')),
 CHECK((released_at>=to_timestamp(((convert_from(head,'UTF8')::jsonb)->>'issued')::double precision)
 AND released_at<to_timestamp(((convert_from(head,'UTF8')::jsonb)->>'expires')::double precision)) IS TRUE),
 CHECK(((((convert_from(head,'UTF8')::jsonb)->>'v')::integer)=1) IS TRUE)
) ON COMMIT DROP;`
const bootAnchorLegacyProofBody = `
BEGIN
 IF pg_is_in_recovery() OR current_setting('transaction_read_only')::boolean
 OR expected_instance !~ '^[0-9a-f]{32}$' OR expected_boot !~ '^[0-9a-f]{32}$'
 OR expected_instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'')
 OR expected_boot=repeat('0',32) THEN RETURN; END IF;
 RETURN QUERY SELECT c.sequence,c.record_hash,c.head,c.updated_at
 FROM public.recovery_journal_checkpoint c
 WHERE c.singleton AND c.instance=expected_instance AND c.boot=expected_boot AND NOT c.blocked
 AND c.identity_verified_at IS NOT NULL AND c.identity_verified_at<=c.updated_at
 AND c.identity_verified_at>=c.updated_at-interval '5 seconds'
 AND octet_length(c.head) BETWEEN 2 AND 4096 AND octet_length(c.record_hash)=32;
END;
`

func TestRecoveryBootAnchorSchemaContractExpressionsFixture(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp; `+bootAnchorContractFixtureSQL); err != nil {
		t.Fatal(err)
	}
	var checks []string
	if err = tx.QueryRow(ctx, `SELECT array_agg(pg_get_expr(conbin,conrelid) ORDER BY pg_get_expr(conbin,conrelid)) FROM pg_constraint WHERE conrelid='pg_temp.recovery_journal_boot_anchors'::regclass AND contype='c'`).Scan(&checks); err != nil {
		t.Fatal(err)
	}
	if len(checks) != 15 {
		t.Fatal("boot anchor contract is incomplete", len(checks))
	}
	raw, err := json.Marshal(checks)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("BOOT-ANCHOR-CHECKS " + string(raw))
}

func TestRecoveryBootAnchorSeparatesBootProofFromCurrentFactsAndFreshReboot(t *testing.T) {
	f := newBootAnchorFixture(t, true)
	ctx := context.Background()
	proof := f.proof()
	f.open(t, proof, true)
	var expires int64
	if err := f.p.admin.QueryRow(ctx, `SELECT ((convert_from(head,'UTF8')::jsonb)->>'expires')::bigint FROM public.recovery_journal_boot_anchors WHERE instance=$1 AND boot=$2`, f.target.instance, f.target.boot).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	if delay := time.Until(time.Unix(expires, 0).Add(50 * time.Millisecond)); delay > 0 {
		time.Sleep(delay)
	}
	fact := recoveryJournalFact{Version: 1, Organization: f.p.org, TargetType: "business", FloorMicros: time.Now().Add(-time.Hour).UnixMicro()}
	record, digest := f.accepted(t, "retention_floor", fact)
	previous := f.cursor
	if err := f.api.applyCurrentFact(ctx, previous, record, digest, fact); err != nil {
		t.Fatal("current fact could not advance independently of the released boot", err)
	}
	f.cursor = recoveryJournalReplayCursor{Sequence: record.Sequence, Hash: digest}
	if got := f.floor(t); got != fact.FloorMicros {
		t.Fatal("current cursor advanced without applying the actual retention floor", got)
	}
	f.open(t, proof, true)
	state := f.snapshot(t)
	if err := f.api.applyCurrentFact(ctx, previous, record, digest, fact); err != nil {
		t.Fatal("exact current receipt could not be retried", err)
	}
	if f.snapshot(t) != state {
		t.Fatal("current receipt retry rewrote its cursor or boot anchor")
	}
	f.open(t, proof, true)
	if err := f.api.initializeBootAnchor(ctx, f.p.a.config.RuntimeRole); err != nil {
		t.Fatal("already released boot anchor could not resume", err)
	}
	if f.snapshot(t) != state {
		t.Fatal("resume replaced the released boot reference")
	}
	restored := *f.target
	restored.boot = strings.Repeat("7", 32)
	cursor, err := restored.beginRecovery(ctx)
	if err != nil || cursor != f.cursor {
		t.Fatal("fresh boot rewound the actual current fact cursor", cursor, err)
	}
	f.target = &restored
	f.api = requireBootAnchor(t, &restored)
	f.open(t, proof, false)
	if err = f.api.initializeBootAnchor(ctx, f.p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	f.release(t)
	f.open(t, f.proof(), true)
	f.open(t, proof, false)
	state = f.snapshot(t)
	if _, err = restored.beginRecovery(ctx); err == nil {
		t.Fatal("a released boot incarnation was reused instead of requiring a fresh external boot")
	}
	if f.snapshot(t) != state {
		t.Fatal("reused boot invalidated a still valid release")
	}
	var anchors int
	if err = f.p.admin.QueryRow(ctx, `SELECT count(*) FROM public.recovery_journal_boot_anchors`).Scan(&anchors); err != nil || anchors != 2 {
		t.Fatal("fresh boot overwrote its preceding immutable reference", anchors, err)
	}
}

type bootAnchorReleaseBarrier struct {
	reached chan uint32
	resume  chan struct{}
}

func (b *bootAnchorReleaseBarrier) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(strings.TrimSpace(data.SQL), "INSERT INTO public.recovery_journal_boot_anchors") {
		b.reached <- conn.PgConn().PID()
		select {
		case <-b.resume:
		case <-ctx.Done():
		}
	}
	return ctx
}
func (*bootAnchorReleaseBarrier) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestRecoveryBootAnchorLateFailureRollsBackReleaseAndHumanCredentials(t *testing.T) {
	for _, mode := range []string{"expired-head", "backend-death"} {
		t.Run(mode, func(t *testing.T) {
			f := newBootAnchorFixture(t, false)
			ctx := context.Background()
			var before int
			if err := f.p.admin.QueryRow(ctx, `SELECT count(*) FROM public.sessions`).Scan(&before); err != nil || before == 0 {
				t.Fatal("fixture has no restored human credentials", before, err)
			}
			head := f.readyHead(t)
			barrier := &bootAnchorReleaseBarrier{make(chan uint32, 1), make(chan struct{})}
			cfg := f.p.admin.Config()
			cfg.ConnConfig.Tracer = barrier
			pool, err := pgxpool.NewWithConfig(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			f.target.pool = pool
			done := make(chan error, 1)
			go func() { done <- f.target.finishRecovery(ctx, f.cursor, head) }()
			var pid uint32
			select {
			case pid = <-barrier.reached:
			case err = <-done:
				t.Fatal("release stopped before its final anchor write", err)
			case <-time.After(10 * time.Second):
				t.Fatal("boot anchor release barrier timed out")
			}
			var unblock sync.Once
			defer unblock.Do(func() { close(barrier.resume) })
			f.open(t, f.proof(), false)
			if mode == "backend-death" {
				var killed bool
				if err = f.p.admin.QueryRow(ctx, `SELECT pg_terminate_backend($1,5000)`, pid).Scan(&killed); err != nil || !killed {
					t.Fatal(err)
				}
			} else {
				delay := time.Until(time.Unix(head.Expires, 0).Add(150 * time.Millisecond))
				if delay > 0 {
					time.Sleep(delay)
				}
			}
			unblock.Do(func() { close(barrier.resume) })
			select {
			case err = <-done:
				if err == nil {
					t.Fatal("failed release acknowledged its anchor")
				}
				if mode == "expired-head" {
					var expired *pgconn.PgError
					if !errors.As(err, &expired) || expired.Code != "23514" {
						t.Fatal("expired signed head did not reach the final SQL freshness check", err)
					}
				}
			case <-time.After(10 * time.Second):
				t.Fatal("failed anchor release did not stop")
			}
			f.target.pool = f.p.admin
			var after, anchors int
			if err = f.p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.sessions),(SELECT count(*) FROM public.recovery_journal_boot_anchors)`).Scan(&after, &anchors); err != nil || after != before || anchors != 0 {
				t.Fatal("failed final anchor committed release, credential invalidation or a partial reference", after, anchors, err)
			}
			tx, err := f.target.begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var blocked bool
			err = tx.QueryRow(ctx, `SELECT blocked AND head IS NULL FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&blocked)
			rollbackReadmodelWork(tx)
			if err != nil || !blocked {
				t.Fatal("failed anchor opened the restored boot", err)
			}
			f.release(t)
			f.open(t, f.proof(), true)
		})
	}
}

func TestRecoveryBootAnchorCurrentFactsRejectForgedStaleAndUnsupportedContexts(t *testing.T) {
	for _, damage := range []string{"signature", "supplied-fact", "stale-cursor", "old-boot", "blocked", "unsupported-kind"} {
		t.Run(damage, func(t *testing.T) {
			f := newBootAnchorFixture(t, true)
			ctx := context.Background()
			fact := recoveryJournalFact{Version: 1, Organization: f.p.org, TargetType: "business", FloorMicros: time.Now().Add(-time.Hour).UnixMicro()}
			kind := "retention_floor"
			if damage == "unsupported-kind" {
				kind = "revoke_identity"
				fact = recoveryJournalFact{Version: 1, Organization: f.p.org, TargetType: "device", Target: f.p.device}
			}
			record, digest := f.accepted(t, kind, fact)
			expected := f.cursor
			boot := f.target.boot
			if damage == "signature" {
				record.Signature = bytes.Clone(record.Signature)
				record.Signature[0] ^= 1
			}
			if damage == "supplied-fact" {
				fact.FloorMicros--
			}
			if damage == "stale-cursor" {
				expected = recoveryJournalReplayCursor{Sequence: 0, Hash: recoveryJournalRootHash}
			}
			if damage == "blocked" {
				tx, err := f.target.begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_, err = tx.Exec(ctx, `UPDATE public.recovery_journal_checkpoint SET blocked=true,identity_verified_at=NULL,head=NULL WHERE singleton`)
				if err != nil {
					rollbackReadmodelWork(tx)
					t.Fatal(err)
				}
				if err = tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}
			before := f.snapshot(t)
			if damage == "old-boot" {
				f.target.boot = strings.Repeat("9", 32)
			}
			err := f.api.applyCurrentFact(ctx, expected, record, digest, fact)
			f.target.boot = boot
			if err == nil {
				t.Fatal("invalid current authority context applied a signed fact", damage)
			}
			if f.snapshot(t) != before {
				t.Fatal("refused current fact changed its floor, cursor or immutable boot")
			}
		})
	}
}

func TestRecoveryBootAnchorKnownProofUpgradeAndMetadataDriftAreNeverRepaired(t *testing.T) {
	f := newBootAnchorFixture(t, false)
	ctx := context.Background()
	var oid uint32
	var acl string
	if err := f.p.admin.QueryRow(ctx, `SELECT oid,proacl::text FROM pg_proc WHERE oid='public.recovery_journal_boot_proof(text,text)'::regprocedure`).Scan(&oid, &acl); err != nil {
		t.Fatal(err)
	}
	if _, err := f.p.admin.Exec(ctx, `CREATE OR REPLACE FUNCTION public.recovery_journal_boot_proof(expected_instance text,expected_boot text) RETURNS TABLE(sequence bigint,record_hash bytea,head bytea,released_at timestamptz) LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,pg_temp AS $old$`+bootAnchorLegacyProofBody+`$old$`); err != nil {
		t.Fatal(err)
	}
	if err := f.api.initializeBootAnchor(ctx, f.p.a.config.RuntimeRole); err != nil {
		t.Fatal("exact known proof contract could not upgrade", err)
	}
	var same bool
	if err := f.p.admin.QueryRow(ctx, `SELECT oid=$1 AND proacl::text=$2 FROM pg_proc WHERE oid='public.recovery_journal_boot_proof(text,text)'::regprocedure`, oid, acl).Scan(&same); err != nil || !same {
		t.Fatal("proof upgrade replaced identity or grants", err)
	}
	for _, sql := range []string{`SELECT * FROM public.recovery_journal_boot_anchors`, `UPDATE public.recovery_journal_boot_anchors SET sequence=sequence+1`, `TRUNCATE public.recovery_journal_boot_anchors`} {
		if _, err := f.p.a.db.Exec(ctx, sql); err == nil {
			t.Fatal("runtime reached private boot references")
		}
	}
	if _, err := f.p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_boot_anchors DISABLE TRIGGER recovery_boot_anchor_no_rewrite`); err != nil {
		t.Fatal(err)
	}
	if err := f.api.initializeBootAnchor(ctx, f.p.a.config.RuntimeRole); err == nil {
		t.Fatal("unknown anchor contract was admitted or repaired")
	}
	var enabled string
	if err := f.p.admin.QueryRow(ctx, `SELECT tgenabled::text FROM pg_trigger WHERE tgrelid='public.recovery_journal_boot_anchors'::regclass AND tgname='recovery_boot_anchor_no_rewrite'`).Scan(&enabled); err != nil || enabled != "D" {
		t.Fatal("disabled anchor guard was silently changed", enabled, err)
	}
}

func TestRecoveryBootAnchorPartialInstallationNeverUsesLegacyServing(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	for _, item := range []struct{ kind, name string }{{"table", "recovery_journal_boot_anchors"}, {"function", "refuse_recovery_journal_boot_anchor_change"}} {
		t.Run(item.kind, func(t *testing.T) {
			qualified := pgx.Identifier{"public", item.name}.Sanitize()
			create := "CREATE TABLE " + qualified + "(marker boolean)"
			drop := "DROP TABLE " + qualified
			if item.kind == "function" {
				create = "CREATE FUNCTION " + qualified + "(integer) RETURNS boolean LANGUAGE sql AS 'SELECT true'"
				drop = "DROP FUNCTION " + qualified + "(integer)"
			}
			if _, err := p.admin.Exec(ctx, create); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := p.admin.Exec(ctx, drop); err != nil {
					t.Error(err)
				}
			}()
			pool, err := OpenRuntimeDatabase(ctx, Config{Role: RoleAPI, RuntimeRole: p.a.config.RuntimeRole, DatabaseURL: p.a.config.DatabaseURL})
			if pool != nil {
				pool.Close()
			}
			if pool != nil || !errors.Is(err, errRecoveryBootProof) {
				t.Error("partial boot anchor installation enabled legacy serving", err)
			}
		})
	}
}
