package app

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const snapshotFixtureHost = "synthetic-platform-snapshot.example.invalid"

func newPresenceSnapshotFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool, time.Time) {
	t.Helper()
	p, pool := newPrivateReadmodelAccountsFixture(t)
	ctx := context.Background()
	for _, query := range []string{
		`UPDATE settings SET retention_days=30 WHERE organization_id=$1`,
		`INSERT INTO privacy_settings(organization_id,configuration) VALUES($1,'{"identity_link_days":90}') ON CONFLICT(organization_id) DO UPDATE SET configuration=privacy_settings.configuration||excluded.configuration`,
	} {
		if _, err := p.admin.Exec(ctx, query, p.org); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedPresenceReadmodel(t, p, at.Add(time.Minute), 1, snapshotFixtureHost, "observed", "presence")
	seedPresenceReadmodel(t, p, at.Add(2*time.Minute), 2, snapshotFixtureHost, "blocked", "presence")
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET user_key='synthetic-snapshot-key' WHERE organization_id=$1 AND provider=$2`, p.org, snapshotFixtureHost); err != nil {
		t.Fatal(err)
	}
	if _, err := presenceBackfillBatch(ctx, pool, p.org, at.Truncate(24*time.Hour), 500); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || pass.Published != 1 {
		t.Fatal(pass, err)
	}
	return p, pool, at
}

func publishFixtureSnapshot(t *testing.T, p *projectionFixture) {
	t.Helper()
	var ready bool
	if err := p.admin.QueryRow(context.Background(), `SELECT public.rebuild_presence_platform_snapshot($1,90)`, p.org).Scan(&ready); err != nil || !ready {
		t.Fatal("fixture snapshot could not publish", ready, err)
	}
}

func TestReadmodelWorkerSnapshotRemainsPrivateAndCurrentReadsKeepExactFallback(t *testing.T) {
	p, pool, at := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	read := func(identity string, wantVisits, wantAccounts int, cached bool) {
		t.Helper()
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.identity_retained_after',$1,true)`, identity); err != nil {
			t.Fatal(err)
		}
		var before, after int64
		stat := `SELECT coalesce(sum(seq_scan+idx_scan),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'shadow_events%' OR relname LIKE 'readmodel_presence_account_%'`
		if err = tx.QueryRow(ctx, stat).Scan(&before); err != nil {
			t.Fatal(err)
		}
		var visits, accounts int
		if err = tx.QueryRow(ctx, `SELECT visits,accounts FROM public.read_current_presence_platforms($1,90,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, snapshotFixtureHost).Scan(&visits, &accounts); err != nil || visits != wantVisits || accounts != wantAccounts {
			t.Fatal("current platform result changed", visits, accounts, err)
		}
		if err = tx.QueryRow(ctx, stat).Scan(&after); err != nil || (cached && after != before) {
			t.Fatal("snapshot hit read source facts or private account sets", before, after, err)
		}
	}
	read("-infinity", 2, 1, false)
	publishFixtureSnapshot(t, p)
	read("-infinity", 2, 1, true)
	read("infinity", 2, 0, true)
	read(at.Add(3*time.Minute).Format(time.RFC3339Nano), 2, 0, false)
	// Fresh inserts may wait for the bounded current snapshot; the exact window
	// function must still see them immediately, even while that cache is valid.
	seedPresenceReadmodel(t, p, at.Add(3*time.Minute), 3, snapshotFixtureHost, "observed", "presence")
	read("-infinity", 2, 1, true)
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = setIdentityRetentionContext(ctx, tx, 90, time.Now()); err != nil {
		t.Fatal(err)
	}
	var exact int
	if err = tx.QueryRow(ctx, `SELECT visits FROM public.read_presence_platforms($1,$2,$3,90,0,ARRAY[]::text[]) WHERE provider=$4`, p.org, at, at.Add(time.Hour), snapshotFixtureHost).Scan(&exact); err != nil || exact != 3 {
		t.Fatal("historical reader used a stale current snapshot", exact, err)
	}
	_ = tx.Rollback(ctx)
	if _, err = p.admin.Exec(ctx, `UPDATE readmodel_presence_snapshots SET valid_until=clock_timestamp()-interval '1 millisecond' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	read("-infinity", 3, 1, false)
	for _, login := range []*pgxpool.Pool{p.a.db, pool} {
		for _, query := range []string{`SELECT payload FROM public.readmodel_presence_snapshots`, `SELECT expirations FROM public.readmodel_presence_snapshots`, `UPDATE public.readmodel_presence_snapshots SET payload='[]' WHERE false`, `SELECT public.invalidate_presence_snapshot($1)`} {
			var args []any
			if query == `SELECT public.rebuild_presence_platform_snapshot($1,90)` || query == `SELECT public.invalidate_presence_snapshot($1)` {
				args = []any{p.org}
			}
			if _, err = login.Exec(ctx, query, args...); err == nil {
				t.Fatal("runtime principal escaped private snapshot authority", query)
			}
		}
	}
	if _, err = p.a.db.Exec(ctx, `SELECT public.rebuild_presence_platform_snapshot($1,90)`, p.org); err == nil {
		t.Fatal("API principal acquired snapshot publication authority")
	}
}

func TestReadmodelWorkerSnapshotErasureClearsPayloadAtomically(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	publishFixtureSnapshot(t, p)
	state := func(want bool) {
		t.Helper()
		var ready bool
		if err := p.admin.QueryRow(ctx, `SELECT valid_until>clock_timestamp() AND payload<>'[]'::jsonb FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&ready); err != nil || ready != want {
			t.Fatal("private payload invalidation changed", ready, want, err)
		}
	}
	state(true)
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE shadow_events SET user_key='' WHERE organization_id=$1 AND provider=$2`, p.org, snapshotFixtureHost); err != nil {
		t.Fatal(err)
	}
	var cleared bool
	if err = tx.QueryRow(ctx, `SELECT payload='[]'::jsonb AND valid_until='-infinity'::timestamptz FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&cleared); err != nil || !cleared {
		t.Fatal("identity removal retained a cached account count", cleared, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	state(true)
	if _, err = p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND provider=$2`, p.org, snapshotFixtureHost); err != nil {
		t.Fatal(err)
	}
	state(false)
	var payloadEmpty bool
	if err = p.admin.QueryRow(ctx, `SELECT payload='[]'::jsonb AND expirations='{}'::jsonb FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&payloadEmpty); err != nil || !payloadEmpty {
		t.Fatal("source erasure did not physically clear the aggregate payload", payloadEmpty, err)
	}
}

func TestReadmodelWorkerSnapshotInvalidationPinsAnInitiallyEmptyHeader(t *testing.T) {
	p, _, at := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	publisher, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close(context.Background())
	deleter, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	var deletionFinished chan struct{}
	var tx pgx.Tx
	defer func() {
		cancel()
		if tx != nil {
			rollbackReadmodelWork(tx)
		}
		if deletionFinished != nil {
			select {
			case <-deletionFinished:
			case <-time.After(2 * time.Second):
				t.Error("canceled fixture erasure did not stop")
				return
			}
		}
		_ = deleter.Close(context.Background())
	}()
	if _, err = deleter.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	tx, err = publisher.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	var ready bool
	if err = tx.QueryRow(ctx, `SELECT public.rebuild_presence_platform_snapshot($1,90)`, p.org).Scan(&ready); err != nil || !ready {
		t.Fatal("uncommitted fixture publication failed", ready, err)
	}
	var purged int
	if err = p.admin.QueryRow(ctx, `SELECT public.purge_presence_snapshot($1)`, p.org).Scan(&purged); err != nil || purged != 0 {
		t.Fatal("snapshot cleanup waited for or deleted an active publisher", purged, err)
	}
	// Other transactions still see the initially invalid/empty header. Merely
	// UPDATE ... WHERE valid_until is positive would skip its uncommitted writer.
	type outcome struct {
		rows int64
		err  error
	}
	finished := make(chan outcome, 1)
	deletionFinished = make(chan struct{})
	deletePID := int64(deleter.PgConn().PID())
	go func() {
		defer close(deletionFinished)
		tag, deleteErr := deleter.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id='d6000000-0000-4000-8000-000000000001' AND occurred_at=$3`, p.org, p.device, at.Add(time.Minute))
		finished <- outcome{tag.RowsAffected(), deleteErr}
	}()
	waited := false
	var result *outcome
	for !waited && result == nil {
		select {
		case value := <-finished:
			result = &value
		case <-ctx.Done():
			t.Fatal("source erasure did not reach its header fence", ctx.Err())
		default:
			if err = p.admin.QueryRow(ctx, `SELECT coalesce(wait_event_type='Lock',false) FROM pg_stat_activity WHERE pid=$1`, deletePID).Scan(&waited); err != nil {
				t.Fatal(err)
			}
			if !waited {
				time.Sleep(5 * time.Millisecond)
			}
		}
	}
	if !waited {
		t.Error("source erasure bypassed an already-invalid header's publisher")
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if result == nil {
		select {
		case value := <-finished:
			result = &value
		case <-ctx.Done():
			t.Fatal("source erasure did not resume after publication", ctx.Err())
		}
	}
	if result.err != nil || result.rows != 1 {
		t.Fatal("source erasure failed", result.rows, result.err)
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	if err = setIdentityRetentionContext(ctx, read, 90, time.Now()); err != nil {
		t.Fatal(err)
	}
	var visits int
	if err = read.QueryRow(ctx, `SELECT visits FROM public.read_current_presence_platforms($1,90,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, snapshotFixtureHost).Scan(&visits); err != nil || visits != 1 {
		t.Fatal("publication resurrected a deleted fact in a post-erasure aggregate", visits, err)
	}
}

func TestReadmodelWorkerSnapshotRequiresPersistentHeadersAndRestoresOrganizationScope(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	var other, scope string
	if err := p.admin.QueryRow(ctx, `INSERT INTO organizations(name,parent_id) VALUES('Synthetic snapshot scope',$1) RETURNING id`, p.org).Scan(&other); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT current_setting('milvago.organization_id')`).Scan(&scope); err != nil || scope != p.org {
		t.Fatal("organization seeding leaked its child tenant scope", scope, err)
	}
	tx, err := tenantTx(ctx, p.admin, other)
	if err != nil {
		t.Fatal(err)
	}
	var headers int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM readmodel_presence_snapshots WHERE organization_id=$1`, other).Scan(&headers); err != nil || headers != 1 {
		t.Fatal("new organization did not atomically receive its persistent header", headers, err)
	}
	_ = tx.Rollback(ctx)
	if _, err = p.admin.Exec(ctx, `DELETE FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT public.rebuild_presence_platform_snapshot($1,90)`, p.org).Scan(new(bool)); err == nil {
		t.Fatal("publisher lazily recreated a missing erasure fence")
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&headers); err != nil || headers != 0 {
		t.Fatal("failed publisher recreated a header", headers, err)
	}
}

func TestReadmodelWorkerSnapshotCleanupClearsExpiredDataWithoutDeletingItsFence(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	publishFixtureSnapshot(t, p)
	if _, err := p.admin.Exec(ctx, `UPDATE readmodel_presence_snapshots SET valid_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{1, 0} {
		var changed int
		if err := p.admin.QueryRow(ctx, `SELECT public.purge_presence_snapshot($1)`, p.org).Scan(&changed); err != nil || changed != want {
			t.Fatal("expired snapshot cleanup was not bounded and idempotent", changed, want, err)
		}
	}
	var cleared bool
	if err := p.admin.QueryRow(ctx, `SELECT payload='[]'::jsonb AND expirations='{}'::jsonb AND source_snapshot IS NULL AND valid_until='-infinity'::timestamptz FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&cleared); err != nil || !cleared {
		t.Fatal("expired aggregate data survived cleanup or its fence disappeared", cleared, err)
	}
	publishFixtureSnapshot(t, p)
}

func TestReadmodelWorkerSnapshotAdjustsExpiryWithoutSubtractingLateCommits(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	day := time.Now().UTC().Add(-30 * 24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, day)
	late, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close(context.Background())
	tx, err := late.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true);`, p.org); err != nil {
		t.Fatal(err)
	}
	var topID string
	if err = tx.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&topID); err != nil {
		t.Fatal(err)
	}
	// Both facts expire together after publication. The uncommitted one is
	// absent from its source snapshot, including when admitted in a savepoint.
	expires := time.Now().UTC().Add(1500 * time.Millisecond)
	at := expires.Add(-30 * 24 * time.Hour)
	seedPresenceReadmodel(t, p, at, 3, snapshotFixtureHost, "blocked", "presence")
	if _, err = tx.Exec(ctx, `SAVEPOINT synthetic_late_receipt`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 VALUES($1,$2,'d6000000-0000-4000-8000-000000000004',$3,'navigation',$4,'browser','chrome','blocked',1,0,'unknown','presence')`, p.org, p.device, at, snapshotFixtureHost); err != nil {
		t.Fatal(err)
	}
	var receiptTop bool
	if err = tx.QueryRow(ctx, `SELECT admitted_xid=$2::xid8 FROM event_registry WHERE organization_id=$1 AND event_id='d6000000-0000-4000-8000-000000000004'`, p.org, topID).Scan(&receiptTop); err != nil || !receiptTop {
		t.Fatal("receipt stored a subtransaction ID instead of its top-level ID", receiptTop, err)
	}
	publishFixtureSnapshot(t, p)
	var fenced bool
	if err = p.admin.QueryRow(ctx, `SELECT xmin::text::numeric>=mod(pg_snapshot_xmax(source_snapshot)::text::numeric,4294967296)
 AND (payload->0->>'visits')::int=3 FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&fenced); err != nil || !fenced {
		t.Fatal("publication lacks its post-snapshot WAL subtransaction fence or included an open transaction", fenced, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var lateVisible bool
	if err = p.admin.QueryRow(ctx, `SELECT pg_visible_in_snapshot($2::xid8,source_snapshot) FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org, topID).Scan(&lateVisible); err != nil || lateVisible {
		t.Fatal("late commit became visible in an older publication snapshot", lateVisible, err)
	}
	if remaining := time.Until(expires.Add(10 * time.Millisecond)); remaining > 0 {
		time.Sleep(remaining)
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	if err = setIdentityRetentionContext(ctx, read, 90, time.Now()); err != nil {
		t.Fatal(err)
	}
	var visits, blocked, devices, accounts int
	if err = read.QueryRow(ctx, `SELECT visits,blocked,devices,accounts FROM public.read_current_presence_platforms($1,90,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, snapshotFixtureHost).Scan(&visits, &blocked, &devices, &accounts); err != nil || visits != 2 || blocked != 1 || devices != 1 || accounts != 1 {
		t.Fatal("rolling expiry subtracted a late commit or retained an expired fact", visits, blocked, devices, accounts, err)
	}
	var stillCurrent bool
	if err = p.admin.QueryRow(ctx, `SELECT valid_until>clock_timestamp() AND fact_valid_until<clock_timestamp() FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&stillCurrent); err != nil || !stillCurrent {
		t.Fatal("expiry assertion accidentally exercised exact fallback", stillCurrent, err)
	}
}

func TestReadmodelWorkerSnapshotVisibilityPreservesFullTransactionEpochs(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	var correct bool
	err := p.admin.QueryRow(context.Background(), `SELECT pg_visible_in_snapshot('4294967300'::xid8,'4294967297:4294967310:4294967301'::pg_snapshot)
 AND NOT pg_visible_in_snapshot('4294967301'::xid8,'4294967297:4294967310:4294967301'::pg_snapshot)
 AND NOT pg_visible_in_snapshot('4294967311'::xid8,'4294967297:4294967310:4294967301'::pg_snapshot)
 AND pg_visible_in_snapshot('3'::xid8,'4294967297:4294967310:4294967301'::pg_snapshot)`).Scan(&correct)
	if err != nil || !correct {
		t.Fatal("receipt visibility lost its 64-bit transaction epoch or committed migration sentinel", correct, err)
	}
}

func TestReadmodelWorkerSnapshotReceiptUpgradeDoesNotRewriteCommittedHistory(t *testing.T) {
	p, _, at := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	// Emulate the pre-XID receipt format on this disposable tenant database.
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.event_registry DROP COLUMN admitted_xid`); err != nil {
		t.Fatal(err)
	}
	var before, after string
	files := `SELECT string_agg(c.oid::text||':'||c.relfilenode::text,',' ORDER BY c.oid) FROM pg_class c JOIN pg_inherits i ON i.inhrelid=c.oid WHERE i.inhparent='public.event_registry'::regclass`
	if err := p.admin.QueryRow(ctx, files).Scan(&before); err != nil {
		t.Fatal(err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeEventRegistry(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, files).Scan(&after); err != nil || after != before {
		t.Fatal("receipt migration rewrote historical leaves", err)
	}
	var committed int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM event_registry WHERE organization_id=$1 AND admitted_xid='3'::xid8 AND event_id IN ('d6000000-0000-4000-8000-000000000001','d6000000-0000-4000-8000-000000000002')`, p.org).Scan(&committed); err != nil || committed != 2 {
		t.Fatal("committed legacy receipts were not marked universally visible", committed, err)
	}
	seedPresenceReadmodel(t, p, at.Add(3*time.Minute), 3, snapshotFixtureHost, "observed", "presence")
	var current bool
	if err = p.admin.QueryRow(ctx, `SELECT admitted_xid>'3'::xid8 FROM event_registry WHERE organization_id=$1 AND event_id='d6000000-0000-4000-8000-000000000003'`, p.org).Scan(&current); err != nil || !current {
		t.Fatal("receipt upgrade retained its migration sentinel for new admissions", current, err)
	}
}

func TestReadmodelWorkerSnapshotDistinctExpiryAdjustsWithoutRebuildingPrivateKeys(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	prepareFixtureFactDay(t, p.admin, time.Now().UTC().Add(-30*24*time.Hour))
	expires := time.Now().UTC().Add(1500 * time.Millisecond)
	seedPresenceReadmodel(t, p, expires.Add(-30*24*time.Hour), 3, snapshotFixtureHost, "observed", "presence")
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET user_key='synthetic-expiring-snapshot-key' WHERE organization_id=$1 AND id='d6000000-0000-4000-8000-000000000003'`, p.org); err != nil {
		t.Fatal(err)
	}
	publishFixtureSnapshot(t, p)
	var scheduled bool
	if err := p.admin.QueryRow(ctx, `SELECT h.valid_until=h.as_of+interval '4 seconds' AND EXISTS(
 SELECT 1 FROM jsonb_array_elements(h.expirations->$2) s WHERE (s->>0)::timestamptz=$3 AND (s->>1)::int=0 AND (s->>2)::int=1)
 FROM readmodel_presence_snapshots h WHERE h.organization_id=$1`, p.org, snapshotFixtureHost, expires).Scan(&scheduled); err != nil || !scheduled {
		t.Fatal("distinct account expiry was not captured anonymously under the four-second TTL", scheduled, err)
	}
	if remaining := time.Until(expires.Add(10 * time.Millisecond)); remaining > 0 {
		time.Sleep(remaining)
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	if err = setIdentityRetentionContext(ctx, read, 90, time.Now()); err != nil {
		t.Fatal(err)
	}
	var visits, accounts int
	var before, after int64
	stat := `SELECT coalesce(sum(seq_scan+idx_scan),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'readmodel_presence_account_%'`
	if err = read.QueryRow(ctx, stat).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err = read.QueryRow(ctx, `SELECT visits,accounts FROM public.read_current_presence_platforms($1,90,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, snapshotFixtureHost).Scan(&visits, &accounts); err != nil || visits != 2 || accounts != 1 {
		t.Fatal("expired distinct key survived its anonymous expiry schedule", visits, accounts, err)
	}
	if err = read.QueryRow(ctx, stat).Scan(&after); err != nil || after != before {
		t.Fatal("distinct expiry rebuilt private keys instead of adjusting its cached count", before, after, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT valid_until>clock_timestamp() FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&scheduled); err != nil || !scheduled {
		t.Fatal("distinct expiry assertion accidentally used an expired snapshot", scheduled, err)
	}
}

func TestReadmodelWorkerSnapshotRestrictedRefreshAndCurrentHTTP(t *testing.T) {
	p, pool, at := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	p.a.config.ProjectorRole = "milvago_projector"
	ready, err := refreshCurrentPresenceSnapshot(ctx, pool, p.org)
	if err != nil || !ready {
		t.Fatal("restricted coordinator could not publish a current snapshot", ready, err)
	}
	response := p.as("owner", "GET", "/api/detection/candidates", nil)
	requireHTTP(t, response, 200)
	var body struct {
		Platforms []struct {
			Provider string `json:"provider"`
			Visits   int    `json:"visits"`
			Accounts int    `json:"accounts"`
		} `json:"platforms"`
	}
	if err = json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Platforms) != 1 || body.Platforms[0].Provider != snapshotFixtureHost || body.Platforms[0].Visits != 2 || body.Platforms[0].Accounts != 1 {
		t.Fatal("current HTTP inventory differs from private cached state", body, err)
	}
	// A new insert remains subject to the explicit four-second freshness
	// contract; an immediate second coordinator pass coalesces publication.
	seedPresenceReadmodel(t, p, at.Add(3*time.Minute), 3, snapshotFixtureHost, "observed", "presence")
	if ready, err = refreshCurrentPresenceSnapshot(ctx, pool, p.org); err != nil || ready {
		t.Fatal("fresh publication was not coalesced across coordinator passes", ready, err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE privacy_settings SET configuration=configuration||'{"identity_link_days":7}'::jsonb WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if ready, err = refreshCurrentPresenceSnapshot(ctx, pool, p.org); err != nil || !ready {
		t.Fatal("current policy did not override publication coalescence", ready, err)
	}
	var days, visits int
	if err = p.admin.QueryRow(ctx, `SELECT identity_days,(payload->0->>'visits')::int FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&days, &visits); err != nil || days != 7 || visits != 3 {
		t.Fatal("restricted refresh cached an obsolete policy or omitted a committed insert", days, visits, err)
	}
}

func TestReadmodelWorkerSnapshotDeviceExpiryKeepsSharedAccountsAndCurrentThreshold(t *testing.T) {
	for _, rows := range []bool{false, true} {
		name := "inline"
		if rows {
			name = "private_rows"
		}
		t.Run(name, func(t *testing.T) { assertSnapshotDeviceExpiry(t, rows) })
	}
}

// Move an already consistent publication to the alternate physical format. This
// exercises the same expiry facts in both readers without inventing new counts.
func moveFixtureSnapshotToRows(t *testing.T, p *projectionFixture) {
	t.Helper()
	var changed bool
	err := p.admin.QueryRow(context.Background(), `WITH header AS MATERIALIZED (
 SELECT * FROM readmodel_presence_snapshots WHERE organization_id=$1 FOR UPDATE
 ), stored AS (
 INSERT INTO readmodel_presence_snapshot_rows(organization_id,provider,visits,blocked,devices,accounts,last_seen,first_seen,expiration_schedule)
 SELECT h.organization_id,p.provider,p.visits,p.blocked,p.devices,p.accounts,p.last_seen,p.first_seen,coalesce(h.expirations->p.provider,'[]'::jsonb)
 FROM header h CROSS JOIN LATERAL jsonb_to_recordset(h.payload)
 AS p(provider text,visits bigint,blocked bigint,devices bigint,accounts bigint,last_seen timestamptz,first_seen timestamptz)
 RETURNING provider
 ) UPDATE readmodel_presence_snapshots SET row_store=true,payload='[]',expirations='{}'
 WHERE organization_id=$1 AND (SELECT count(*) FROM stored)>0 RETURNING true`, p.org).Scan(&changed)
	if err != nil || !changed {
		t.Fatal("fixture could not switch its physical snapshot representation", changed, err)
	}
}

func assertSnapshotDeviceExpiry(t *testing.T, rows bool) {
	t.Helper()
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	prepareFixtureFactDay(t, p.admin, time.Now().UTC().Add(-30*24*time.Hour))
	var device string
	if err := p.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'','synthetic','1','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&device); err != nil {
		t.Fatal(err)
	}
	other := *p
	other.device = device
	expires := time.Now().UTC().Add(1500 * time.Millisecond)
	seedPresenceReadmodel(t, &other, expires.Add(-30*24*time.Hour), 3, snapshotFixtureHost, "observed", "presence")
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET user_key='synthetic-snapshot-key' WHERE organization_id=$1 AND id='d6000000-0000-4000-8000-000000000003'`, p.org); err != nil {
		t.Fatal(err)
	}
	publishFixtureSnapshot(t, p)
	if rows {
		moveFixtureSnapshotToRows(t, p)
	}
	if remaining := time.Until(expires.Add(10 * time.Millisecond)); remaining > 0 {
		time.Sleep(remaining)
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	if err = setIdentityRetentionContext(ctx, read, 90, time.Now()); err != nil {
		t.Fatal(err)
	}
	var devices, accounts, visible int
	if err = read.QueryRow(ctx, `SELECT devices,accounts FROM public.read_current_presence_platforms($1,90,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, snapshotFixtureHost).Scan(&devices, &accounts); err != nil || devices != 1 || accounts != 1 {
		t.Fatal("an expired device removed a shared account still present on another device", devices, accounts, err)
	}
	if err = read.QueryRow(ctx, `SELECT count(*) FROM public.read_current_presence_platforms($1,90,2,ARRAY[]::text[]) WHERE provider=$2`, p.org, snapshotFixtureHost).Scan(&visible); err != nil || visible != 0 {
		t.Fatal("current aggregation threshold used the expired device count", visible, err)
	}
	var current bool
	if err = p.admin.QueryRow(ctx, `SELECT valid_until>clock_timestamp() FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&current); err != nil || !current {
		t.Fatal("device expiry assertion fell back to an expired snapshot", current, err)
	}
}

func TestReadmodelWorkerSnapshotIdentityExpiryDoesNotReadSourceOrPrivateKeys(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	prepareFixtureFactDay(t, p.admin, time.Now().UTC().Add(-7*24*time.Hour))
	if _, err := p.admin.Exec(ctx, `UPDATE privacy_settings SET configuration=configuration||'{"identity_link_days":7}'::jsonb WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(1500 * time.Millisecond)
	seedPresenceReadmodel(t, p, expires.Add(-7*24*time.Hour), 3, snapshotFixtureHost, "observed", "presence")
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET user_key='synthetic-expiring-identity-key' WHERE organization_id=$1 AND id='d6000000-0000-4000-8000-000000000003'`, p.org); err != nil {
		t.Fatal(err)
	}
	var ready bool
	if err := p.admin.QueryRow(ctx, `SELECT public.rebuild_presence_platform_snapshot($1,7)`, p.org).Scan(&ready); err != nil || !ready {
		t.Fatal(ready, err)
	}
	if remaining := time.Until(expires.Add(10 * time.Millisecond)); remaining > 0 {
		time.Sleep(remaining)
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	if _, err = read.Exec(ctx, `SELECT set_config('milvago.identity_retained_after','-infinity',true)`); err != nil {
		t.Fatal(err)
	}
	stat := `SELECT coalesce(sum(seq_scan+idx_scan),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'shadow_events%' OR relname LIKE 'readmodel_presence_account_%'`
	var before, after int64
	if err = read.QueryRow(ctx, stat).Scan(&before); err != nil {
		t.Fatal(err)
	}
	var visits, devices, accounts int
	if err = read.QueryRow(ctx, `SELECT visits,devices,accounts FROM public.read_current_presence_platforms($1,7,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, snapshotFixtureHost).Scan(&visits, &devices, &accounts); err != nil || visits != 3 || devices != 1 || accounts != 1 {
		t.Fatal("identity expiry changed business counts or retained a forgotten account", visits, devices, accounts, err)
	}
	if err = read.QueryRow(ctx, stat).Scan(&after); err != nil || after != before {
		t.Fatal("identity expiry scanned source or private key tables", before, after, err)
	}
}

func TestReadmodelWorkerSnapshotUpgradesPrivateStateWithoutChangingItsPublicReader(t *testing.T) {
	p, _, at := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `DROP FUNCTION public.read_presence_platform_state(uuid,timestamptz,timestamptz,integer,integer,text[]) RESTRICT;
 CREATE FUNCTION public.read_presence_platform_state(tenant uuid,requested_from timestamptz,requested_to timestamptz,identity_days integer,min_devices integer,excluded text[])
 RETURNS TABLE(provider text,visits bigint,blocked bigint,devices bigint,accounts bigint,last_seen timestamptz,first_seen timestamptz,valid_until timestamptz,device_last_seen timestamptz,account_last_seen timestamptz)
 LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog AS $legacy$ BEGIN RETURN; END $legacy$;
 REVOKE ALL ON FUNCTION public.read_presence_platform_state(uuid,timestamptz,timestamptz,integer,integer,text[]) FROM PUBLIC`); err != nil {
		t.Fatal(err)
	}
	if err = initializeReadmodelAccounts(ctx, tx, p.a.config.RuntimeRole); err != nil {
		t.Fatal("private state shape could not upgrade under RESTRICT", err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.identity_retained_after','-infinity',true)`); err != nil {
		t.Fatal(err)
	}
	var visits, accounts int
	if err = tx.QueryRow(ctx, `SELECT visits,accounts FROM public.read_presence_platforms($1,$2,$3,90,0,ARRAY[]::text[]) WHERE provider=$4`, p.org, at, at.Add(time.Hour), snapshotFixtureHost).Scan(&visits, &accounts); err != nil || visits != 2 || accounts != 1 {
		t.Fatal("public six-column reader changed during its private state upgrade", visits, accounts, err)
	}
}
