package app

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Logical expiry must apply to metadata used for classification as well as to
// the events on a page. A physically retained link cannot name a recent orphan.
func TestConversationGlobalEligibilityDoesNotReuseExpiredCorrelation(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	old := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -60).Add(8 * time.Hour)
	recent := old.AddDate(0, 0, 59)
	prepareFixtureFactDay(t, p.admin, old)
	prepareFixtureFactDay(t, p.admin, recent)
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, old.Add(time.Minute), "response", "synthetic-expiry-link", "synthetic-expired-thread")
	seedGlobalSource(t, p, tx, 2, recent.Add(time.Minute), "prompt", "synthetic-expiry-link", "")
	publishGlobalSource(t, p, tx, old)
	publishGlobalSource(t, p, tx, recent)
	if _, err := tx.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertConversationEligibility(t, p, "synthetic-expiry-link")
	certifyFixtureChronology(t, p)
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND dirty_models=2;
 UPDATE public.readmodel_work SET dirty_models=1 WHERE organization_id=$1 AND family='shadow' AND dirty_models=3`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	assertConversationEligibility(t, p, "synthetic-expiry-link")
	// Increasing retention must not resurrect the old physical link, including
	// through an already certified directory whose old hourly rows still exist.
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=90 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	assertConversationEligibility(t, p, "synthetic-expiry-link")
}

func assertConversationEligibility(t *testing.T, p *projectionFixture, correlation string) {
	t.Helper()
	ctx := context.Background()
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(read)
	if err = sharedBarrier(ctx, read, p.org, true); err != nil {
		t.Fatal(err)
	}
	if err = pinConversationGlobalSourceNowait(ctx, read, p.org); err != nil {
		t.Fatal(err)
	}
	var visible, retained int
	if err = read.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.milvago_conversation_correlation_bulk_keys($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],ARRAY[$3::text])),
 (SELECT count(*) FROM public.conversation_eligible_metadata WHERE organization_id=$1 AND device_id=$2 AND correlation_id=$3 AND kind='prompt')`, p.org, p.device, correlation).Scan(&visible, &retained); err != nil || visible != 0 || retained != 1 {
		t.Fatal("physically retained expired metadata influenced a current conversation", visible, retained, err)
	}
	keys, err := json.Marshal([][]string{{"corr:" + correlation}})
	if err != nil {
		t.Fatal(err)
	}
	var group string
	var forward, members, projected int
	if err := read.QueryRow(ctx, `SELECT
 (SELECT min(group_key) FROM public.milvago_conversation_chronology_bulk_keys($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],$3::jsonb)),
 (SELECT count(*) FROM public.milvago_conversation_chronology_bulk_keys($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],$3::jsonb)),
 (SELECT count(*) FROM public.milvago_conversation_chronology_bulk_members($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],$3::jsonb)),
 (SELECT count(*) FROM public.milvago_conversation_chronology_bulk_projection($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],$3::jsonb))`, p.org, p.device, keys).Scan(&group, &forward, &members, &projected); err != nil || group != "corr:"+correlation || forward != 1 || members != 1 || projected != 1 {
		t.Fatal("expired metadata affected forward, inverse or projected membership", forward, members, projected, err)
	}
}

func TestConversationGlobalEligibilityReconstructsCleanBoundaryDaysAndExcludesFutureLinks(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	// A retained authority floor can be stricter than the configured duration.
	// Fixed UTC hours exercise a partial day at every test start time.
	floor := now.Truncate(24*time.Hour).AddDate(0, 0, -2).Add(8 * time.Hour)
	old := floor.Add(-10 * time.Minute)
	recent := floor.Add(10 * time.Minute)
	future := now.Add(4 * time.Minute).Truncate(time.Microsecond)
	for _, at := range []time.Time{old, recent, future} {
		prepareFixtureFactDay(t, p.admin, at)
	}
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, old, "response", "synthetic-boundary-link", "synthetic-expired-boundary")
	seedGlobalSource(t, p, tx, 2, recent, "prompt", "synthetic-boundary-link", "")
	seedGlobalSource(t, p, tx, 3, future, "response", "synthetic-boundary-link", "synthetic-future-boundary")
	for _, at := range []time.Time{old, recent, future} {
		publishGlobalSource(t, p, tx, at.Truncate(time.Hour))
	}
	if _, err := tx.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE public.conversation_read_floors SET retained_after=$2 WHERE organization_id=$1`, p.org, floor); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	certifyFixtureChronology(t, p)
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND dirty_models=2;
 UPDATE public.readmodel_work SET dirty_models=1 WHERE organization_id=$1 AND family='shadow' AND dirty_models=3`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	var stored int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_conversation_correlations WHERE organization_id=$1 AND device_id=$2 AND correlation_id='synthetic-boundary-link'`, p.org, p.device).Scan(&stored); err != nil || stored != 2 {
		t.Fatal("boundary fixture lost its actual expired/future stored links", stored, err)
	}
	assertConversationEligibility(t, p, "synthetic-boundary-link")
}

func TestConversationGlobalEligibilityKeepsFloorsPrivateAndRejectsCorruptAuthority(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	expect := func(query, code string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT eligibility_guard`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, query, append([]any{pgx.QueryExecModeSimpleProtocol}, args...)...)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("eligibility accepted an unauthorized or inconsistent authority", code, err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT eligibility_guard; RELEASE SAVEPOINT eligibility_guard`); err != nil {
			t.Fatal(err)
		}
	}
	for _, role := range []string{p.a.config.RuntimeRole, "milvago_projector", "milvago_lookup"} {
		expect(`SET LOCAL ROLE `+pgx.Identifier{role}.Sanitize()+`; SELECT retained_after FROM public.conversation_read_floors`, "42501")
		expect(`SET LOCAL ROLE `+pgx.Identifier{role}.Sanitize()+`; SELECT * FROM public.conversation_read_bounds($1)`, "42501", p.org)
		if role != p.a.config.RuntimeRole {
			expect(`SET LOCAL ROLE `+pgx.Identifier{role}.Sanitize()+`; SELECT public.conversation_retained_after()`, "42501")
			expect(`SET LOCAL ROLE `+pgx.Identifier{role}.Sanitize()+`; SELECT conversation_id FROM public.conversation_eligible_metadata`, "42501")
		}
	}
	expect(`SELECT public.conversation_read_bounds($1)`, "42501", "d7990000-0000-4000-8000-000000000001")
	expect(`SELECT set_config('milvago.organization_id','',true); SELECT public.conversation_retained_after()`, "42501")
	expect(`DELETE FROM public.settings WHERE organization_id=$1; SELECT public.conversation_retained_after()`, "55000", p.org)
	expect(`INSERT INTO public.conversation_read_floors(organization_id,retained_after) VALUES($1,statement_timestamp()+interval '1 day')
 ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after; SELECT public.conversation_retained_after()`, "55000", p.org)
	for _, grant := range []string{
		`GRANT EXECUTE ON FUNCTION public.conversation_retained_after() TO milvago_lookup`,
		`GRANT SELECT(conversation_id) ON public.conversation_eligible_metadata TO milvago_lookup`,
		`GRANT SELECT(retained_after) ON public.conversation_read_floors TO milvago_lookup`,
	} {
		if _, err := tx.Exec(ctx, `SAVEPOINT eligibility_acl; `+grant); err != nil {
			t.Fatal(err)
		}
		err := initializeConversationReadEligibility(ctx, tx, p.a.config.RuntimeRole, "milvago_projector")
		if err == nil || !strings.Contains(err.Error(), "incompatible") {
			t.Fatal("eligibility initializer accepted an unexpected execution/read grant", err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT eligibility_acl; RELEASE SAVEPOINT eligibility_acl`); err != nil {
			t.Fatal(err)
		}
	}
}
