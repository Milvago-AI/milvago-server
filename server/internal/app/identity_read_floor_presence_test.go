package app

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestIdentityReadFloorPrivateAccountsAndLargeSnapshotCannotRestoreExpiredKeys(t *testing.T) {
	p, pool := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	const host = "synthetic-floor-presence.example.invalid"
	old := time.Now().UTC().Truncate(time.Hour).Add(-10 * 24 * time.Hour)
	recent := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	for n, at := range []time.Time{old, recent} {
		prepareFixtureFactDay(t, p.admin, at)
		seedPresenceReadmodel(t, p, at.Add(time.Minute), 800+n, host, "observed", "presence")
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET user_key=CASE WHEN occurred_at<$3 THEN 'synthetic-old-floor-key' ELSE 'synthetic-current-floor-key' END WHERE organization_id=$1 AND provider=$2`, p.org, host, recent); err != nil {
		t.Fatal(err)
	}
	for range 8 {
		pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
		if err != nil || pass.Deferred != 0 {
			t.Fatal("presence setup failed its real restricted publication", pass, err)
		}
		if pass.Claimed == 0 {
			break
		}
	}
	assertHistoryBase := false
	readAccounts := func(want int) {
		t.Helper()
		tx := identityBindingRuntimeTx(t, p)
		defer rollbackReadmodelWork(tx)
		if _, err := tx.Exec(ctx, `SELECT set_config('milvago.identity_retained_after','-infinity',true)`); err != nil {
			t.Fatal(err)
		}
		var scansBefore, scansAfter int64
		stat := `SELECT coalesce(sum(seq_scan+idx_scan),0)::bigint FROM pg_stat_xact_user_tables WHERE relname IN ('readmodel_presence_history_rows','readmodel_presence_history_keys')`
		if err := tx.QueryRow(ctx, stat).Scan(&scansBefore); err != nil {
			t.Fatal(err)
		}
		var visits, accounts int
		if err := tx.QueryRow(ctx, `SELECT visits,accounts FROM public.read_presence_platforms($1,statement_timestamp()-interval '30 days',statement_timestamp(),90,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, host).Scan(&visits, &accounts); err != nil || visits != 2 || accounts != want {
			t.Fatal("private aggregate widened its identity cutoff", visits, accounts, want, err)
		}
		if err := tx.QueryRow(ctx, stat).Scan(&scansAfter); err != nil || (assertHistoryBase && scansAfter <= scansBefore) {
			t.Fatal("monotone floor discarded the exact private history base", scansBefore, scansAfter, err)
		}
	}
	readAccounts(2)
	// Only the two explicitly seeded days contain this fixture's historical facts.
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_backfills(organization_id,model,day,completed)
 SELECT $1,'presence_v2',d::date,true FROM generate_series(date_trunc('day',statement_timestamp(),'UTC')-interval '30 days',date_trunc('day',statement_timestamp(),'UTC'),interval '24 hours')d
 ON CONFLICT(organization_id,model,day) DO UPDATE SET completed=true`, p.org); err != nil {
		t.Fatal(err)
	}

	if ok, err := refreshCurrentPresenceSnapshot(ctx, pool, p.org); err != nil || !ok {
		t.Fatal("pre-floor snapshot was not published", ok, err)
	}
	initializeFixtureIdentityReadFloors(t, p)
	putFixtureIdentityFloorPolicy(t, p, 7)
	putFixtureIdentityFloorPolicy(t, p, 90)
	assertHistoryBase = true
	readAccounts(1)
	assertHistoryBase = false
	// This exact large-tenant gate excludes the <=1000-device fallback. Preserve
	// the genuinely published old payload while refreshing only its test clock.
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,md5('synthetic-floor-cache-device-'||n)::uuid,decode(md5('synthetic-floor-cache-key-'||n)||md5('synthetic-floor-cache-key2-'||n),'hex'),'Synthetic floor device','test','test','approved' FROM generate_series(1,1001)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_presence_snapshots SET as_of=clock_timestamp(),valid_until=clock_timestamp()+interval '4 seconds' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `SELECT set_config('milvago.identity_retained_after','-infinity',true)`); err != nil {
		t.Fatal(err)
	}
	var ready bool
	if err := tx.QueryRow(ctx, `SELECT public.current_presence_ready($1,90,false)`, p.org).Scan(&ready); err != nil || ready {
		t.Fatal("old wide cache remained ready after a committed policy floor", ready, err)
	}
	rollbackReadmodelWork(tx)
	p.a.config.ProjectorRole = ""
	legacy := p.as("owner", "GET", "/api/detection/candidates", nil)
	requireHTTP(t, legacy, 200)
	var legacyBody struct {
		Platforms []struct {
			Provider         string
			Visits, Accounts int
		}
	}
	if err := json.Unmarshal(legacy.Body.Bytes(), &legacyBody); err != nil {
		t.Fatal(err)
	}
	matched := false
	for _, row := range legacyBody.Platforms {
		if row.Provider == host {
			matched = row.Visits == 2 && row.Accounts == 1
		}
	}
	if !matched {
		t.Fatal("legacy HTTP aggregate restored expired identity or changed business counts")
	}
	p.a.config.ProjectorRole = "milvago_projector"
	preparing := p.as("owner", "GET", "/api/detection/candidates", nil)
	requireHTTP(t, preparing, 202)
	var preparingBody struct {
		Preparing bool
		Platforms []json.RawMessage
	}
	if err := json.Unmarshal(preparing.Body.Bytes(), &preparingBody); err != nil || !preparingBody.Preparing || len(preparingBody.Platforms) != 0 {
		t.Fatal("unready inventory returned stale or partial account counts", err)
	}
	if ok, err := refreshCurrentPresenceSnapshot(ctx, pool, p.org); err != nil || !ok {
		t.Fatal("floor-bound replacement snapshot was not published", ok, err)
	}
	tx = identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `SELECT set_config('milvago.identity_retained_after','-infinity',true)`); err != nil {
		t.Fatal(err)
	}
	var visits, accounts int
	if err := tx.QueryRow(ctx, `SELECT public.current_presence_ready($1,90,false)`, p.org).Scan(&ready); err != nil || !ready {
		t.Fatal("large floor-bound cache never became ready", ready, err)
	}
	if err := tx.QueryRow(ctx, `SELECT visits,accounts FROM public.read_current_presence_platforms($1,90,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, host).Scan(&visits, &accounts); err != nil || visits != 2 || accounts != 1 {
		t.Fatal("refreshed snapshot restored an expired account", visits, accounts, err)
	}
	rollbackReadmodelWork(tx)
	var removed int64
	for range 4 {
		n, err := p.a.purgeReadmodelIdentityKeyBatch(ctx, p.org)
		if err != nil {
			t.Fatal(err)
		}
		removed += n
		if n < 5000 {
			break
		}
	}
	var oldKeys int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_presence_account_hours WHERE organization_id=$1 AND user_key='synthetic-old-floor-key'`, p.org).Scan(&oldKeys); err != nil || oldKeys != 0 || removed < 1 {
		t.Fatal("physical account expiry ignored durable cutoff", oldKeys, removed, err)
	}
	readAccounts(1)
}

func TestIdentityReadFloorActivationRejectsOlderPrivateModelEntry(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	marker := " identity_cutoff:=public.effective_identity_read_cutoff(tenant,identity_cutoff);\n"
	normalized := strings.ReplaceAll(readmodelAccountsReadsSQL, "\r\n", "\n")
	if strings.Count(normalized, marker) != 1 {
		t.Fatal("private reader fixture contract changed")
	}
	older := strings.Replace(normalized, marker, "", 1)
	if _, err = owner.Exec(ctx, older); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityReadFloors(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("floor activated while private reader still trusted a wider GUC")
	}
	var absent bool
	if err = owner.QueryRow(ctx, `SELECT to_regclass('public.identity_read_floors') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("failed foundation check partially activated floor storage", absent, err)
	}
	if _, err = owner.Exec(ctx, readmodelAccountsReadsSQL); err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Exec(ctx, `ALTER TABLE public.readmodel_presence_snapshots DROP COLUMN identity_cutoff`); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityReadFloors(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("floor activated before its private cache storage upgrade")
	}
}

func TestIdentityReadFloorPrivateModelsRejectPartialDisabledAndUnknownAuthority(t *testing.T) {
	p := newIdentityReadFloorFixture(t)
	ctx := context.Background()
	tx := identityBindingRuntimeTx(t, p)
	_, err := tx.Exec(ctx, `SELECT public.effective_identity_read_cutoff($1,statement_timestamp())`, p.org)
	rollbackReadmodelWork(tx)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("runtime obtained the owner-only private cutoff helper", err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.privacy_settings DISABLE TRIGGER identity_read_floor`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := p.admin.Exec(context.Background(), `ALTER TABLE public.privacy_settings ENABLE TRIGGER identity_read_floor`)
		if err != nil {
			t.Error(err)
		}
	})
	tx = identityBindingRuntimeTx(t, p)
	_, err = tx.Exec(ctx, `SELECT count(*) FROM public.read_presence_platforms($1,statement_timestamp()-interval '1 day',statement_timestamp(),90,0,ARRAY[]::text[])`, p.org)
	rollbackReadmodelWork(tx)
	if !errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_identity_binding_not_ready" {
		t.Fatal("private aggregate used a disabled floor authority", err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.privacy_settings ENABLE TRIGGER identity_read_floor`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.advance_identity_read_floor() RENAME TO synthetic_partial_floor_advance`); err != nil {
		t.Fatal(err)
	}
	renamed := true
	t.Cleanup(func() {
		if renamed {
			_, err := p.admin.Exec(context.Background(), `ALTER FUNCTION public.synthetic_partial_floor_advance() RENAME TO advance_identity_read_floor`)
			if err != nil {
				t.Error(err)
			}
		}
	})
	tx = identityBindingRuntimeTx(t, p)
	_, err = tx.Exec(ctx, `SELECT public.current_presence_ready($1,90,false)`, p.org)
	rollbackReadmodelWork(tx)
	if !errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_identity_binding_not_ready" {
		t.Fatal("current cache accepted a partial floor authority", err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.synthetic_partial_floor_advance() RENAME TO advance_identity_read_floor`); err != nil {
		t.Fatal(err)
	}
	renamed = false
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.effective_identity_read_cutoff(uuid,timestamptz) TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err = initializeReadmodelAccounts(ctx, owner, p.a.config.RuntimeRole); err == nil {
		t.Fatal("account initializer accepted unknown cutoff authority")
	}
}
