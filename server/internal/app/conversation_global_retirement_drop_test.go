package app

import (
	"context"
	"testing"
	"time"
)

func TestConversationGlobalRetirementPhysicalPassDrainsReferencesAndRollsBackAuditFailure(t *testing.T) {
	p, pool := newConversationGlobalRetirementFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	cutoff := time.Now().UTC().AddDate(0, 0, -1095)
	prepareFixtureFactDay(t, p.admin, day)
	prepareFixtureFactDay(t, p.admin, day.Add(24*time.Hour))
	tx := beginConversationRawStateWork(t, p)
	seedRetirementSource(t, p, tx, day)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	publishAndCertifyRetirementFixture(t, p, pool)
	if done, err := commitConversationGlobalFactDay(ctx, p.admin, day, cutoff, conversationFoldLease); err != nil || done {
		t.Fatal("unprepared physical source was removed", done, err)
	}
	prepared := false
	for n := 0; n < 8; n++ {
		pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 64)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Prepared {
			prepared = true
			break
		}
	}
	if !prepared {
		t.Fatal("fixture retirement never prepared")
	}
	// A mutation after the enumeration fence must be published before DROP.
	seedConversationWorkerSource(t, p, day.Add(time.Minute), 20, "synthetic-final-dirty", "")
	if done, err := commitConversationGlobalFactDay(ctx, p.admin, day, cutoff, conversationFoldLease); err != nil || done {
		t.Fatal("physical pass ignored unpublished source", done, err)
	}
	if pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0); err != nil || pass.Published == 0 {
		t.Fatal("physical wait left the publication gate closed", pass, err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy)
 SELECT $1,md5('synthetic-global-retirement/'||n)||md5('synthetic-global-retirement/'||n),'{}' FROM generate_series(1,5001)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 SELECT $1,gen_random_uuid(),'browser',md5('synthetic-global-retirement/'||n)||md5('synthetic-global-retirement/'||n),$2,'d7820000-0000-4000-8000-000000000001','observe','unknown','[]',now()+interval '1 day'
 FROM generate_series(1,5001)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_reference_namespace_check() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN IF pg_trigger_depth()<>1 THEN RETURN NULL; END IF; IF (
 EXISTS(SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid() AND granted AND mode='AccessExclusiveLock'
 AND relation IN ('public.devices'::regclass,'public.organizations'::regclass))
 OR public.conversation_global_locks_held(nullif(current_setting('milvago.organization_id',true),'')::uuid,ARRAY[]::uuid[])
 OR EXISTS(SELECT 1 FROM public.conversation_global_retirement_intent WHERE organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid AND lease_until>clock_timestamp()))
 THEN RAISE EXCEPTION 'bulk reference cascade retained namespace or publisher fence'; END IF; RETURN NULL; END $f$;
 CREATE TRIGGER synthetic_reference_namespace_check BEFORE DELETE ON public.dlp_event_links FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_reference_namespace_check(); CREATE TRIGGER synthetic_reference_namespace_after AFTER DELETE ON public.dlp_event_links FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_reference_namespace_check()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS synthetic_reference_namespace_check ON public.dlp_event_links; DROP TRIGGER IF EXISTS synthetic_reference_namespace_after ON public.dlp_event_links; DROP FUNCTION IF EXISTS public.synthetic_reference_namespace_check()`); err != nil {
			t.Error(err)
		}
	})
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.audit ADD CONSTRAINT synthetic_reference_audit_failure CHECK(action<>'retention.purge') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	if done, err := commitConversationGlobalFactDay(ctx, p.admin, day, cutoff, conversationFoldLease); err == nil || done {
		t.Fatal("reference collection ignored its failed audit", done, err)
	}
	var preserved int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.dlp_event_links WHERE organization_id=$1`, p.org).Scan(&preserved); err != nil || preserved != 5001 {
		t.Fatal("reference audit failure committed a partial cascade", preserved, err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.audit DROP CONSTRAINT synthetic_reference_audit_failure`); err != nil {
		t.Fatal(err)
	}
	batchStart := time.Now()
	if done, err := commitConversationGlobalFactDay(ctx, p.admin, day, cutoff, conversationFoldLease); err != nil || done {
		t.Fatal("physical reference collection exceeded its batch", done, err)
	}
	t.Logf("reference_roots=5000 batch_elapsed=%s outside_namespace_fence=true", time.Since(batchStart))
	var links, intents int
	var present bool
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.dlp_event_links WHERE organization_id=$1),
 (SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1),to_regclass($2) IS NOT NULL`, p.org, "milvago_storage.shadow_events_d"+day.Format("20060102")).Scan(&links, &intents, &present); err != nil || links != 1 || intents != 0 || !present {
		t.Fatal("bounded reference pass lost source or retained its gate", links, intents, present, err)
	}
	if done, err := commitConversationGlobalFactDay(ctx, p.admin, day, cutoff, conversationFoldLease); err != nil || done {
		t.Fatal("last reference purge was combined with the namespace fence", done, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*),to_regclass($2) IS NOT NULL FROM public.dlp_event_links WHERE organization_id=$1`, p.org, "milvago_storage.shadow_events_d"+day.Format("20060102")).Scan(&links, &present); err != nil || links != 0 || !present {
		t.Fatal("preparatory reference purge removed source", links, present, err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_global_drop_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN
 IF NEW.action='retention.partition.drop' THEN RAISE EXCEPTION 'synthetic physical drop audit'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_global_drop_audit_fail BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.synthetic_global_drop_audit_fail()`); err != nil {
		t.Fatal(err)
	}
	if done, err := commitConversationGlobalFactDay(ctx, p.admin, day, cutoff, conversationFoldLease); err == nil || done {
		t.Fatal("physical DROP ignored a failed audit", done, err)
	}
	var phase string
	if err := p.admin.QueryRow(ctx, `SELECT phase,to_regclass($2) IS NOT NULL,
 (SELECT count(*) FROM public.dlp_event_links WHERE organization_id=$1),
 (SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1)
 FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, p.org, "milvago_storage.shadow_events_d"+day.Format("20060102")).Scan(&phase, &present, &links, &intents); err != nil || phase != "preparing" || !present || links != 0 || intents != 0 {
		t.Fatal("failed final audit did not roll back source and epoch", phase, present, links, intents, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER synthetic_global_drop_audit_fail ON public.audit; DROP FUNCTION public.synthetic_global_drop_audit_fail()`); err != nil {
		t.Fatal(err)
	}
	cutoverStart := time.Now()
	if done, err := commitConversationGlobalFactDay(ctx, p.admin, day, cutoff, conversationFoldLease); err != nil || !done {
		t.Fatal("physical pass failed to resume", done, err)
	}
	t.Logf("physical_cutover_elapsed=%s bulk_references_already_collected=true", time.Since(cutoverStart))
	complete := false
	for n := 0; n < 16; n++ {
		pass, err := collectConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, 2)
		if err != nil || pass.Waiting || pass.Folded > 2 {
			t.Fatal("physical pass collection failed", pass, err)
		}
		if pass.Complete {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("physical pass left collection incomplete")
	}
	view := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(view)
	assertGlobalSourceOracle(t, p, view, 0, nil)
	var audits, removed int
	if err := view.QueryRow(ctx, `SELECT count(*) FILTER(WHERE action='retention.partition.drop' AND target='shadow_events'),coalesce(sum((details->>'dlp_event_links')::integer),0)::integer
 FROM public.audit WHERE organization_id=$1`, p.org).Scan(&audits, &removed); err != nil || audits != 1 || removed != 5001 {
		t.Fatal("physical retirement audits do not match committed changes", audits, removed, err)
	}
}
