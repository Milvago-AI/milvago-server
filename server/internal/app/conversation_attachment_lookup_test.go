package app

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestConversationAttachmentLookupPreservesScopeAndClassification(t *testing.T) {
	f, subject, device := privacyFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	for _, correlation := range []string{"", "synthetic-file", strings.Repeat("x", 801), strings.Repeat("é", 401)} {
		addAttachmentRecord(t, f, subject, device, at, correlation, nil)
		addThreadEvent(t, f, subject, device, threadEvent{at.Add(time.Second), "prompt", "synthetic-attachment-plan", correlation, "observed", "Synthetic text"})
	}
	addAttachmentRecord(t, f, subject, device, at, "synthetic-lonely", nil)
	for _, column := range []string{"tool", "provider"} {
		correlation := "synthetic-other-" + column
		addAttachmentRecord(t, f, subject, device, at, correlation, nil)
		id := addThreadEvent(t, f, subject, device, threadEvent{at.Add(time.Second), "prompt", "synthetic-attachment-plan", correlation, "observed", "Synthetic text"})
		// Only fixed fixture column names enter this statement. Compare against
		// the edition's original predicate below, including its scope rules.
		if _, err := f.admin.Exec(ctx, `UPDATE public.shadow_events SET `+column+`=$1 WHERE organization_id=$2 AND device_id=$3 AND id=$4`, "synthetic-other", f.org, device, id); err != nil {
			t.Fatal(err)
		}
	}
	var safe bool
	if err := f.admin.QueryRow(ctx, `SELECT p.provolatile='s' AND p.proisstrict AND NOT p.prosecdef AND NOT p.proleakproof
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off']
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)
 AND NOT has_function_privilege('milvago_lookup',p.oid,'EXECUTE') AND has_function_privilege($1,p.oid,'EXECUTE')
 FROM pg_proc p WHERE p.oid='public.milvago_conversation_attachment_only(uuid,uuid,text,text,text,text)'::regprocedure`, f.a.config.RuntimeRole).Scan(&safe); err != nil || !safe {
		t.Fatal("unsafe attachment lookup contract", safe, err)
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var count int
	var equivalent bool
	if err = tx.QueryRow(ctx, `SELECT count(*)::integer,bool_and((`+attachmentOnly("e")+`) IS NOT DISTINCT FROM (`+conversationPageAttachmentOnly("e")+`))
 FROM public.shadow_event_metadata e WHERE e.organization_id=$1 AND e.device_id=$2`, f.org, device).Scan(&count, &equivalent); err != nil || count != 13 || !equivalent {
		t.Fatal("deferred attachment classification changed", count, equivalent, err)
	}
	var foreign bool
	if err = tx.QueryRow(ctx, `SELECT public.milvago_conversation_attachment_only('00000000-0000-4000-8000-000000000011',$1,'synthetic-file','browser','chrome','claude.ai')`, device).Scan(&foreign); err != nil || foreign {
		t.Fatal("attachment lookup accepted a foreign tenant", foreign, err)
	}
}

func TestConversationAttachmentLookupNondeterministicCollation(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Hour)
	// Accent-insensitive equality can equate short ASCII with values whose UTF-8
	// representation exceeds the index bound. The exact fallback must retain it.
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `CREATE COLLATION public.synthetic_attachment_fold(provider=icu,locale='und-u-ks-level1',deterministic=false);
 DROP VIEW public.shadow_event_metadata CASCADE;
 ALTER TABLE public.shadow_events ALTER COLUMN correlation_id TYPE text COLLATE public.synthetic_attachment_fold`); err != nil {
		t.Fatal(err)
	}
	if err := initializeEventIdentityMetadataView(ctx, tx, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	// DROP CASCADE above also removed the conversation policy view.
	if err := initializeConversationReadEligibility(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	seedAttachmentIndexEvent(t, p, p.device, at, strings.Repeat("á", 600), 12, "prompt")
	id := seedAttachmentIndexEvent(t, p, p.device, at, strings.Repeat("a", 600), 0, "prompt")
	prepareAttachmentTextIndex(t, p)
	read := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(read)
	var equal, attached bool
	if err := read.QueryRow(ctx, `SELECT repeat('a',600) COLLATE public.synthetic_attachment_fold=repeat('á',600) COLLATE public.synthetic_attachment_fold,
 `+conversationPageAttachmentOnly("e")+` FROM public.shadow_event_metadata e WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3::uuid AND e.occurred_at=$4`, p.org, p.device, id, at).Scan(&equal, &attached); err != nil || !equal || !attached {
		t.Fatal("byte-bound optimization changed nondeterministic collation equality", equal, attached, err)
	}
	// A folded correlation must not fold a different metadata column as well.
	textID := seedAttachmentIndexEvent(t, p, p.device, at, "synthetic-collation-scope", 12, "prompt")
	attachmentID := seedAttachmentIndexEvent(t, p, p.device, at, "synthetic-collation-scope", 0, "prompt")
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET tool='chrôme' WHERE organization_id=$1 AND device_id=$2 AND id=$3::uuid AND occurred_at=$4`, p.org, p.device, textID, at); err != nil {
		t.Fatal(err)
	}
	var original, deferred bool
	if err := read.QueryRow(ctx, `SELECT `+attachmentOnly("e")+`,`+conversationPageAttachmentOnly("e")+` FROM public.shadow_event_metadata e
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3::uuid AND e.occurred_at=$4`, p.org, p.device, attachmentID, at).Scan(&original, &deferred); err != nil || original != deferred {
		t.Fatal("correlation collation changed another field's scope", original, deferred, err)
	}
}
