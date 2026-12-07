package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationGlobalOverlayFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationGlobalDirtyFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalRawOverlay(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION IF EXISTS public.conversation_global_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,integer),public.conversation_global_overlay_map(uuid,uuid,text,text,text,text[],integer),public.conversation_global_frame_map(uuid,uuid,text,text,text,text[],integer,jsonb,jsonb),public.conversation_global_frame_raw_members(uuid,uuid,text,text,text,text[],jsonb),public.conversation_global_frame_keys(uuid,uuid,text,text,text,text[],jsonb),public.conversation_global_overlay_keys(uuid,uuid,text,text,text,text[]),public.conversation_global_frame_neighbors(uuid,uuid,text,text,text,jsonb,jsonb),public.validate_conversation_global_neighbor_requests(uuid,uuid,text,text,text,jsonb),public.conversation_global_overlay_neighbors(uuid,uuid,text,text,text,jsonb),public.conversation_global_raw_overlay(uuid,uuid,text,text,text),public.conversation_global_hour_headers(uuid,uuid,text,text,text,timestamptz[]),public.conversation_global_overlay_frame(uuid,uuid,text,text,text)`); err != nil {
			t.Error(err)
		}
	})
	return p, pool
}

func assertRawOverlaySourceOracle(t *testing.T, p *projectionFixture, tx pgx.Tx, side int16) {
	t.Helper()
	var mismatch int
	if err := tx.QueryRow(context.Background(), `WITH replacement AS MATERIALIZED (
 SELECT * FROM public.conversation_global_raw_overlay($1,$2,'browser','chrome','chatgpt.com')
 ), source AS MATERIALIZED (
 SELECT e.* FROM public.shadow_events e WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source='browser' AND e.tool='chrome' AND e.provider='chatgpt.com'
 ), links AS (
 SELECT correlation_id,min(conversation_id) AS conversation_id FROM source WHERE correlation_id<>'' AND conversation_id<>'' GROUP BY correlation_id
 ), heads AS (
 SELECT CASE WHEN conversation_id<>'' THEN 'conv:'||conversation_id WHEN correlation_id<>'' THEN 'corr:'||correlation_id ELSE 'event:'||id::text END AS initial_key,
 date_trunc('hour',occurred_at,'UTC') AS hour,min(occurred_at) AS first_at,bool_or(kind IN ('prompt','response')) AS messages
 FROM source WHERE NOT(kind='navigation' AND conversation_id='' AND correlation_id='') GROUP BY 1,2
 ), expected AS (
 SELECT h.initial_key,CASE WHEN h.initial_key LIKE 'corr:%' THEN coalesce('conv:'||c.conversation_id,h.initial_key) ELSE h.initial_key END AS normalized_key,
 min(h.first_at) AS first_at,count(*)::bigint AS head_count,count(*) FILTER(WHERE h.messages)::bigint AS message_head_count
 FROM heads h LEFT JOIN links c ON h.initial_key='corr:'||c.correlation_id GROUP BY 1,2
 ), previous AS (
 SELECT b.initial_key,b.normalized_key,b.first_at,b.head_count,b.message_head_count FROM public.readmodel_conversation_raw b
 WHERE b.organization_id=$1 AND b.device_id=$2 AND b.source='browser' AND b.tool='chrome' AND b.provider='chatgpt.com' AND b.staged_generation IS NULL AND b.head_count>0
 UNION ALL SELECT s.initial_key,s.normalized_key,s.first_at,s.head_count,s.message_head_count FROM public.readmodel_conversation_raw_stage s
 JOIN public.readmodel_conversation_raw b USING(organization_id,device_id,source,tool,provider,initial_key)
 WHERE s.organization_id=$1 AND s.device_id=$2 AND s.source='browser' AND s.tool='chrome' AND s.provider='chatgpt.com' AND s.generation=b.staged_generation AND s.side=$3 AND s.head_count>0
 ), actual AS (
 SELECT b.* FROM previous b WHERE NOT EXISTS(SELECT 1 FROM replacement r WHERE r.initial_key=b.initial_key)
 UNION ALL SELECT r.initial_key,r.normalized_key,r.first_at,r.head_count,r.message_head_count FROM replacement r WHERE r.head_count>0
 ) SELECT count(*) FROM expected e FULL JOIN actual a USING(initial_key)
 WHERE e.initial_key IS NULL OR a.initial_key IS NULL OR (e.normalized_key,e.first_at,e.head_count,e.message_head_count)
 IS DISTINCT FROM (a.normalized_key,a.first_at,a.head_count,a.message_head_count)`, p.org, p.device, side).Scan(&mismatch); err != nil || mismatch != 0 {
		t.Fatal("raw replacement differs from the independent retained-source oracle", mismatch, err)
	}
}

func assertCanonicalOverlaySourceOracle(t *testing.T, p *projectionFixture, tx pgx.Tx, side int16) {
	t.Helper()
	var mismatch int
	if err := tx.QueryRow(context.Background(), `WITH frame AS MATERIALIZED (
 SELECT * FROM public.conversation_global_overlay_frame($1,$2,'browser','chrome','chatgpt.com')
 ), replacement AS MATERIALIZED (
 SELECT r.* FROM frame f CROSS JOIN LATERAL jsonb_to_recordset(f.canonical_states)
 r(initial_key text,first_at timestamptz,raw_count bigint,message_raw_count bigint)
 ), source AS MATERIALIZED (
 SELECT e.* FROM public.shadow_events e WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source='browser' AND e.tool='chrome' AND e.provider='chatgpt.com'
 ), links AS (
 SELECT correlation_id,min(conversation_id) AS conversation_id FROM source WHERE correlation_id<>'' AND conversation_id<>'' GROUP BY correlation_id
 ), heads AS (
 SELECT CASE WHEN conversation_id<>'' THEN 'conv:'||conversation_id WHEN correlation_id<>'' THEN 'corr:'||correlation_id ELSE 'event:'||id::text END AS initial_key,
 date_trunc('hour',occurred_at,'UTC') AS hour,min(occurred_at) AS first_at,bool_or(kind IN ('prompt','response')) AS messages
 FROM source WHERE NOT(kind='navigation' AND conversation_id='' AND correlation_id='') GROUP BY 1,2
 ), members AS (
 SELECT h.initial_key,CASE WHEN h.initial_key LIKE 'corr:%' THEN coalesce('conv:'||c.conversation_id,h.initial_key) ELSE h.initial_key END AS normalized_key,
 min(h.first_at) AS first_at,bool_or(h.messages) AS messages FROM heads h LEFT JOIN links c ON h.initial_key='corr:'||c.correlation_id GROUP BY 1,2
 ), expected AS (
 SELECT normalized_key AS initial_key,min(first_at) AS first_at,count(*)::bigint AS raw_count,count(*) FILTER(WHERE messages)::bigint AS message_raw_count FROM members GROUP BY normalized_key
 ), previous AS (
 SELECT b.initial_key,b.first_at,b.raw_count,b.message_raw_count FROM public.readmodel_conversation_global b
 WHERE b.organization_id=$1 AND b.device_id=$2 AND b.source='browser' AND b.tool='chrome' AND b.provider='chatgpt.com' AND b.staged_generation IS NULL AND b.raw_count>0
 UNION ALL SELECT s.initial_key,s.first_at,s.raw_count,s.message_raw_count FROM public.readmodel_conversation_global_stage s
 JOIN public.readmodel_conversation_global b USING(organization_id,device_id,source,tool,provider,initial_key)
 WHERE s.organization_id=$1 AND s.device_id=$2 AND s.source='browser' AND s.tool='chrome' AND s.provider='chatgpt.com' AND s.generation=b.staged_generation AND s.side=$3 AND s.raw_count>0
 ), actual AS (
 SELECT b.* FROM previous b WHERE NOT EXISTS(SELECT 1 FROM replacement r WHERE r.initial_key=b.initial_key)
 UNION ALL SELECT r.initial_key,r.first_at,r.raw_count,r.message_raw_count FROM replacement r WHERE r.raw_count>0
 ) SELECT count(*) FROM expected e FULL JOIN actual a USING(initial_key)
 WHERE e.initial_key IS NULL OR a.initial_key IS NULL OR (e.first_at,e.raw_count,e.message_raw_count) IS DISTINCT FROM (a.first_at,a.raw_count,a.message_raw_count)`, p.org, p.device, side).Scan(&mismatch); err != nil || mismatch != 0 {
		t.Fatal("canonical replacement differs from the independent retained-source oracle", mismatch, err)
	}
}

func TestConversationGlobalOverlayReplacesDeletedKeysAndCorrelationOnlyMoves(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3).Add(8 * time.Hour)
	next := at.Add(24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	prepareFixtureFactDay(t, p.admin, next)
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, at, "prompt", "synthetic-overlay-alias", "")
	seedGlobalSource(t, p, tx, 2, next, "navigation", "synthetic-overlay-alias", "synthetic-overlay-z")
	seedGlobalSource(t, p, tx, 3, next.Add(time.Hour), "response", "", "synthetic-overlay-z")
	seedGlobalSource(t, p, tx, 4, next.Add(2*time.Hour), "prompt", "", "synthetic-overlay-gone")
	seedGlobalSource(t, p, tx, 5, next.Add(3*time.Hour), "navigation", "", "synthetic-overlay-navigation")
	seedGlobalSource(t, p, tx, 8, at.Add(time.Hour), "prompt", "", "synthetic-overlay-days")
	seedGlobalSource(t, p, tx, 9, next.Add(time.Hour+time.Minute), "response", "", "synthetic-overlay-days")
	seedGlobalSource(t, p, tx, 10, at.Add(5*time.Minute), "prompt", "synthetic-overlay-untouched", "")
	seedGlobalSource(t, p, tx, 11, at.Add(6*time.Minute), "navigation", "synthetic-overlay-untouched", "synthetic-overlay-z")
	seedGlobalSource(t, p, tx, 12, at.Add(5*time.Minute), "prompt", "", "")
	for _, hour := range []time.Time{at, at.Add(time.Hour), next, next.Add(time.Hour), next.Add(2 * time.Hour), next.Add(3 * time.Hour)} {
		publishGlobalSource(t, p, tx, hour)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1;
 UPDATE public.shadow_events SET conversation_id='synthetic-overlay-a' WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000002';
 DELETE FROM public.shadow_events WHERE organization_id=$1 AND id IN ('d7820000-0000-4000-8000-000000000004','d7820000-0000-4000-8000-000000000008');
 UPDATE public.shadow_events SET kind='prompt' WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000005'`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	seedGlobalSource(t, p, tx, 6, next.Add(4*time.Hour), "prompt", "synthetic-overlay-fresh", "")
	seedGlobalSource(t, p, tx, 7, next.Add(4*time.Hour+time.Minute), "response", "synthetic-overlay-fresh", "")
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := p.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true); LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	assertRawOverlaySourceOracle(t, p, tx, 0)
	assertCanonicalOverlaySourceOracle(t, p, tx, 0)
	assertOverlayNeighborsSourceOracle(t, p, tx)
	var valid bool
	if err := tx.QueryRow(ctx, `WITH r AS MATERIALIZED (SELECT * FROM public.conversation_global_raw_overlay($1,$2,'browser','chrome','chatgpt.com'))
 SELECT count(*)=7
 AND count(*) FILTER(WHERE initial_key='corr:synthetic-overlay-alias' AND previous_normalized_key='conv:synthetic-overlay-z' AND normalized_key='conv:synthetic-overlay-a' AND first_at=$3)=1
 AND count(*) FILTER(WHERE initial_key='conv:synthetic-overlay-gone' AND previous_head_count=1 AND head_count=0 AND normalized_key IS NULL AND first_at IS NULL)=1
 AND count(*) FILTER(WHERE initial_key='corr:synthetic-overlay-fresh' AND previous_head_count=0 AND head_count=1 AND message_head_count=1)=1
 AND count(*) FILTER(WHERE initial_key='conv:synthetic-overlay-days' AND previous_head_count=2 AND head_count=1 AND first_at=$4)=1
 AND count(*) FILTER(WHERE initial_key='conv:synthetic-overlay-navigation' AND previous_message_head_count=0 AND message_head_count=1)=1 FROM r`, p.org, p.device, at, next.Add(time.Hour+time.Minute)).Scan(&valid); err != nil || !valid {
		t.Fatal("raw overlay omitted a deletion, remote alias, navigation change or hourly membership", valid, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	tx = beginConversationRawStateWork(t, p)
	for _, hour := range []time.Time{at.Add(time.Hour), next, next.Add(2 * time.Hour), next.Add(3 * time.Hour), next.Add(4 * time.Hour)} {
		publishGlobalSource(t, p, tx, hour)
	}
	var changes int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_raw_overlay($1,$2,'browser','chrome','chatgpt.com')`, p.org, p.device).Scan(&changes); err != nil || changes != 0 {
		t.Fatal("fully published hours still produced replacement states", changes, err)
	}
	assertGlobalSourceOracle(t, p, tx, 0, nil)
	assertOverlayNeighborsSourceOracle(t, p, tx)
}

func assertOverlayNeighborsSourceOracle(t *testing.T, p *projectionFixture, tx pgx.Tx) {
	t.Helper()
	var mismatch int
	if err := tx.QueryRow(context.Background(), `WITH source AS MATERIALIZED (
 SELECT e.* FROM public.shadow_events e WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source='browser' AND e.tool='chrome' AND e.provider='chatgpt.com'
 ), links AS (
 SELECT correlation_id,min(conversation_id) AS conversation_id FROM source WHERE correlation_id<>'' AND conversation_id<>'' GROUP BY correlation_id
 ), members AS (
 SELECT CASE WHEN e.conversation_id<>'' THEN 'conv:'||e.conversation_id WHEN e.correlation_id<>'' THEN 'corr:'||e.correlation_id ELSE 'event:'||e.id::text END AS initial_key,
 CASE WHEN e.conversation_id<>'' THEN 'conv:'||e.conversation_id WHEN e.correlation_id<>'' THEN coalesce('conv:'||l.conversation_id,'corr:'||e.correlation_id) ELSE 'event:'||e.id::text END AS normalized_key,
 min(e.occurred_at) AS first_at,bool_or(e.kind IN ('prompt','response')) AS messages FROM source e LEFT JOIN links l USING(correlation_id)
 WHERE NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='') GROUP BY 1,2
 ), points AS MATERIALIZED (
 SELECT normalized_key AS initial_key,min(first_at) AS first_at,count(*)::bigint AS raw_count,count(*) FILTER(WHERE messages)::bigint AS message_raw_count
 FROM members GROUP BY normalized_key
 ), boundaries AS (
 SELECT p.first_at+v.offset_at AS at,p.initial_key AS key,d.direction FROM points p
 CROSS JOIN (VALUES(interval '-1 microsecond'),(interval '0'),(interval '1 microsecond')) v(offset_at) CROSS JOIN (VALUES(-1),(1))d(direction)
 UNION ALL SELECT p.first_at,p.initial_key,d.direction FROM points p CROSS JOIN (VALUES(-1),(1))d(direction)
 ), batch AS MATERIALIZED (
 SELECT jsonb_agg(jsonb_build_object('at',at,'key',key,'direction',direction) ORDER BY md5(key||at::text||direction::text)) AS requests FROM boundaries
 ), requests AS MATERIALIZED (
 SELECT r.ordinality::integer AS request_index,(r.value->>'at')::timestamptz AS at,r.value->>'key' AS key,(r.value->>'direction')::integer AS direction
 FROM batch b CROSS JOIN LATERAL jsonb_array_elements(b.requests) WITH ORDINALITY r(value,ordinality)
 ), expected AS (
 SELECT r.request_index,p.* FROM requests r CROSS JOIN LATERAL (
 SELECT p.* FROM points p WHERE p.message_raw_count>0 AND
 ((r.direction=1 AND (p.first_at,p.initial_key)>(r.at,r.key)) OR (r.direction=-1 AND (p.first_at,p.initial_key)<(r.at,r.key)))
 ORDER BY CASE WHEN r.direction=1 THEN p.first_at END,CASE WHEN r.direction=1 THEN p.initial_key END,
 CASE WHEN r.direction=-1 THEN p.first_at END DESC,CASE WHEN r.direction=-1 THEN p.initial_key END DESC LIMIT 1) p
 ), actual AS MATERIALIZED (
 SELECT n.* FROM batch b CROSS JOIN LATERAL public.conversation_global_overlay_neighbors($1,$2,'browser','chrome','chatgpt.com',b.requests) n
 ), neighbor_errors AS (
 SELECT count(*) AS count FROM expected e FULL JOIN actual a USING(request_index)
 WHERE e.request_index IS NULL OR a.request_index IS NULL OR (e.initial_key,e.first_at,e.raw_count,e.message_raw_count)
 IS DISTINCT FROM (a.initial_key,a.first_at,a.raw_count,a.message_raw_count)
 ), ordered_points AS (
 SELECT p.initial_key,lead(p.initial_key) OVER(ORDER BY p.first_at,p.initial_key) AS next_key FROM points p WHERE p.message_raw_count>0
 ), expected_keys AS (
 SELECT p.initial_key,CASE WHEN o.initial_key NOT LIKE 'conv:%' AND o.next_key LIKE 'conv:%' THEN o.next_key ELSE p.initial_key END AS group_key,p.first_at
 FROM points p LEFT JOIN ordered_points o USING(initial_key)
 ), actual_keys AS MATERIALIZED (
 SELECT * FROM public.conversation_global_overlay_keys($1,$2,'browser','chrome','chatgpt.com',
 ARRAY(SELECT initial_key FROM points UNION ALL SELECT 'conv:synthetic-missing-key'))
 ), key_errors AS (
 SELECT count(*) AS count FROM expected_keys e FULL JOIN actual_keys a USING(initial_key)
 WHERE e.initial_key IS NULL OR a.initial_key IS NULL OR (e.group_key,e.first_at) IS DISTINCT FROM (a.group_key,a.first_at)
 ), expected_members AS (
 SELECT e.initial_key,e.group_key,m.initial_key AS raw_key,m.first_at FROM expected_keys e JOIN members m ON m.normalized_key=e.initial_key
 ), actual_members AS MATERIALIZED (
 SELECT v.mode,m.* FROM (VALUES(1),(2))v(mode)
 CROSS JOIN LATERAL public.conversation_global_overlay_map($1,$2,'browser','chrome','chatgpt.com',
 ARRAY(SELECT initial_key FROM points UNION ALL SELECT 'conv:synthetic-missing-key'),v.mode) m
 ), expanded_expected AS (
 SELECT v.mode,e.* FROM (VALUES(1),(2))v(mode) CROSS JOIN expected_members e
 ), member_errors AS (
 SELECT count(*) AS count FROM expanded_expected e FULL JOIN actual_members a USING(mode,raw_key)
 WHERE e.raw_key IS NULL OR a.raw_key IS NULL OR (e.initial_key,e.group_key,e.first_at) IS DISTINCT FROM (a.initial_key,a.group_key,a.first_at)
 ) SELECT n.count+k.count+m.count FROM neighbor_errors n CROSS JOIN key_errors k CROSS JOIN member_errors m`, p.org, p.device).Scan(&mismatch); err != nil || mismatch != 0 {
		t.Fatal("overlay neighbors, forward groups or raw members differ from the independent retained-source oracle", mismatch, err)
	}
}

func TestConversationGlobalOverlayForwardGroupsPreserveNavigationAndOneHopRecovery(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-72 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, at, "navigation", "synthetic-forward-navigation", "")
	seedGlobalSource(t, p, tx, 2, at.Add(time.Minute), "prompt", "synthetic-forward-first", "")
	seedGlobalSource(t, p, tx, 3, at.Add(2*time.Minute), "prompt", "synthetic-forward-second", "")
	seedGlobalSource(t, p, tx, 4, at.Add(3*time.Minute), "response", "", "synthetic-forward-target")
	seedGlobalSource(t, p, tx, 5, at.Add(4*time.Minute), "navigation", "", "synthetic-forward-navigation-only")
	seedGlobalSource(t, p, tx, 6, at.Add(5*time.Minute), "prompt", "synthetic-forward-last", "")
	publishGlobalSource(t, p, tx, at)
	assertOverlayNeighborsSourceOracle(t, p, tx)
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.conversation_global_overlay_map($1,$2,'browser','chrome','chatgpt.com',ARRAY['corr:synthetic-forward-second'],1))=0
 AND (SELECT count(*)=2 AND bool_and(group_key='conv:synthetic-forward-target') FROM public.conversation_global_overlay_map($1,$2,'browser','chrome','chatgpt.com',ARRAY['corr:synthetic-forward-second'],2))
 AND (SELECT count(*)=1 AND bool_and(group_key=initial_key) FROM public.conversation_global_overlay_map($1,$2,'browser','chrome','chatgpt.com',ARRAY['corr:synthetic-forward-navigation'],1))`, p.org, p.device).Scan(&valid); err != nil || !valid {
		t.Fatal("inverse and selected-group projection changed orphan or navigation membership", valid, err)
	}
	if err := tx.QueryRow(ctx, `WITH mapped AS MATERIALIZED (
 SELECT * FROM public.conversation_global_overlay_keys($1,$2,'browser','chrome','chatgpt.com',
 ARRAY['corr:synthetic-forward-first','corr:synthetic-forward-second','corr:synthetic-forward-navigation','conv:synthetic-forward-navigation-only','corr:synthetic-forward-last','conv:synthetic-missing-key'])
 ) SELECT count(*)=5
 AND count(*) FILTER(WHERE initial_key='corr:synthetic-forward-second' AND group_key='conv:synthetic-forward-target')=1
 AND count(*) FILTER(WHERE initial_key<>'corr:synthetic-forward-second' AND group_key=initial_key)=4 FROM mapped`, p.org, p.device).Scan(&valid); err != nil || !valid {
		t.Fatal("forward grouping changed navigation-only keys or attached an orphan chain transitively", valid, err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1;
 DELETE FROM public.shadow_events WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000003'`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	assertOverlayNeighborsSourceOracle(t, p, tx)
	if err := tx.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(initial_key='corr:synthetic-forward-first' AND group_key='conv:synthetic-forward-target')
 FROM public.conversation_global_overlay_keys($1,$2,'browser','chrome','chatgpt.com',ARRAY['corr:synthetic-forward-first','corr:synthetic-forward-second'])`, p.org, p.device).Scan(&valid); err != nil || !valid {
		t.Fatal("forward grouping ignored a deleted neighboring thread before publication", valid, err)
	}
	publishGlobalSource(t, p, tx, at)
	assertOverlayNeighborsSourceOracle(t, p, tx)
}

func TestConversationGlobalOverlayForwardGroupsReuseOneFrameAcrossLongKeyBatches(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3).Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seed := beginConversationRawStateWork(t, p)
	keyPrefix := "synthetic-forward-" + strings.Repeat("x", 3900)
	keys := make([]string, 0, 129)
	for n := 1; n <= 129; n++ {
		alias := fmt.Sprintf("%s-%03d", keyPrefix, n)
		keys = append(keys, "corr:"+alias)
		seedGlobalSource(t, p, seed, n, at.Add(time.Duration(n)*time.Minute), "prompt", alias, "")
	}
	seedGlobalSource(t, p, seed, 130, at.Add(3*time.Hour), "response", "", "synthetic-forward-target")
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := p.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true); LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	const sourceReads = `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'shadow_events_d%'`
	var before, after int64
	if err = tx.QueryRow(ctx, sourceReads).Scan(&before); err != nil {
		t.Fatal(err)
	}
	var valid bool
	if err = tx.QueryRow(ctx, `SELECT count(*)=129
 AND count(*) FILTER(WHERE initial_key=$4 AND group_key='conv:synthetic-forward-target')=1
 AND count(*) FILTER(WHERE initial_key<>$4 AND group_key=initial_key)=128
 FROM public.conversation_global_overlay_keys($1,$2,'browser','chrome','chatgpt.com',$3)`, p.org, p.device, keys, keys[128]).Scan(&valid); err != nil || !valid {
		t.Fatal("forward grouping lost a long-key batch or attached orphan chains transitively", valid, err)
	}
	if err = tx.QueryRow(ctx, sourceReads).Scan(&after); err != nil || after-before > 140 {
		t.Fatal("forward grouping reconstructed source for each long-key batch", after-before, err)
	}
	before = after
	if err = tx.QueryRow(ctx, `SELECT count(*)=130
 AND count(*) FILTER(WHERE group_key='conv:synthetic-forward-target')=2
 AND count(*) FILTER(WHERE group_key<>'conv:synthetic-forward-target' AND group_key=initial_key)=128
 FROM public.conversation_global_overlay_map($1,$2,'browser','chrome','chatgpt.com',$3,2)`, p.org, p.device, keys).Scan(&valid); err != nil || !valid {
		t.Fatal("selected-group projection lost a long-key batch or absorbed an orphan chain", valid, err)
	}
	if err = tx.QueryRow(ctx, sourceReads).Scan(&after); err != nil || after-before > 140 {
		t.Fatal("selected-group projection reconstructed source for its mapping or member batches", after-before, err)
	}
	for mode := 0; mode <= 2; mode++ {
		before = after
		requestedKey := keys[128]
		expectedRows := 256
		if mode == 1 {
			requestedKey = "conv:synthetic-forward-target"
		}
		if mode != 0 {
			expectedRows = 512
		}
		if err = tx.QueryRow(ctx, `SELECT count(*)=$5 AND count(DISTINCT request_index)=256
 AND bool_and(request_index BETWEEN 1 AND 256 AND group_key='conv:synthetic-forward-target'
 AND CASE WHEN $4::integer=0 THEN raw_key IS NULL ELSE raw_key IS NOT NULL END)
 FROM public.conversation_global_bulk_map($1,array_fill($2::uuid,ARRAY[256]),array_fill('browser'::text,ARRAY[256]),
 array_fill('chrome'::text,ARRAY[256]),array_fill('chatgpt.com'::text,ARRAY[256]),
 (SELECT jsonb_agg(jsonb_build_array($3::text)) FROM generate_series(1,256)),$4)`, p.org, p.device, requestedKey, mode, expectedRows).Scan(&valid); err != nil || !valid {
			t.Fatal("bulk mapping lost original request indexes, members or mode semantics", mode, valid, err)
		}
		if err = tx.QueryRow(ctx, sourceReads).Scan(&after); err != nil || after-before > 140 {
			t.Fatal("bulk mapping reconstructed source separately for duplicate scopes", mode, after-before, err)
		}
	}
	var markers int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND family='shadow' AND (dirty_models&2)=2`, p.org, p.device).Scan(&markers); err != nil || markers != 4 {
		t.Fatal("forward grouping changed or acknowledged its pending source hours", markers, err)
	}
}

func TestConversationGlobalOverlayBulkKeepsScopesAndOriginalRequestIndexes(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3).Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seed := beginConversationRawStateWork(t, p)
	if _, err := seed.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector,correlation_id,conversation_id)
 SELECT $1,$2,('d7820000-0000-4000-8000-'||lpad((s.n*2+e.minute_offset)::text,12,'0'))::uuid,$3::timestamptz+e.minute_offset*interval '1 minute',
 CASE WHEN e.minute_offset=0 THEN 'prompt' ELSE 'response' END,s.provider,'browser',s.tool,'observed',1,1,'unknown','conversation',
 CASE WHEN e.minute_offset=0 THEN 'synthetic-bulk-opening' ELSE '' END,CASE WHEN e.minute_offset=1 THEN s.target ELSE '' END
 FROM (VALUES(1,'chrome','chatgpt.com','synthetic-bulk-chrome'),(2,'firefox','chatgpt.com','synthetic-bulk-firefox'),(3,'chrome','chat.openai.com','synthetic-bulk-alias'))s(n,tool,provider,target)
 CROSS JOIN (VALUES(0),(1))e(minute_offset)`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := p.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true); LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	const stats = `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'shadow_events_d%'`
	tools := make([]string, 193)
	providers := make([]string, 193)
	targets := make([]string, 193)
	for n := range tools {
		tools[n] = []string{"chrome", "firefox", "chrome"}[n%3]
		providers[n] = []string{"chatgpt.com", "chatgpt.com", "chat.openai.com"}[n%3]
		targets[n] = []string{"conv:synthetic-bulk-chrome", "conv:synthetic-bulk-firefox", "conv:synthetic-bulk-alias"}[n%3]
	}
	for mode := 0; mode <= 2; mode++ {
		keySets := make([][]string, 193)
		for n := range keySets {
			keySets[n] = []string{}
			if n < 192 {
				key := "corr:synthetic-bulk-opening"
				if mode == 1 {
					key = targets[n]
				}
				keySets[n] = []string{key}
			}
		}
		encoded, err := json.Marshal(keySets)
		if err != nil {
			t.Fatal(err)
		}
		var before, after int64
		if err = tx.QueryRow(ctx, stats).Scan(&before); err != nil {
			t.Fatal(err)
		}
		rows := 192
		if mode != 0 {
			rows = 384
		}
		var valid bool
		if err = tx.QueryRow(ctx, `SELECT count(*)=$8 AND count(DISTINCT request_index)=192
 AND bool_and(request_index BETWEEN 1 AND 192 AND group_key=($5::text[])[request_index])
 FROM public.conversation_global_bulk_map($1,array_fill($2::uuid,ARRAY[193]),array_fill('browser'::text,ARRAY[193]),$3,$4,$6,$7)`,
			p.org, p.device, tools, providers, targets, string(encoded), mode, rows).Scan(&valid); err != nil || !valid {
			t.Fatal("bulk dispatcher mixed tool/provider scopes or request identities", mode, valid, err)
		}
		if err = tx.QueryRow(ctx, stats).Scan(&after); err != nil || after-before > 24 {
			t.Fatal("bulk dispatcher repeated source reconstruction for duplicate requests", mode, after-before, err)
		}
	}
}

func TestConversationGlobalOverlayMembersSeekPastLargeOrdinaryAndStagedHistory(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1095)
	at := time.Now().UTC().Truncate(time.Hour).Add(-72 * time.Hour)
	tx := beginConversationRawStateWork(t, p)
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE;
 DELETE FROM public.readmodel_work WHERE organization_id=$1;
 INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count)
 SELECT $1,$2,'browser','chrome','chatgpt.com','conv:synthetic-member-noise-'||lpad(n::text,6,'0'),'conv:synthetic-member-noise-'||lpad(n::text,6,'0'),$3::timestamptz+n*interval '1 hour',1,1 FROM generate_series(1,20000)n;
 INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,first_at,1,1 FROM public.readmodel_conversation_raw WHERE organization_id=$1;
 INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count)
 SELECT $1,$2,'browser','chrome','chatgpt.com','corr:synthetic-member-target-'||n,'conv:synthetic-member-target',$4::timestamptz+n*interval '1 microsecond',1,1 FROM generate_series(1,4)n;
 INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count)
 VALUES($1,$2,'browser','chrome','chatgpt.com','conv:synthetic-member-target',$4::timestamptz+interval '1 microsecond',4,4)`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, base, at); err != nil {
		t.Fatal(err)
	}
	const stats = `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'readmodel_conversation_raw%' OR relname LIKE 'readmodel_conversation_global%'`
	for _, phase := range []string{"ordinary", "preparing", "committed"} {
		if phase == "preparing" {
			if _, err := tx.Exec(ctx, `UPDATE public.readmodel_conversation_raw SET staged_generation=17 WHERE organization_id=$1;
 INSERT INTO public.readmodel_conversation_raw_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,normalized_key,first_at,head_count,message_head_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,17,side,normalized_key,first_at,head_count,message_head_count
 FROM public.readmodel_conversation_raw CROSS JOIN generate_series(0,1)s(side) WHERE organization_id=$1;
 INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',date_trunc('day',now(),'UTC')-interval '2000 days')`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
				t.Fatal(err)
			}
		} else if phase == "committed" {
			if _, err := tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
				t.Fatal(err)
			}
		}
		var before, after int64
		if err := tx.QueryRow(ctx, stats).Scan(&before); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT count(*)=4 AND bool_and(initial_key='conv:synthetic-member-target' AND group_key=initial_key AND raw_key LIKE 'corr:synthetic-member-target-%' AND first_at>$3)
 FROM public.conversation_global_overlay_map($1,$2,'browser','chrome','chatgpt.com',ARRAY['conv:synthetic-member-target'],1)`, p.org, p.device, at).Scan(&valid); err != nil || !valid {
			t.Fatal("membership selected another key or retirement side", phase, valid, err)
		}
		elapsed := time.Since(started)
		if err := tx.QueryRow(ctx, stats).Scan(&after); err != nil || after-before > 256 {
			t.Fatal("membership scanned unrelated retained or staged history", phase, after-before, err)
		}
		t.Logf("membership_raw_roots=20004 requested_members=4 phase=%s metadata_read_tuples=%d elapsed=%s logical_fixture_only=true", phase, after-before, elapsed)
	}
}

func TestConversationGlobalOverlayMembersBoundCompleteResultsAndRejectMissingState(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-72 * time.Hour)
	tx := beginConversationRawStateWork(t, p)
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE;
 DELETE FROM public.readmodel_work WHERE organization_id=$1;
 INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count)
 SELECT $1,$2,'browser','chrome','chatgpt.com','corr:synthetic-member-'||n,'conv:synthetic-member-target',$3::timestamptz+n*interval '1 microsecond',1,1 FROM generate_series(1,4097)n;
 INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count)
 VALUES($1,$2,'browser','chrome','chatgpt.com','conv:synthetic-member-target',$3::timestamptz+interval '1 microsecond',4097,4097);
 SAVEPOINT oversized_members`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	const query = `SELECT count(*) FROM public.conversation_global_overlay_map($1,$2,'browser','chrome','chatgpt.com',ARRAY['conv:synthetic-member-target'],1)`
	var count int
	err := tx.QueryRow(ctx, query, p.org, p.device).Scan(&count)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "54000" || failure.ConstraintName != "milvago_conversation_global_backlog" {
		t.Fatal("oversized membership was accepted or truncated", count, err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT oversized_members; RELEASE SAVEPOINT oversized_members;
 DELETE FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND initial_key='corr:synthetic-member-4097';
 UPDATE public.readmodel_conversation_global SET raw_count=4096,message_raw_count=4096 WHERE organization_id=$1`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	if err = tx.QueryRow(ctx, query, p.org, p.device).Scan(&count); err != nil || count != 4096 {
		t.Fatal("membership omitted records at its full allowed boundary", count, err)
	}
	if _, err = tx.Exec(ctx, `SAVEPOINT oversized_bulk_members`); err != nil {
		t.Fatal(err)
	}
	err = tx.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_bulk_map($1,ARRAY[$2::uuid,$2::uuid],ARRAY['browser','browser'],
 ARRAY['chrome','chrome'],ARRAY['chatgpt.com','chatgpt.com'],'[["conv:synthetic-member-target"],["conv:synthetic-member-target"]]'::jsonb,1)`, p.org, p.device).Scan(&count)
	if !errors.As(err, &failure) || failure.Code != "54000" || failure.ConstraintName != "milvago_conversation_global_backlog" {
		t.Fatal("bulk membership returned a partial output beyond its total cap", count, err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT oversized_bulk_members; RELEASE SAVEPOINT oversized_bulk_members`); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{
		`UPDATE public.readmodel_conversation_global SET raw_count=4095,message_raw_count=4095 WHERE organization_id=$1`,
		`UPDATE public.readmodel_conversation_raw SET staged_generation=1 WHERE organization_id=$1 AND initial_key='corr:synthetic-member-1'`,
	} {
		if _, err = tx.Exec(ctx, `SAVEPOINT incomplete_members`); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, mutation, p.org); err != nil {
			t.Fatal(err)
		}
		err = tx.QueryRow(ctx, query, p.org, p.device).Scan(&count)
		if !errors.As(err, &failure) || failure.Code != "55000" {
			t.Fatal("membership accepted missing raw state or incompatible canonical counts", count, err)
		}
		if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT incomplete_members; RELEASE SAVEPOINT incomplete_members`); err != nil {
			t.Fatal(err)
		}
	}
	var unchanged bool
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1)=4096
 AND (SELECT raw_count=4096 AND message_raw_count=4096 FROM public.readmodel_conversation_global WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1)`, p.org).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("membership reads changed the model or queue", unchanged, err)
	}
}

func TestConversationGlobalOverlayForwardGroupsRejectInvalidKeysAndKeepFramesPrivate(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		t.Fatal(err)
	}
	expect := func(query, code string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT forward_guard`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, query, args...)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("private forward reader accepted invalid keys, scope or frame", code, err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT forward_guard; RELEASE SAVEPOINT forward_guard`); err != nil {
			t.Fatal(err)
		}
	}
	const forward = `SELECT count(*) FROM public.conversation_global_overlay_keys($1,$2,'browser','chrome','chatgpt.com',$3)`
	expect(forward, "55000", p.org, p.device, []string{"conv:synthetic-forward-missing"})
	const bulk = `SELECT count(*) FROM public.conversation_global_bulk_map($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],$3,$4)`
	expect(bulk, "55000", p.org, p.device, `[["conv:synthetic-forward-missing"]]`, 0)
	expect(`SELECT * FROM public.conversation_global_bulk_map($1,ARRAY[$2::uuid,$2::uuid],ARRAY['browser','browser'],ARRAY['chrome','chrome'],ARRAY['chatgpt.com','chatgpt.com'],
 '[["conv:synthetic-forward-missing"],["data:image/synthetic"]]'::jsonb,0)`, "22023", p.org, p.device)
	const membership = `SELECT count(*) FROM public.conversation_global_overlay_map($1,$2,'browser','chrome','chatgpt.com',$3,$4)`
	expect(membership, "55000", p.org, p.device, []string{"conv:synthetic-forward-missing"}, 1)
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	expect(forward, "42501", "4c410000-0000-4000-8000-000000000999", p.device, []string{"conv:synthetic-forward-missing"})
	expect(bulk, "42501", "4c410000-0000-4000-8000-000000000999", p.device, `[["conv:synthetic-forward-missing"]]`, 0)
	for _, sets := range []string{`{}`, `[null]`, `[[] , []]`, `[[null]]`, `[[{"image":"synthetic"}]]`, `[["data:image/synthetic"]]`} {
		expect(bulk, "22023", p.org, p.device, sets, 0)
	}
	expect(bulk, "22023", p.org, p.device, `[["conv:synthetic-forward-missing"]]`, 3)
	expect(`SELECT * FROM public.conversation_global_bulk_map($1,array_fill($2::uuid,ARRAY[1],ARRAY[0]),ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[["conv:synthetic"]]'::jsonb,0)`, "22023", p.org, p.device)
	expect(`SELECT * FROM public.conversation_global_bulk_map($1,ARRAY[$2::uuid,$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[["conv:synthetic"]]'::jsonb,0)`, "22023", p.org, p.device)
	expect(`SELECT * FROM public.conversation_global_bulk_map($1,array_fill($2::uuid,ARRAY[257]),array_fill('browser'::text,ARRAY[257]),array_fill('chrome'::text,ARRAY[257]),array_fill('chatgpt.com'::text,ARRAY[257]),
 (SELECT jsonb_agg(jsonb_build_array('conv:synthetic')) FROM generate_series(1,257)),0)`, "22023", p.org, p.device)
	expect(`SELECT * FROM public.conversation_global_bulk_map($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],jsonb_build_array(to_jsonb(array_fill('conv:synthetic'::text,ARRAY[257]))),0)`, "22023", p.org, p.device)
	expect(`SELECT * FROM public.conversation_global_bulk_map($1,array_fill($2::uuid,ARRAY[17]),array_fill('browser'::text,ARRAY[17]),array_fill('chrome'::text,ARRAY[17]),array_fill('chatgpt.com'::text,ARRAY[17]),
 (SELECT jsonb_agg(to_jsonb(array_fill('conv:synthetic'::text,ARRAY[256]))) FROM generate_series(1,17)),0)`, "54000", p.org, p.device)
	expect(membership, "42501", "4c410000-0000-4000-8000-000000000999", p.device, []string{"conv:synthetic-forward-missing"}, 1)
	expect(membership, "22023", p.org, p.device, []string{"conv:synthetic-forward-missing"}, 0)
	expect(membership, "22023", p.org, p.device, []string{"conv:synthetic-forward-missing"}, 3)
	expect(`SELECT * FROM public.conversation_global_overlay_keys($1,$2,'browser','chrome','chatgpt.com',ARRAY[NULL::text])`, "22023", p.org, p.device)
	expect(`SELECT * FROM public.conversation_global_overlay_keys($1,$2,'browser','chrome','chatgpt.com',array_fill('conv:synthetic'::text,ARRAY[1],ARRAY[0]))`, "22023", p.org, p.device)
	expect(`SELECT * FROM public.conversation_global_overlay_keys($1,$2,'browser','chrome','chatgpt.com',array_fill('conv:synthetic'::text,ARRAY[257]))`, "22023", p.org, p.device)
	expect(forward, "22023", p.org, p.device, []string{"data:image/synthetic"})
	expect(forward, "22023", p.org, p.device, []string{"conv:" + strings.Repeat("x", 4092)})
	const frameQuery = `SELECT * FROM public.conversation_global_frame_neighbors($1,$2,'browser','chrome','chatgpt.com',
 jsonb_build_array(jsonb_build_object('at',statement_timestamp(),'key','conv:synthetic','direction',1)),$3::jsonb)`
	expect(frameQuery, "22023", p.org, p.device, `{}`)
	expect(`SELECT * FROM public.conversation_global_frame_keys($1,$2,'browser','chrome','chatgpt.com',ARRAY['conv:synthetic'],'{}'::jsonb)`, "22023", p.org, p.device)
	expect(`SELECT * FROM public.conversation_global_frame_raw_members($1,$2,'browser','chrome','chatgpt.com',ARRAY['conv:synthetic'],'{}'::jsonb)`, "22023", p.org, p.device)
	expect(`SELECT * FROM public.conversation_global_frame_raw_members($1,$2,'browser','chrome','chatgpt.com',ARRAY['conv:synthetic'],
 (SELECT jsonb_agg(jsonb_build_object('initial_key','conv:synthetic')) FROM generate_series(1,4097)))`, "22023", p.org, p.device)
	expect(strings.Replace(frameQuery, "$3::jsonb", "jsonb_build_array(repeat('x',8388608))", 1), "22023", p.org, p.device)
	expect(`SELECT * FROM public.conversation_global_frame_neighbors($1,$2,'browser','chrome','chatgpt.com',
 jsonb_build_array(jsonb_build_object('at',statement_timestamp(),'key','conv:synthetic','direction',1)),
 (SELECT jsonb_agg(jsonb_build_object('initial_key','conv:synthetic')) FROM generate_series(1,8193)))`, "22023", p.org, p.device)
	var count int
	if err = tx.QueryRow(ctx, forward, p.org, p.device, []string{"conv:synthetic-forward-missing"}).Scan(&count); err != nil || count != 0 {
		t.Fatal("forward reader invented a missing canonical point", count, err)
	}
	functions := []string{
		"public.conversation_global_frame_neighbors(uuid,uuid,text,text,text,jsonb,jsonb)",
		"public.validate_conversation_global_neighbor_requests(uuid,uuid,text,text,text,jsonb)",
		"public.conversation_global_overlay_keys(uuid,uuid,text,text,text,text[])",
		"public.conversation_global_frame_keys(uuid,uuid,text,text,text,text[],jsonb)",
		"public.conversation_global_frame_raw_members(uuid,uuid,text,text,text,text[],jsonb)",
		"public.conversation_global_frame_map(uuid,uuid,text,text,text,text[],integer,jsonb,jsonb)",
		"public.conversation_global_overlay_map(uuid,uuid,text,text,text,text[],integer)",
		"public.conversation_global_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,integer)",
	}
	for _, signature := range functions {
		var private bool
		if err = tx.QueryRow(ctx, `SELECT NOT has_function_privilege($1,$3,'EXECUTE') AND NOT has_function_privilege($2,$3,'EXECUTE')`, p.a.config.RuntimeRole, "milvago_projector", signature).Scan(&private); err != nil || !private {
			t.Fatal("private frame or mapping escaped owner-only execution", signature, private, err)
		}
		if _, err = tx.Exec(ctx, `SAVEPOINT unexpected_forward_grant; GRANT EXECUTE ON FUNCTION `+signature+` TO milvago_lookup`); err != nil {
			t.Fatal(err)
		}
		err = initializeConversationGlobalRawOverlay(ctx, tx, p.a.config.RuntimeRole, "milvago_projector")
		if err == nil || !strings.Contains(err.Error(), "raw overlay has incompatible ownership or privileges") {
			t.Fatal("initializer accepted an unexpected private frame or mapping grant", signature, err)
		}
		if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT unexpected_forward_grant; RELEASE SAVEPOINT unexpected_forward_grant`); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConversationGlobalOverlaySourceHeadersPruneUnrelatedLeafAndValidateHours(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3).Add(8 * time.Hour)
	unrelated := at.AddDate(0, 0, -60)
	prepareFixtureFactDay(t, p.admin, at)
	prepareFixtureFactDay(t, p.admin, unrelated)
	seed := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, seed, 1, at, "prompt", "", "synthetic-header-hour")
	seedGlobalSource(t, p, seed, 2, at.Add(90*time.Minute), "response", "", "synthetic-header-hour")
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	holder, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `LOCK TABLE ONLY `+pgx.Identifier{"milvago_storage", "shadow_events_d" + unrelated.UTC().Format("20060102")}.Sanitize()+` IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	work, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, err := p.admin.BeginTx(work, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(work, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(work, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	expect := func(query, code string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(work, `SAVEPOINT header_guard`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(work, query, args...)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("source header reader accepted an invalid scope or hour frame", code, err)
		}
		if _, err := tx.Exec(work, `ROLLBACK TO SAVEPOINT header_guard; RELEASE SAVEPOINT header_guard`); err != nil {
			t.Fatal(err)
		}
	}
	query := `SELECT count(*) FROM public.conversation_global_hour_headers($1,$2,'browser','chrome','chatgpt.com',$3)`
	expect(query, "55000", p.org, p.device, []time.Time{at})
	if _, err = tx.Exec(work, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err = tx.QueryRow(work, query, p.org, p.device, []time.Time{at}).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("source hour read touched an unrelated locked leaf or hour", rows, err)
	}
	for _, hours := range [][]time.Time{{}, {at, at}, {at.Add(time.Minute)}, {at, at.Add(24 * time.Hour)}} {
		expect(query, "22023", p.org, p.device, hours)
	}
	expect(`SELECT * FROM public.conversation_global_hour_headers($1,$2,'browser','chrome','chatgpt.com',ARRAY[NULL::timestamptz])`, "22023", p.org, p.device)
	expect(`SELECT * FROM public.conversation_global_hour_headers($1,$2,'browser','chrome','chatgpt.com',ARRAY['infinity'::timestamptz])`, "22023", p.org, p.device)
	expect(`SELECT * FROM public.conversation_global_hour_headers($1,$2,'browser','chrome','chatgpt.com',array_fill($3::timestamptz,ARRAY[1],ARRAY[0]))`, "22023", p.org, p.device, at)
	expect(query, "42501", "4c410000-0000-4000-8000-000000000999", p.device, []time.Time{at})
	neighborQuery := `SELECT count(*) FROM public.conversation_global_overlay_neighbors($1,$2,'browser','chrome','chatgpt.com',$3::jsonb)`
	for _, frame := range []string{
		`{}`, `[]`, `[null]`, `[1]`, `[{}]`,
		`[{"at":"2026-01-01T00:00:00Z","key":"conv:synthetic","direction":0}]`,
		`[{"at":"infinity","key":"conv:synthetic","direction":1}]`,
		`[{"at":"2026-01-01T00:00:00Z","key":"conv:synthetic","direction":1,"extra":true}]`,
		`[{"at":"2026-01-01T00:00:00Z","key":null,"direction":1}]`,
	} {
		expect(neighborQuery, "22023", p.org, p.device, frame)
	}
	expect(`SELECT count(*) FROM public.conversation_global_overlay_neighbors($1,$2,'browser','chrome','chatgpt.com',
 (SELECT jsonb_agg(jsonb_build_object('at',$3::timestamptz,'key','conv:synthetic','direction',1)) FROM generate_series(1,257)))`, "22023", p.org, p.device, at)
	const sourceReads = `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'shadow_events_d%'`
	var before, after int64
	if err = tx.QueryRow(work, sourceReads).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err = tx.QueryRow(work, `SELECT count(*) FROM public.conversation_global_overlay_neighbors($1,$2,'browser','chrome','chatgpt.com',
 (SELECT jsonb_agg(jsonb_build_object('at',$3::timestamptz,'key','conv:synthetic','direction',1.0)) FROM generate_series(1,256)))`, p.org, p.device, at.Add(-time.Minute)).Scan(&rows); err != nil || rows != 256 {
		t.Fatal("neighbor batch lost a boundary or rejected the full allowed batch", rows, err)
	}
	if err = tx.QueryRow(work, sourceReads).Scan(&after); err != nil || after-before > 8 {
		t.Fatal("neighbor batch reconstructed source separately for its boundaries", after-before, err)
	}
	var private bool
	if err = tx.QueryRow(work, `SELECT bool_and(NOT has_function_privilege(r.role,f.signature,'EXECUTE')) FROM unnest(ARRAY[$1,'milvago_projector']) r(role)
 CROSS JOIN unnest(ARRAY['public.conversation_global_hour_headers(uuid,uuid,text,text,text,timestamptz[])','public.conversation_global_raw_overlay(uuid,uuid,text,text,text)','public.conversation_global_overlay_frame(uuid,uuid,text,text,text)','public.conversation_global_overlay_neighbors(uuid,uuid,text,text,text,jsonb)']) f(signature)`, p.a.config.RuntimeRole).Scan(&private); err != nil || !private {
		t.Fatal("source/overlay primitives escaped owner-only execution", private, err)
	}
}

func TestConversationGlobalOverlayUsesPreparingAndCommittedVisibleStates(t *testing.T) {
	for _, phase := range []string{"preparing", "committed"} {
		t.Run(phase, func(t *testing.T) {
			p, pool := newConversationGlobalRetirementFixture(t)
			prepareConversationGlobalFixtureWorkIndex(t, p)
			ctx := context.Background()
			setup, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(setup)
			if err = initializeConversationGlobalRawOverlay(ctx, setup, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
				t.Fatal(err)
			}
			if err = setup.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION IF EXISTS public.conversation_global_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,integer),public.conversation_global_overlay_map(uuid,uuid,text,text,text,text[],integer),public.conversation_global_frame_map(uuid,uuid,text,text,text,text[],integer,jsonb,jsonb),public.conversation_global_frame_raw_members(uuid,uuid,text,text,text,text[],jsonb),public.conversation_global_frame_keys(uuid,uuid,text,text,text,text[],jsonb),public.conversation_global_overlay_keys(uuid,uuid,text,text,text,text[]),public.conversation_global_frame_neighbors(uuid,uuid,text,text,text,jsonb,jsonb),public.validate_conversation_global_neighbor_requests(uuid,uuid,text,text,text,jsonb),public.conversation_global_overlay_neighbors(uuid,uuid,text,text,text,jsonb),public.conversation_global_raw_overlay(uuid,uuid,text,text,text),public.conversation_global_hour_headers(uuid,uuid,text,text,text,timestamptz[]),public.conversation_global_overlay_frame(uuid,uuid,text,text,text),public.conversation_global_dirty_days(uuid,uuid),public.conversation_global_dirty_hours(uuid,uuid); DROP INDEX IF EXISTS public.readmodel_work_conversation_device`); err != nil {
					t.Error(err)
				}
			})
			day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
			prepareFixtureFactDay(t, p.admin, day)
			prepareFixtureFactDay(t, p.admin, day.Add(24*time.Hour))
			seed := beginConversationRawStateWork(t, p)
			seedRetirementSource(t, p, seed, day)
			if err = seed.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			publishAndCertifyRetirementFixture(t, p, pool)
			prepared := false
			for n := 0; n < 16; n++ {
				pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 64)
				if err != nil || pass.Waiting {
					t.Fatal(pass, err)
				}
				if pass.Prepared {
					prepared = true
					break
				}
			}
			if !prepared {
				t.Fatal("overlay fixture did not prepare both views")
			}
			side := int16(0)
			if phase == "committed" {
				side = 1
				done := false
				for n := 0; !done && n < 8; n++ {
					done, err = commitConversationGlobalFactDay(ctx, p.admin, day, time.Now().UTC().AddDate(0, 0, -1095), conversationFoldLease)
					if err != nil {
						t.Fatal(err)
					}
				}
				if !done {
					t.Fatal("overlay fixture did not physically commit")
				}
			}
			tx := beginConversationRawStateWork(t, p)
			if _, err = tx.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000004'`, p.org); err != nil {
				t.Fatal(err)
			}
			current := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
			seedGlobalSource(t, p, tx, 101, current, "prompt", "", "synthetic-retire-keep")
			if phase == "committed" {
				if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
 VALUES($1,$2,true,'shadow',$3,2) ON CONFLICT DO NOTHING`, p.org, p.device, day); err != nil {
					t.Fatal(err)
				}
			}
			assertRawOverlaySourceOracle(t, p, tx, side)
			assertCanonicalOverlaySourceOracle(t, p, tx, side)
			assertOverlayNeighborsSourceOracle(t, p, tx)
			var valid bool
			if phase == "preparing" {
				// Replacing one message hour preserves both heads, one message head
				// and the old navigation minimum: no replacement is necessary.
				err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.conversation_global_raw_overlay($1,$2,'browser','chrome','chatgpt.com') WHERE initial_key='conv:synthetic-retire-keep')`, p.org, p.device).Scan(&valid)
			} else {
				err = tx.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(first_at=$3 AND head_count=1 AND message_head_count=1)
 FROM public.conversation_global_raw_overlay($1,$2,'browser','chrome','chatgpt.com') WHERE initial_key='conv:synthetic-retire-keep'`, p.org, p.device, current).Scan(&valid)
			}
			if err != nil || !valid {
				t.Fatal("overlay used the wrong retirement side or resurrected an expired minimum", phase, valid, err)
			}
		})
	}
}

func TestConversationGlobalOverlayBoundsCompleteReplacementSetWithoutMutation(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-72 * time.Hour)
	tx := beginConversationRawStateWork(t, p)
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE;
 DELETE FROM public.readmodel_work WHERE organization_id=$1;
 INSERT INTO public.readmodel_conversation_starts(organization_id,device_id,bucket_start,source,tool,provider,initial_key,first_at,has_messages)
 SELECT $1,$2,$3,'browser','chrome','chatgpt.com','conv:synthetic-overlay-bound-'||n,$3,true FROM generate_series(1,4097)n;
 INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count)
 SELECT $1,$2,'browser','chrome','chatgpt.com','conv:synthetic-overlay-bound-'||n,'conv:synthetic-overlay-bound-'||n,$3,1,1 FROM generate_series(1,4097)n;
 INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count)
 SELECT $1,$2,'browser','chrome','chatgpt.com','conv:synthetic-overlay-bound-'||n,$3,1,1 FROM generate_series(1,4097)n;
 INSERT INTO public.readmodel_conversation_starts(organization_id,device_id,bucket_start,source,tool,provider,initial_key,first_at,has_messages)
 SELECT $1,$2,$3::timestamptz-interval '1 hour','browser',v.tool,v.provider,'conv:synthetic-overlay-bound-1',$3::timestamptz-interval '1 hour',true
 FROM (VALUES('chroma','chatgpt.com'),('chrome-alpha','chatgpt.com'),('chrome','chat.openai.com'))v(tool,provider);
 INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models) VALUES($1,$2,true,'shadow',$3,2);
 SAVEPOINT replacement_bound`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	var count int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_raw_overlay($1,$2,'browser','chrome','chatgpt.com')`, p.org, p.device).Scan(&count)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "54000" || failure.ConstraintName != "milvago_conversation_global_backlog" {
		t.Fatal("oversized replacement set was accepted or returned a partial result", count, err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT replacement_bound; RELEASE SAVEPOINT replacement_bound;
 DELETE FROM public.readmodel_conversation_starts WHERE organization_id=$1 AND initial_key=$2;
 DELETE FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND initial_key=$2;
 DELETE FROM public.readmodel_conversation_global WHERE organization_id=$1 AND initial_key=$2`, pgx.QueryExecModeSimpleProtocol, p.org, fmt.Sprintf("conv:synthetic-overlay-bound-%d", 4097)); err != nil {
		t.Fatal(err)
	}
	const headReads = `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'readmodel_conversation_starts%'`
	var beforeHeads, afterHeads int64
	if err = tx.QueryRow(ctx, headReads).Scan(&beforeHeads); err != nil {
		t.Fatal(err)
	}
	rawStarted := time.Now()
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_raw_overlay($1,$2,'browser','chrome','chatgpt.com') WHERE head_count=0`, p.org, p.device).Scan(&count); err != nil || count != 4096 {
		t.Fatal("the full allowed replacement boundary was not returned", count, err)
	}
	rawElapsed := time.Since(rawStarted)
	if err = tx.QueryRow(ctx, headReads).Scan(&afterHeads); err != nil || afterHeads-beforeHeads > 16384 {
		t.Fatal("raw minimum lookup scanned unrelated dirty keys", afterHeads-beforeHeads, err)
	}
	// Tuple counters alone miss repeated B-tree page walks. Explain the actual
	// product minimum fragment on the same fresh, deliberately unanalyzed keys.
	const minimumAnchor = "LEFT JOIN LATERAL (SELECT h.first_at FROM public.readmodel_conversation_starts h"
	minimumStart := strings.Index(conversationGlobalOverlaySQL, minimumAnchor)
	if minimumStart < 0 || strings.Count(conversationGlobalOverlaySQL, minimumAnchor) != 1 {
		t.Fatal("raw minimum plan anchor changed")
	}
	minimum := conversationGlobalOverlaySQL[minimumStart+len("LEFT JOIN LATERAL ("):]
	minimumEnd := strings.Index(minimum, ") m ON true")
	if minimumEnd < 0 {
		t.Fatal("raw minimum plan boundary changed")
	}
	var encodedPlan []byte
	if err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,TIMING OFF,FORMAT JSON)
 WITH base_states AS MATERIALIZED (
 SELECT b.initial_key,b.first_at,true AS base_exists,$7::bigint AS unused_generation FROM public.readmodel_conversation_raw b
 WHERE b.organization_id=$1 AND b.device_id=$2 AND b.source=$3 AND b.tool=$4 AND b.provider=$5
 ) SELECT count(m.first_at) FROM base_states b LEFT JOIN LATERAL (`+minimum[:minimumEnd]+`) m ON true`,
		p.org, p.device, "browser", "chrome", "chatgpt.com", []time.Time{at}, int64(0), "idle", nil).Scan(&encodedPlan); err != nil {
		t.Fatal(err)
	}
	var plans []struct {
		Plan map[string]any `json:"Plan"`
	}
	if err = json.Unmarshal(encodedPlan, &plans); err != nil || len(plans) != 1 {
		t.Fatal("raw minimum diagnostic returned an invalid plan", err)
	}
	hits, validHits := plans[0].Plan["Shared Hit Blocks"].(float64)
	if !validHits || hits > 32768 {
		t.Fatal("raw minimum lookup walked unrelated B-tree pages", hits)
	}
	t.Logf("raw_minimum_keys=4096 shared_hit_blocks=%.0f fresh_statistics_fixture=true", hits)
	frameStarted := time.Now()
	var completeFrame bool
	if err = tx.QueryRow(ctx, `SELECT jsonb_array_length(raw_states)=4096 AND jsonb_array_length(canonical_states)=4096
 AND NOT EXISTS(SELECT 1 FROM jsonb_to_recordset(canonical_states)r(raw_count bigint,message_raw_count bigint) WHERE r.raw_count<>0 OR r.message_raw_count<>0)
 FROM public.conversation_global_overlay_frame($1,$2,'browser','chrome','chatgpt.com')`, p.org, p.device).Scan(&completeFrame); err != nil || !completeFrame {
		t.Fatal("maximum canonical deletion frame was incomplete", completeFrame, err)
	}
	t.Logf("complete_deleted_replacements=4096 hourly_read_tuples=%d raw_elapsed=%s raw_plus_canonical_elapsed=%s warm_fixture_only=true", afterHeads-beforeHeads, rawElapsed, time.Since(frameStarted))
	const neighborReads = `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'readmodel_conversation_global%'`
	var beforeNeighbors, afterNeighbors int64
	if err = tx.QueryRow(ctx, neighborReads).Scan(&beforeNeighbors); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err = tx.QueryRow(ctx, `WITH batch AS (
 SELECT jsonb_agg(jsonb_build_object('at',$3::timestamptz-interval '1 minute'+i*interval '1 microsecond','key','conv:synthetic-before','direction',1)) AS requests
 FROM generate_series(1,256)i
 ) SELECT count(*) FROM batch b CROSS JOIN LATERAL public.conversation_global_overlay_neighbors($1,$2,'browser','chrome','chatgpt.com',b.requests)`, p.org, p.device, at).Scan(&count); err != nil || count != 0 {
		t.Fatal("maximum replacement frame resurrected deleted points or failed its complete batch", count, err)
	}
	elapsed := time.Since(started)
	if err = tx.QueryRow(ctx, neighborReads).Scan(&afterNeighbors); err != nil || afterNeighbors-beforeNeighbors > 16384 {
		t.Fatal("neighbor sweep repeatedly scanned the same deleted prefix", afterNeighbors-beforeNeighbors, err)
	}
	t.Logf("overlay_neighbors=256 complete_deleted_replacements=4096 canonical_read_tuples=%d elapsed=%s warm_fixture_only=true", afterNeighbors-beforeNeighbors, elapsed)
	var unchanged bool
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1)=4096
 AND (SELECT count(*) FROM public.readmodel_conversation_starts WHERE organization_id=$1 AND tool='chrome' AND provider='chatgpt.com')=4096
 AND (SELECT count(*) FROM public.readmodel_conversation_starts WHERE organization_id=$1)=4099
 AND (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1)=1`, p.org).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("read overlay changed published state or acknowledged work", unchanged, err)
	}
}

func TestConversationGlobalOverlayKeepsItsStatementSnapshotWhileCollectionCompletes(t *testing.T) {
	p, _, _, _ := committedConversationCollectionFixture(t)
	prepareConversationGlobalFixtureWorkIndex(t, p)
	ctx := context.Background()
	setup, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(setup)
	if err = initializeConversationGlobalRawOverlay(ctx, setup, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = setup.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION IF EXISTS public.conversation_global_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,integer),public.conversation_global_overlay_map(uuid,uuid,text,text,text,text[],integer),public.conversation_global_frame_map(uuid,uuid,text,text,text,text[],integer,jsonb,jsonb),public.conversation_global_frame_raw_members(uuid,uuid,text,text,text,text[],jsonb),public.conversation_global_frame_keys(uuid,uuid,text,text,text,text[],jsonb),public.conversation_global_overlay_keys(uuid,uuid,text,text,text,text[]),public.conversation_global_frame_neighbors(uuid,uuid,text,text,text,jsonb,jsonb),public.validate_conversation_global_neighbor_requests(uuid,uuid,text,text,text,jsonb),public.conversation_global_overlay_neighbors(uuid,uuid,text,text,text,jsonb),public.conversation_global_overlay_frame(uuid,uuid,text,text,text),public.conversation_global_raw_overlay(uuid,uuid,text,text,text),public.conversation_global_hour_headers(uuid,uuid,text,text,text,timestamptz[]),public.conversation_global_dirty_days(uuid,uuid),public.conversation_global_dirty_hours(uuid,uuid); DROP INDEX IF EXISTS public.readmodel_work_conversation_device`); err != nil {
			t.Error(err)
		}
	})
	mutation := beginConversationRawStateWork(t, p)
	if _, err = mutation.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000004'`, p.org); err != nil {
		t.Fatal(err)
	}
	current := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	seedGlobalSource(t, p, mutation, 101, current, "prompt", "", "synthetic-retire-keep")
	if err = mutation.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	reader, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close(context.Background())
	gateConn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer gateConn.Close(context.Background())
	var readerPID int
	if err = reader.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&readerPID); err != nil {
		t.Fatal(err)
	}
	// Fixture-only pause after the epoch has been read but before raw/canonical
	// reconstruction. The product has no test hook and no volatile snapshot switch.
	needle := "RETURN QUERY EXECUTE $source$"
	if strings.Count(conversationGlobalOverlaySQL, needle) != 1 {
		t.Fatal("source header gate anchor changed")
	}
	instrumented := strings.Replace(conversationGlobalOverlaySQL, needle, fmt.Sprintf(`IF pg_backend_pid()=%d THEN
 PERFORM pg_advisory_xact_lock(782191402);
 WHILE NOT pg_try_advisory_xact_lock(782191403) LOOP PERFORM pg_sleep(0.005); END LOOP;
 END IF; `, readerPID)+needle, 1)
	if _, err = p.admin.Exec(ctx, instrumented); err != nil {
		t.Fatal(err)
	}
	gate, err := gateConn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(gate)
	if _, err = gate.Exec(ctx, `SELECT pg_advisory_xact_lock(782191403)`); err != nil {
		t.Fatal(err)
	}
	work, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	view, err := reader.BeginTx(work, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(view)
	if err = boundStorageTransaction(work, view); err != nil {
		t.Fatal(err)
	}
	if _, err = view.Exec(work, `SELECT set_config('milvago.organization_id',$1,true); LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		valid bool
		err   error
	}
	finished := make(chan outcome, 1)
	joined := false
	defer func() {
		cancel()
		rollbackReadmodelWork(gate)
		if !joined {
			<-finished
		}
	}()
	go func() {
		var valid bool
		err := view.QueryRow(work, `WITH mapping AS MATERIALIZED (
 SELECT * FROM public.conversation_global_overlay_map($1,$2,'browser','chrome','chatgpt.com',ARRAY['conv:synthetic-retire-keep'],1))
 SELECT (SELECT phase='committed' FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1)
 AND EXISTS(SELECT 1 FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)
 AND (SELECT count(*)=1 AND bool_and(m.first_at=$3 AND m.initial_key='conv:synthetic-retire-keep' AND m.group_key=m.initial_key AND m.raw_key=m.initial_key)
 FROM mapping m)`, p.org, p.device, current).Scan(&valid)
		finished <- outcome{valid, err}
	}()
	for {
		var entered bool
		if err = gate.QueryRow(work, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND granted AND locktype='advisory' AND objsubid=1 AND classid=0 AND objid=782191402)`, readerPID).Scan(&entered); err != nil {
			t.Fatal(err)
		}
		if entered {
			break
		}
		select {
		case <-work.Done():
			t.Fatal("overlay did not reach its source reconstruction")
		case <-time.After(5 * time.Millisecond):
		}
	}
	complete := false
	for n := 0; !complete && n < 24; n++ {
		pass, err := collectConversationGlobalRetirementBatch(work, p.admin, p.org, conversationFoldLease, 64)
		if err != nil || pass.Waiting {
			t.Fatal("source reader blocked shared collection or final idle", pass, err)
		}
		complete = pass.Complete
	}
	if !complete {
		t.Fatal("collection did not reach idle while the source statement was paused")
	}
	if err = gate.Commit(work); err != nil {
		t.Fatal(err)
	}
	result := <-finished
	joined = true
	if result.err != nil || !result.valid {
		t.Fatal("overlay mixed old staged metadata with the collector's committed idle state", result.valid, result.err)
	}
	assertRawOverlaySourceOracle(t, p, view, 0)
	assertCanonicalOverlaySourceOracle(t, p, view, 0)
}

func TestConversationGlobalOverlayValidatesStagedUnchangedMinimum(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-72 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	prepareFixtureFactDay(t, p.admin, at.Add(-time.Hour))
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, at.Add(-time.Hour), "navigation", "synthetic-overlay-min-alias", "synthetic-overlay-min-target")
	seedGlobalSource(t, p, tx, 2, at, "prompt", "synthetic-overlay-min-alias", "")
	publishGlobalSource(t, p, tx, at.Add(-time.Hour))
	publishGlobalSource(t, p, tx, at)
	if _, err := tx.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1;
 INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,1,'preparing',date_trunc('day',$2::timestamptz,'UTC')-interval '24 hours');
 UPDATE public.readmodel_conversation_raw SET staged_generation=1 WHERE organization_id=$1 AND initial_key='conv:synthetic-overlay-min-target';
 INSERT INTO public.readmodel_conversation_raw_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,normalized_key,first_at,head_count,message_head_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,1,s,normalized_key,first_at,head_count,message_head_count FROM public.readmodel_conversation_raw CROSS JOIN generate_series(0,1)s
 WHERE organization_id=$1 AND initial_key='conv:synthetic-overlay-min-target';
 DELETE FROM public.shadow_events WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000002'`, pgx.QueryExecModeSimpleProtocol, p.org, at); err != nil {
		t.Fatal(err)
	}
	assertRawOverlaySourceOracle(t, p, tx, 0)
	assertCanonicalOverlaySourceOracle(t, p, tx, 0)
	for _, mutation := range []string{
		`DELETE FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND side=1`,
		`UPDATE public.readmodel_conversation_raw SET staged_generation=2 WHERE organization_id=$1 AND initial_key='conv:synthetic-overlay-min-target'`,
		`UPDATE public.readmodel_conversation_global_epoch SET generation=2 WHERE organization_id=$1`,
	} {
		if _, err := tx.Exec(ctx, `SAVEPOINT minimum_guard`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, mutation, p.org); err != nil {
			t.Fatal(err)
		}
		var count int
		err := tx.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_overlay_frame($1,$2,'browser','chrome','chatgpt.com')`, p.org, p.device).Scan(&count)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "55000" || !strings.Contains(failure.Message, "canonical overlay") {
			t.Fatal("canonical overlay accepted an incomplete unchanged staged minimum", count, err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT minimum_guard; RELEASE SAVEPOINT minimum_guard`); err != nil {
			t.Fatal(err)
		}
	}
	assertCanonicalOverlaySourceOracle(t, p, tx, 0)
}

func TestConversationGlobalOverlayNeighborsSeekPastLargeStagedHistory(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1095)
	at := time.Now().UTC().Truncate(time.Hour).Add(-72 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, at, "prompt", "", "synthetic-overlay-live")
	seedGlobalSource(t, p, tx, 2, at.Add(time.Minute), "response", "", "synthetic-overlay-live")
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count,staged_generation)
 SELECT $1,$2,'browser','chrome','chatgpt.com','conv:synthetic-overlay-order-'||lpad(n::text,6,'0'),$3::timestamptz+n*interval '1 hour',1,1,17 FROM generate_series(1,20000)n;
 INSERT INTO public.readmodel_conversation_global_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,first_at,raw_count,message_raw_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,17,side,first_at+side*interval '24 hours',1,1 FROM public.readmodel_conversation_global CROSS JOIN generate_series(0,1)s(side) WHERE organization_id=$1;
 INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$3)`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, base); err != nil {
		t.Fatal(err)
	}
	const stats = `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'readmodel_conversation_%'`
	for side := 0; side < 2; side++ {
		if side == 1 {
			if _, err := tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
				t.Fatal(err)
			}
		}
		var before, after int64
		if err := tx.QueryRow(ctx, stats).Scan(&before); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		var correct bool
		if err := tx.QueryRow(ctx, `WITH batch AS (
 SELECT jsonb_agg(jsonb_build_object('at',$3::timestamptz+(i+$4::integer*24)*interval '1 hour',
 'key','conv:synthetic-overlay-order-'||lpad(i::text,6,'0'),'direction',1) ORDER BY i) AS requests FROM generate_series(19680,19935)x(i)
 ) SELECT count(*)=256 AND bool_and(n.initial_key='conv:synthetic-overlay-order-'||lpad((19680+n.request_index)::text,6,'0'))
 FROM batch b CROSS JOIN LATERAL public.conversation_global_overlay_neighbors($1,$2,'browser','chrome','chatgpt.com',b.requests)n`, p.org, p.device, base, side).Scan(&correct); err != nil || !correct {
			t.Fatal("batched neighbor lost requests or used the wrong retirement side", side, correct, err)
		}
		elapsed := time.Since(started)
		if err := tx.QueryRow(ctx, stats).Scan(&after); err != nil || after-before > 8192 {
			t.Fatal("batched neighbor scanned the staged historical prefix", side, after-before, err)
		}
		t.Logf("overlay_neighbors=256 staged_roots=20000 stage_rows=40000 side=%d metadata_read_tuples=%d elapsed=%s warm_index_fixture_only=true", side, after-before, elapsed)
	}
}

func TestConversationGlobalOverlayRejectsMissingCoverageAndIncompleteStages(t *testing.T) {
	p, _ := newConversationGlobalOverlayFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-72 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	tx := beginConversationRawStateWork(t, p)
	seedGlobalSource(t, p, tx, 1, at, "prompt", "", "synthetic-overlay-guard")
	publishGlobalSource(t, p, tx, at)
	if _, err := tx.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1;
 UPDATE public.shadow_events SET kind='navigation' WHERE organization_id=$1 AND id='d7820000-0000-4000-8000-000000000001'`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{
		`DELETE FROM public.readmodel_conversation_raw WHERE organization_id=$1`,
		`UPDATE public.readmodel_conversation_raw SET message_head_count=0 WHERE organization_id=$1`,
		`INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,1,'preparing',date_trunc('day',now(),'UTC')); UPDATE public.readmodel_conversation_raw SET staged_generation=1 WHERE organization_id=$1`,
		`INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,2,'preparing',date_trunc('day',now(),'UTC'));
 UPDATE public.readmodel_conversation_raw SET staged_generation=1 WHERE organization_id=$1;
 INSERT INTO public.readmodel_conversation_raw_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,normalized_key,first_at,head_count,message_head_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,1,s,normalized_key,first_at,head_count,message_head_count FROM public.readmodel_conversation_raw CROSS JOIN generate_series(0,1)s WHERE organization_id=$1`,
	} {
		if _, err := tx.Exec(ctx, `SAVEPOINT corrupt_overlay`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, mutation, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
			t.Fatal(err)
		}
		var count int
		err := tx.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_raw_overlay($1,$2,'browser','chrome','chatgpt.com')`, p.org, p.device).Scan(&count)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "55000" {
			t.Fatal("raw overlay accepted missing or inconsistent published state", count, err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT corrupt_overlay; RELEASE SAVEPOINT corrupt_overlay`); err != nil {
			t.Fatal(err)
		}
	}
	for _, mutation := range []string{
		`DELETE FROM public.readmodel_conversation_global WHERE organization_id=$1`,
		`UPDATE public.readmodel_conversation_global SET message_raw_count=0 WHERE organization_id=$1`,
		`INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,1,'preparing',date_trunc('day',now(),'UTC')); UPDATE public.readmodel_conversation_global SET staged_generation=1 WHERE organization_id=$1`,
		`INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,2,'preparing',date_trunc('day',now(),'UTC'));
 UPDATE public.readmodel_conversation_global SET staged_generation=1 WHERE organization_id=$1;
 INSERT INTO public.readmodel_conversation_global_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,first_at,raw_count,message_raw_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,1,s,first_at,raw_count,message_raw_count FROM public.readmodel_conversation_global CROSS JOIN generate_series(0,1)s WHERE organization_id=$1`,
	} {
		if _, err := tx.Exec(ctx, `SAVEPOINT corrupt_canonical`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, mutation, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
			t.Fatal(err)
		}
		var count int
		err := tx.QueryRow(ctx, `SELECT count(*) FROM public.conversation_global_overlay_frame($1,$2,'browser','chrome','chatgpt.com')`, p.org, p.device).Scan(&count)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "55000" || !strings.Contains(failure.Message, "canonical overlay") {
			t.Fatal("canonical overlay accepted missing or inconsistent published state", count, err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT corrupt_canonical; RELEASE SAVEPOINT corrupt_canonical`); err != nil {
			t.Fatal(err)
		}
	}
	assertCanonicalOverlaySourceOracle(t, p, tx, 0)
	if _, err := tx.Exec(ctx, `SAVEPOINT overlay_grant; GRANT EXECUTE ON FUNCTION public.conversation_global_hour_headers(uuid,uuid,text,text,text,timestamptz[]) TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	err := initializeConversationGlobalRawOverlay(ctx, tx, p.a.config.RuntimeRole, "milvago_projector")
	if err == nil || !strings.Contains(err.Error(), "raw overlay has incompatible ownership or privileges") {
		t.Fatal("initializer accepted an unexpected source-header execution principal", err)
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT overlay_grant; RELEASE SAVEPOINT overlay_grant`); err != nil {
		t.Fatal(err)
	}
}
