package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func seedAttachmentIndexEvent(t *testing.T, p *projectionFixture, device string, at time.Time, correlation string, characters int, kind string) string {
	t.Helper()
	ctx := context.Background()
	prepareFixtureFactDay(t, p.admin, at)
	var id string
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,correlation_id)
 VALUES($1,$2,gen_random_uuid(),$3,$4,'synthetic-attachment-index.example.invalid','chrome','browser','observed',1,$5,'unknown',$6) RETURNING id::text`, p.org, device, at, kind, characters, correlation).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func prepareAttachmentTextIndex(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := finishProductionReadmodelIndex(ctx, p.admin, func(ctx context.Context, _ *pgxpool.Pool) (conversationIndexPass, error) {
		return prepareProductionReadmodelSourceIndexBatch(ctx, p.admin, "attachment_text")
	}); err != nil {
		t.Fatal("bounded online attachment lookup index did not finish", err)
	}
}

func TestShadowAttachmentTextIndexPreservesClassificationAndUsesScopedLookup(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,correlation_id)
 SELECT $1,$2,gen_random_uuid(),$3::timestamptz+n*interval '1 microsecond','prompt','synthetic-attachment-index.example.invalid','chrome','browser','observed',1,12,'unknown','synthetic-correlation-'||n::text
 FROM generate_series(1,5000) n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	short := seedAttachmentIndexEvent(t, p, p.device, at.Add(time.Hour), "synthetic-correlation-5000", 0, "prompt")
	unpaired := seedAttachmentIndexEvent(t, p, p.device, at.Add(time.Hour), "synthetic-unpaired", 0, "prompt")
	navigation := seedAttachmentIndexEvent(t, p, p.device, at.Add(time.Hour), "synthetic-correlation-5000", 0, "navigation")
	identities := []string{short, unpaired, navigation}
	for _, correlation := range []string{"", strings.Repeat("x", 800), strings.Repeat("x", 801), strings.Repeat("é", 400), strings.Repeat("é", 401)} {
		seedAttachmentIndexEvent(t, p, p.device, at.Add(time.Minute), correlation, 12, "prompt")
		identities = append(identities, seedAttachmentIndexEvent(t, p, p.device, at.Add(time.Hour), correlation, 0, "prompt"))
	}
	expected := []bool{true, false, false, false, true, true, true, true}
	seedAttachmentIndexEvent(t, p, p.device, at.AddDate(0, 0, -1), "synthetic-previous-day", 12, "prompt")
	identities = append(identities, seedAttachmentIndexEvent(t, p, p.device, at.Add(time.Hour), "synthetic-previous-day", 0, "prompt"))
	expected = append(expected, true)
	var otherDevice string
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'','test','0.0.0','approved') RETURNING id::text`, p.org, hash(randomToken())).Scan(&otherDevice); err != nil {
		t.Fatal(err)
	}
	seedAttachmentIndexEvent(t, p, otherDevice, at, "synthetic-unpaired", 12, "prompt")
	prepareAttachmentTextIndex(t, p)
	prepareAttachmentTextIndex(t, p)
	if _, err := p.admin.Exec(ctx, `VACUUM (ANALYZE) public.shadow_events`); err != nil {
		t.Fatal(err)
	}
	spec, err := readmodelSourceIndexDefinition("attachment_text")
	if err != nil {
		t.Fatal(err)
	}
	var admitted []string
	if err := p.admin.QueryRow(ctx, `SELECT array_agg(c.relname::text) FROM pg_inherits h JOIN pg_class c ON c.oid=h.inhrelid
 WHERE h.inhparent=to_regclass('public.'||$1)`, spec.name).Scan(&admitted); err != nil || len(admitted) == 0 {
		t.Fatal("native lookup profile has no admitted child indexes", err)
	}
	allowed := map[string]bool{}
	for _, name := range admitted {
		allowed[name] = true
	}
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	for n, id := range identities {
		var original, actual bool
		if err := tx.QueryRow(ctx, `SELECT (e.kind='prompt' AND e.characters=0 AND e.correlation_id<>'' AND EXISTS(
   SELECT 1 FROM public.shadow_event_metadata b WHERE b.organization_id=e.organization_id AND b.device_id=e.device_id AND b.correlation_id=e.correlation_id AND b.kind='prompt' AND b.characters>0)),
   `+attachmentOnly("e")+` FROM public.shadow_event_metadata e WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3::uuid AND e.occurred_at=$4`, p.org, p.device, id, at.Add(time.Hour)).Scan(&original, &actual); err != nil || actual != original || actual != expected[n] {
			t.Fatal("indexed attachment classification changed exact legacy semantics", n, original, actual, expected[n], err)
		}
	}
	var plan []byte
	if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) SELECT `+attachmentOnly("e")+`
 FROM public.shadow_event_metadata e WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3::uuid AND e.occurred_at=$4`, p.org, p.device, short, at.Add(time.Hour)).Scan(&plan); err != nil {
		t.Fatal(err)
	}
	var tree any
	if err := json.Unmarshal(plan, &tree); err != nil {
		t.Fatal(err)
	}
	used := false
	var walk func(any)
	walk = func(value any) {
		switch node := value.(type) {
		case []any:
			for _, child := range node {
				walk(child)
			}
		case map[string]any:
			name, _ := node["Index Name"].(string)
			loops, _ := node["Actual Loops"].(float64)
			heap, visible := node["Heap Fetches"].(float64)
			rows, _ := node["Actual Rows"].(float64)
			removed, _ := node["Rows Removed by Filter"].(float64)
			if allowed[name] && loops > 0 && rows == 1 && removed == 0 {
				if node["Node Type"] == "Index Only Scan" && visible && heap == 0 {
					used = true
				}
				if spec.predicate == "correlation_id<>''" && node["Node Type"] == "Index Scan" {
					used = true
				}
			}
			for _, child := range node {
				walk(child)
			}
		}
	}
	walk(tree)
	if !used {
		t.Fatalf("real runtime plan did not execute a bounded native correlation lookup: %s", plan)
	}
	rollbackReadmodelWork(tx)
	future := at.AddDate(0, 0, 40)
	var existed bool
	if err := p.admin.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "milvago_storage.shadow_events_d"+future.UTC().Format("20060102")).Scan(&existed); err != nil || existed {
		t.Fatal("future inheritance fixture must create a previously absent partition", existed, err)
	}
	prepareFixtureFactDay(t, p.admin, future)
	var inherited bool
	if err := p.admin.QueryRow(ctx, `SELECT count(*)=(SELECT count(*) FROM pg_inherits WHERE inhparent='public.shadow_events'::regclass)
 AND bool_and(i.indisvalid AND i.indisready) FROM pg_inherits h JOIN pg_index i ON i.indexrelid=h.inhrelid
 WHERE h.inhparent=to_regclass('public.'||$1)`, spec.name).Scan(&inherited); err != nil || !inherited {
		t.Fatal("future native partition did not inherit its valid lookup index", inherited, err)
	}
	if _, err := prepareProductionReadmodelSourceIndexBatch(ctx, p.a.db, "attachment_text"); err == nil {
		t.Fatal("runtime principal obtained online source-index maintenance authority")
	}
}

func TestShadowAttachmentTextIndexKeepsNondeterministicCollationSemantics(t *testing.T) {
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
 `+attachmentOnly("e")+` FROM public.shadow_event_metadata e WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3::uuid AND e.occurred_at=$4`, p.org, p.device, id, at).Scan(&equal, &attached); err != nil || !equal || !attached {
		t.Fatal("byte-bound optimization changed nondeterministic collation equality", equal, attached, err)
	}
}
