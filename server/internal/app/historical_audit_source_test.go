package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalAuditFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery) {
	t.Helper()
	p, s := newHistoricalAuthorityFixture(t)
	if err := resumeAuditStorage(context.Background(), p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 30); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	query := historicalQuery{Version: 1, Family: "audit", From: historicalUTCDay(now).Add(-48 * time.Hour), Until: now.Add(-time.Minute)}
	query.Filters.Kinds = []string{"synthetic.historical.audit"}
	return p, s, query
}

func historicalAuditPrepare(t *testing.T, p *projectionFixture, query historicalQuery) (historicalArtifactContext, historicalRequest) {
	t.Helper()
	ctx := context.Background()
	tx := historicalRuntimeTx(t, p.observabilityFixture, true)
	wire, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	envelope, payload, err := captureHistoricalRequest(ctx, tx, wire)
	if err != nil {
		t.Fatal(err)
	}
	scope, _, _ := historicalTestRequest(t, p.observabilityFixture, 410)
	scope.ExpiresMicros = envelope.AdmittedAt.Add(historicalArtifactLifetime).UnixMicro()
	scope.Authority, err = historicalAuthorityFingerprint(ctx, tx, p.a.config.RuntimeRole, query.summary(), hash(p.sessions["owner"].Value))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err = historicalPrepareThroughAPI(ctx, tx, scope, envelope.AdmittedAt, ciphertext, 1<<20, query, hash(p.sessions["owner"].Value)); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return scope, envelope
}

func TestHistoricalAuditSourceBoundedSparseResumeIncludesZeroUUIDAndExcludesLateAdmissions(t *testing.T) {
	p, s, query := historicalAuditFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.audit(organization_id,id,occurred_at,actor,action,target)
 SELECT $1,lpad(to_hex(n),32,'0')::uuid,$2,'synthetic','synthetic.historical.audit','fixture' FROM generate_series(0,255)n`, p.org, query.From); err != nil {
		t.Fatal(err)
	}
	late, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(late)
	insert := `INSERT INTO public.audit(organization_id,id,occurred_at,actor,action,target) VALUES($1,$2,$3,'synthetic','synthetic.historical.audit','late')`
	if _, err = late.Exec(ctx, insert, p.org, historicalTestID(411), query.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, envelope := historicalAuditPrepare(t, p, query)
	if err = late.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, insert, p.org, historicalTestID(412), query.From.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	job, err := s.claim(ctx, p.org, historicalTestID(413))
	if err != nil {
		t.Fatal(err)
	}
	var cursor historicalAuditCursor
	found := map[string]bool{}
	empty, full := 0, 0
	for iteration := 0; iteration < 20; iteration++ {
		frame, err := s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		probe, err := historicalAuditCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, envelope.Snapshot, query.From, cursor)
		if err != nil {
			rollbackReadmodelWork(frame)
			t.Fatal(err)
		}
		if probe.Scanned > 128 {
			t.Fatal("source cap was not enforced before filtering")
		}
		if probe.Scanned == 128 {
			full++
		}
		if len(probe.Locators) == 0 {
			empty++
		}
		for _, locator := range probe.Locators {
			if found[locator.ID] || !locator.At.Equal(query.From) {
				t.Fatal("source cursor duplicated or admitted a late fact", locator.ID)
			}
			found[locator.ID] = true
		}
		batch := historicalBatch{Checkpoint: job.Checkpoint, Page: uint32(job.Pages), Complete: probe.Next.Done}
		if len(probe.Locators) > 0 {
			plain, _ := json.Marshal(probe.Locators)
			scope := job.Scope
			scope.Purpose = "result"
			scope.Index = uint32(job.Pages)
			batch.Result, err = sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, plain)
			clear(plain)
			if err != nil {
				rollbackReadmodelWork(frame)
				t.Fatal(err)
			}
		}
		if !probe.Next.Done {
			plain, _ := json.Marshal(probe.Next)
			scope := job.Scope
			scope.Purpose = "cursor"
			scope.Index = job.Checkpoint + 1
			batch.Cursor, err = sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, plain)
			clear(plain)
			if err != nil {
				rollbackReadmodelWork(frame)
				t.Fatal(err)
			}
		}
		if err = s.publishBatchTx(ctx, frame, job.Scope, job.Lease, batch); err != nil {
			rollbackReadmodelWork(frame)
			t.Fatal(err)
		}
		if err = frame.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		job.Checkpoint++
		if len(batch.Result) > 0 {
			job.Pages++
		}
		cursor = probe.Next
		if cursor.Done {
			break
		}
	}
	if !cursor.Done || len(found) != 256 || !found["00000000-0000-0000-0000-000000000000"] || full < 2 || empty < 1 || job.Pages != 2 {
		t.Fatal("bounded audit scan did not preserve exact result and sparse progress", cursor.Done, len(found), full, empty, job.Pages)
	}
}

func TestHistoricalAuditSourceRejectsDisabledProvenanceAndMissingReceiptWithoutPartialProgress(t *testing.T) {
	p, s, query := historicalAuditFixture(t)
	ctx := context.Background()
	_, envelope := historicalAuditPrepare(t, p, query)
	job, err := s.claim(ctx, p.org, historicalTestID(420))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.register_audit_fact() SET search_path=pg_temp,pg_catalog`); err != nil {
		t.Fatal(err)
	}
	weakened, err := s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	_, err = historicalAuditCandidateBatch(ctx, weakened, p.a.config.RuntimeRole, job, query, envelope.Snapshot, query.From, historicalAuditCursor{})
	if err == nil {
		t.Fatal("source read accepted an altered definer search path")
	}
	rollbackReadmodelWork(weakened)
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.register_audit_fact() SET search_path=pg_catalog`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.audit DISABLE TRIGGER register_audit_fact`); err != nil {
		t.Fatal(err)
	}
	frame, err := s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	_, err = historicalAuditCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, envelope.Snapshot, query.From, historicalAuditCursor{})
	if err == nil {
		t.Fatal("source scan accepted a disabled admission hook")
	}
	rollbackReadmodelWork(frame)
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.audit(organization_id,id,occurred_at,actor,action,target) VALUES($1,$2,$3,'synthetic','synthetic.historical.audit','missing-receipt')`, p.org, historicalTestID(421), query.From); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.audit ENABLE TRIGGER register_audit_fact`); err != nil {
		t.Fatal(err)
	}
	frame, err = s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := historicalAuditCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, envelope.Snapshot, query.From, historicalAuditCursor{})
	if err == nil || probe.Scanned != 0 || len(probe.Locators) != 0 {
		t.Fatal("missing receipt became a partial successful result", err)
	}
	rollbackReadmodelWork(frame)
	checkpoint, pages, stored, _, _, state := historicalProgressState(t, s, job)
	if checkpoint != 0 || pages != 0 || stored != 0 || state != "running" {
		t.Fatal("refused source read changed durable job", checkpoint, pages, stored, state)
	}
}

func TestHistoricalAuditSourceUsesCurrentCutoffAndRejectsUnsupportedFiltersAndStaleLease(t *testing.T) {
	p, s, query := historicalAuditFixture(t)
	ctx := context.Background()
	_, envelope := historicalAuditPrepare(t, p, query)
	job, err := s.claim(ctx, p.org, historicalTestID(430))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := historicalAuditCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, envelope.Snapshot, query.Until, historicalAuditCursor{})
	if err != nil || !probe.Next.Done || probe.Scanned != 0 {
		t.Fatal("current cutoff did not exclude the whole old range", err)
	}
	for _, change := range []func(*historicalQuery){
		func(q *historicalQuery) { q.Filters.Providers = []string{"synthetic.invalid"} },
		func(q *historicalQuery) { q.Filters.Devices = []string{p.device} },
		func(q *historicalQuery) { q.Filters.Subjects = []string{p.subject} },
	} {
		bad := query
		change(&bad)
		if _, err = historicalAuditCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, bad, envelope.Snapshot, query.From, historicalAuditCursor{}); err == nil {
			t.Fatal("unsupported audit filter was silently dropped")
		}
	}
	rollbackReadmodelWork(frame)
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job); err != nil {
		t.Fatal(err)
	}
	tx, err := s.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
		t.Fatal(err)
	}
	_, err = historicalAuditCandidateBatch(ctx, tx, p.a.config.RuntimeRole, job, query, envelope.Snapshot, query.From, historicalAuditCursor{})
	requireHistoricalSQLState(t, err, "42501")
}

func TestHistoricalAuditSourceCursorBoundsPreserveLegacyZeroKeysAndUTCMonth(t *testing.T) {
	query := historicalQuery{Version: 1, Family: "audit", From: time.Date(2026, 10, 31, 0, 0, 0, 0, time.UTC), Until: time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)}
	valid := historicalAuditCursor{Day: query.From, After: query.From, ID: "00000000-0000-0000-0000-000000000000", Set: true}
	if !historicalAuditCursorValid(valid, query) {
		t.Fatal("legacy zero UUID was excluded at inclusive lower bound")
	}
	for _, change := range []func(*historicalAuditCursor){
		func(c *historicalAuditCursor) { c.ID = "data:image/png;base64,AAAA" },
		func(c *historicalAuditCursor) { c.After = c.After.Add(-time.Microsecond) },
		func(c *historicalAuditCursor) { c.Day = c.Day.Add(time.Hour) },
		func(c *historicalAuditCursor) { c.Done = true },
		func(c *historicalAuditCursor) { c.Day = query.Until },
	} {
		bad := valid
		change(&bad)
		if historicalAuditCursorValid(bad, query) {
			t.Fatal("invalid cursor range or shape accepted")
		}
	}
	local := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).In(time.FixedZone("synthetic-offset", -5*3600))
	sql := historicalAuditProbeSQL(local, false)
	if !strings.Contains(sql, "2026-11-01T00:00:00Z") || strings.Contains(sql, "2026-10-01T00:00:00Z") {
		t.Fatal("source pruning used local rather than UTC month")
	}
}

func TestHistoricalAuditSourceNativePlansPruneOneMonthAndCapBeforeSparseFilters(t *testing.T) {
	p, s, query := historicalAuditFixture(t)
	ctx := context.Background()
	query.Filters.Kinds = []string{"synthetic.no.match"}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.audit(organization_id,id,occurred_at,actor,action,target)
 SELECT $1,lpad(to_hex(n),32,'0')::uuid,$2,'synthetic','synthetic.historical.audit','fixture' FROM generate_series(1,12000)n`, p.org, query.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ANALYZE public.audit; ANALYZE public.audit_registry`); err != nil {
		t.Fatal(err)
	}
	_, envelope := historicalAuditPrepare(t, p, query)
	job, err := s.claim(ctx, p.org, historicalTestID(440))
	if err != nil {
		t.Fatal(err)
	}
	for modeIndex, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, resume := range []bool{false, true} {
			func() {
				frame, err := s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackReadmodelWork(frame)
				cursor := historicalAuditCursor{Day: historicalUTCDay(query.From)}
				if resume {
					cursor.After, cursor.ID, cursor.Set = query.From.Add(time.Hour), "00000000-0000-0000-0000-000000000080", true
				}
				probe, err := historicalAuditCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, envelope.Snapshot, query.From, cursor)
				if err != nil || probe.Scanned != 128 || len(probe.Locators) != 0 || !probe.Next.Set || probe.Next.Done {
					t.Fatal("sparse source filter exhausted or scanned beyond its candidate cap", probe.Scanned, err)
				}
				if _, err = frame.Exec(ctx, `SET LOCAL plan_cache_mode=`+mode); err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("historical_audit_native_%d_%t", modeIndex, resume)
				if _, err = frame.Exec(ctx, `PREPARE `+name+`(uuid,timestamptz,timestamptz,boolean,timestamptz,uuid,pg_snapshot,text[],text) AS `+historicalAuditProbeSQL(cursor.Day, cursor.Set)); err != nil {
					t.Fatal(err)
				}
				defer func() { _, _ = frame.Exec(ctx, `DEALLOCATE `+name) }()
				after, id := cursor.After, cursor.ID
				if !cursor.Set {
					after, id = query.From, "00000000-0000-0000-0000-000000000000"
				}
				var wire []byte
				if err = frame.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`($1,$2,$3,$4,$5,$6,$7,$8,$9)`, pgx.QueryExecModeSimpleProtocol,
					p.org, query.From, cursor.Day.Add(24*time.Hour), cursor.Set, after, id, envelope.Snapshot, query.Filters.Kinds, query.Filters.Search).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []struct {
					Plan map[string]any `json:"Plan"`
				}
				if err = json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid native plan", err)
				}
				scanned, receipts := 0.0, 0.0
				months := map[string]bool{}
				var walk func(map[string]any)
				walk = func(node map[string]any) {
					relation, _ := node["Relation Name"].(string)
					loops, _ := node["Actual Loops"].(float64)
					rows, _ := node["Actual Rows"].(float64)
					filtered, _ := node["Rows Removed by Filter"].(float64)
					if loops > 0 && (strings.HasPrefix(relation, "audit_m") || relation == "audit_overflow") {
						months[relation] = true
						if rows+filtered > 128 {
							t.Fatal("native source scan applied its cap after a wider physical read", rows, filtered)
						}
						scanned += (rows + filtered) * loops
					}
					if strings.HasPrefix(relation, "audit_registry_h") {
						receipts += rows * loops
					}
					for _, child := range historicalPlanChildren(node) {
						walk(child)
					}
				}
				walk(plans[0].Plan)
				if scanned != 128 || receipts != 128 || len(months) != 1 {
					t.Fatal("source or receipt plan was not bounded to128 and one native month", scanned, receipts, len(months))
				}
				var generic, custom int64
				if err = frame.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&generic, &custom); err != nil {
					t.Fatal(err)
				}
				if (mode == "force_generic_plan" && generic == 0) || (mode == "force_custom_plan" && custom == 0) {
					t.Fatal("native prepared plan did not actually use requested mode", generic, custom)
				}
				blocks, _ := plans[0].Plan["Shared Hit Blocks"].(float64)
				read, _ := plans[0].Plan["Shared Read Blocks"].(float64)
				t.Logf("historical_audit_native_probe mode=%s resume=%t physical_audit_rows=12000 source_scanned=128 receipts=128 native_months=1 shared_blocks=%.0f warm_fixture=true cold_storage=false sla_qualification=false", mode, resume, blocks+read)
			}()
		}
	}
}

func historicalPlanChildren(node map[string]any) []map[string]any {
	var children []map[string]any
	if values, ok := node["Plans"].([]any); ok {
		for _, value := range values {
			if child, ok := value.(map[string]any); ok {
				children = append(children, child)
			}
		}
	}
	return children
}
