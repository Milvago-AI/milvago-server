package app

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func historicalAuditResultJob(t *testing.T, p *projectionFixture, store *historicalJobStore, query historicalQuery) (historicalJob, *historicalKeyRing, *Session) {
	t.Helper()
	historicalAuditPrepare(t, p, query)
	job, err := store.claim(context.Background(), p.org, historicalTestID(501))
	if err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	for range 8 {
		work, err := store.advanceHistoricalAudit(context.Background(), job, p.a.config.RuntimeRole, ring)
		if err != nil {
			t.Fatal(err)
		}
		if work.Complete {
			return job, ring, &Session{OrganizationID: p.org, UserID: p.user, TokenHash: hash(p.sessions["owner"].Value)}
		}
	}
	t.Fatal("fixture did not complete bounded source work")
	return historicalJob{}, nil, nil
}

func historicalReadAuditResult(t *testing.T, p *projectionFixture, job historicalJob, ring *historicalKeyRing, session *Session) (json.RawMessage, error) {
	t.Helper()
	tx := historicalRuntimeTx(t, p.observabilityFixture, true)
	defer rollbackReadmodelWork(tx)
	return historicalAuditResultPage(context.Background(), tx, p.a.config.RuntimeRole, session, job.Scope.Job, 0, ring)
}

func TestHistoricalAuditResultResolvesCurrentRowsThroughRuntimeInsteadOfReturningLocators(t *testing.T) {
	p, _, job, ring, session := historicalCompletedAuditDownload(t, false)
	wire, err := historicalReadAuditResult(t, p, job, ring, session)
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		ID, Actor, Action, Target string
		At                        time.Time       `json:"occurred_at"`
		Details                   json.RawMessage `json:"details"`
	}
	if err = json.Unmarshal(wire, &rows); err != nil || len(rows) != 1 || rows[0].ID != "00000000-0000-0000-0000-000000000001" ||
		rows[0].Actor != "synthetic" || rows[0].Action != "synthetic.historical.audit" || rows[0].Target != "fixture" || string(rows[0].Details) != "{}" {
		t.Fatal("result renderer changed the authorized audit record", string(wire), err)
	}
}

func TestHistoricalAuditResultCurrentClockExpiresSourceBeforeArtifactTTL(t *testing.T) {
	p, store, query := historicalAuditFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var at time.Time
	if err = tx.QueryRow(ctx, `SELECT date_trunc('microseconds',clock_timestamp()-interval '730 days'+interval '4 seconds')`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	if err = createAuditMonth(ctx, tx, "public.audit", at); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	query.From, query.Until = historicalUTCDay(at), at.Add(time.Minute)
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.audit(organization_id,id,occurred_at,actor,action,target)
 VALUES($1,'00000000-0000-0000-0000-000000000001',$2,'synthetic','synthetic.historical.audit','timed-source')`, p.org, at); err != nil {
		t.Fatal(err)
	}
	job, ring, session := historicalAuditResultJob(t, p, store, query)
	before, err := historicalReadAuditResult(t, p, job, ring, session)
	if err != nil || string(before) == "[]" {
		t.Fatal("timed fixture must first expose a currently retained source", err)
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err = p.admin.Exec(wait, `SELECT pg_sleep(greatest(0,extract(epoch FROM($1::timestamptz+interval '730 days'-clock_timestamp())))+0.03)`, at); err != nil {
		t.Fatal(err)
	}
	after, err := historicalReadAuditResult(t, p, job, ring, session)
	if err != nil || string(after) != "[]" {
		t.Fatal("live artifact replayed a source after its current audit cutoff", string(after), err)
	}
	var physical int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.audit WHERE organization_id=$1 AND id='00000000-0000-0000-0000-000000000001'`, p.org).Scan(&physical); err != nil || physical != 1 {
		t.Fatal("timed disclosure check depended on physical purge", physical, err)
	}
}

func TestHistoricalAuditResultOversizedRowOrPageNeverReturnsPartialJSON(t *testing.T) {
	for _, size := range []struct{ count, bytes int }{{1, 20000}, {128, 9000}} {
		t.Run(fmt.Sprintf("%d_rows_%d_bytes", size.count, size.bytes), func(t *testing.T) {
			p, store, query := historicalAuditFixture(t)
			if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.audit(organization_id,id,occurred_at,actor,action,target,details)
 SELECT $1,lpad(to_hex(n),32,'0')::uuid,$2,'synthetic','synthetic.historical.audit','bounded-result',jsonb_build_object('value',repeat('x',$4::integer))
 FROM generate_series(1,$3::integer)n`, p.org, query.From.Add(time.Hour), size.count, size.bytes); err != nil {
				t.Fatal(err)
			}
			job, ring, session := historicalAuditResultJob(t, p, store, query)
			wire, err := historicalReadAuditResult(t, p, job, ring, session)
			if err == nil || wire != nil {
				t.Fatal("oversized result returned partial plaintext", len(wire), err)
			}
		})
	}
}

func TestHistoricalAuditResultLocatorGrammarIncludesZeroAndRejectsAmbiguousPages(t *testing.T) {
	query := historicalQuery{Version: 1, Family: "audit", From: historicalUTCDay(time.Now()).Add(-24 * time.Hour), Until: historicalUTCDay(time.Now())}
	valid := []historicalAuditLocator{{ID: "00000000-0000-0000-0000-000000000000", At: query.From}}
	wire, _ := json.Marshal(valid)
	if got, err := decodeHistoricalAuditLocators(wire, query); err != nil || len(got) != 1 {
		t.Fatal("legitimate legacy zero locator was excluded", err)
	}
	for _, bad := range [][]byte{[]byte(`null`), []byte(`[]`), []byte(`"data:image/png"`),
		[]byte(`[{"id":"data:image/png","at":"2026-01-01T00:00:00Z"}]`),
		[]byte(`[{"id":"a","id":"b"}]`), []byte(`[{"ID":"a"}]`),
		append(append([]byte{}, wire...), wire...),
	} {
		if _, err := decodeHistoricalAuditLocators(bad, query); err == nil {
			t.Fatal("invalid locator page was accepted", string(bad))
		}
	}
	for _, bad := range [][]historicalAuditLocator{
		{valid[0], valid[0]},
		{{ID: valid[0].ID, At: query.From.Add(-time.Microsecond)}},
		{{ID: valid[0].ID, At: query.Until}},
		{{ID: valid[0].ID, At: query.From.Add(time.Nanosecond)}},
	} {
		encoded, _ := json.Marshal(bad)
		if _, err := decodeHistoricalAuditLocators(encoded, query); err == nil {
			t.Fatal("out-of-range or duplicate locator page was accepted")
		}
	}
	full := make([]historicalAuditLocator, 128)
	for index := range full {
		full[index] = historicalAuditLocator{ID: fmt.Sprintf("00000000-0000-0000-0000-%012x", index), At: query.From}
	}
	wire, _ = json.Marshal(full)
	if got, err := decodeHistoricalAuditLocators(wire, query); err != nil || len(got) != 128 {
		t.Fatal("exact locator ceiling was refused", err)
	}
	full = append(full, historicalAuditLocator{ID: "00000000-0000-0000-0000-000000000080", At: query.From})
	wire, _ = json.Marshal(full)
	if _, err := decodeHistoricalAuditLocators(wire, query); err == nil {
		t.Fatal("locator page exceeded its physical lookup cap")
	}
}
