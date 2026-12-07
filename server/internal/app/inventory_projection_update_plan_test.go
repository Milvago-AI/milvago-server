package app

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestInventoryProjectionReportUpdatePrunesReceivedDay(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	id := "d9100000-0000-4000-8000-000000000001"
	if _, err := p.admin.Exec(ctx, `INSERT INTO detector_health(organization_id,device_id,id,received_at,payload)
 VALUES($1,$2,$3,$4,'{"candidates":[{"domain":"one.example.invalid","count":3}]}')`, p.org, p.device, id, at); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var definition string
	if err = tx.QueryRow(ctx, `SELECT pg_get_functiondef('public.project_detector_candidates()'::regprocedure)`).Scan(&definition); err != nil {
		t.Fatal(err)
	}
	// Explain the DELETE from the installed trigger, not an independently
	// restated query that could drift away from its actual migration definition.
	statements := regexp.MustCompile(`(?s)DELETE FROM public\.detector_candidate_observations\s+WHERE (.*?);`).FindAllStringSubmatch(definition, -1)
	if len(statements) != 1 {
		t.Fatal("candidate update needs review of its deletion plan")
	}
	predicate := statements[0][1]
	args := []any{p.org, p.device, id}
	if strings.Contains(predicate, "OLD.received_at") {
		args = append(args, at)
	}
	for _, replacement := range []struct{ old, parameter string }{
		{"OLD.organization_id", "$1::uuid"}, {"OLD.device_id", "$2::uuid"}, {"OLD.id", "$3::uuid"}, {"OLD.received_at", "$4::timestamptz"},
	} {
		predicate = strings.ReplaceAll(predicate, replacement.old, replacement.parameter)
	}
	var raw []byte
	if err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) DELETE FROM public.detector_candidate_observations WHERE `+predicate, args...).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plans []struct{ Plan readPlan }
	if err = json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
		t.Fatal("candidate deletion plan missing", err)
	}
	leaves := map[string]bool{}
	var visit func(readPlan)
	visit = func(node readPlan) {
		if strings.HasPrefix(node.Relation, "detector_candidate_observations_d") {
			leaves[node.Relation] = true
		}
		for _, child := range node.Children {
			visit(child)
		}
	}
	visit(plans[0].Plan)
	if len(leaves) != 1 {
		t.Errorf("one report update planned %d candidate days", len(leaves))
	}
	var locked int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE l.pid=pg_backend_pid()
 AND l.mode='RowExclusiveLock' AND c.relkind IN ('r','p') AND c.relname LIKE 'detector_candidate_observations%'`).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	t.Logf("candidate_report_update planned_days=%d row_exclusive_source_tables=%d", len(leaves), locked)
	if _, err = tx.Exec(ctx, `UPDATE detector_health SET expires_at=expires_at WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND received_at=$4`, p.org, p.device, id, at); err != nil {
		t.Fatal(err)
	}
	var observations int
	if err = tx.QueryRow(ctx, `SELECT observations FROM detector_candidate_observations WHERE organization_id=$1 AND device_id=$2 AND report_id=$3 AND received_at=$4`, p.org, p.device, id, at).Scan(&observations); err != nil || observations != 3 {
		t.Fatal("report update did not reconstruct exact candidate observations", observations, err)
	}
}
