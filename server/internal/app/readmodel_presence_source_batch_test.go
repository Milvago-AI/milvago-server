package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type presenceSourcePlan struct {
	Hit, Read, Temporary int64
}

type presenceSourcePlanTx struct {
	pgx.Tx
	plans []presenceSourcePlan
}

func (p *presenceSourcePlanTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if !strings.Contains(sql, "public.shadow_events") ||
		(!strings.Contains(sql, "INSERT INTO public.readmodel_presence_buckets") && !strings.Contains(sql, "INSERT INTO public.readmodel_presence_hours")) {
		return p.Tx.Exec(ctx, sql, args...)
	}
	var raw []byte
	err := p.Tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON,TIMING OFF) "+sql, args...).Scan(&raw)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	var document []struct {
		Plan struct {
			Hit       int64 `json:"Shared Hit Blocks"`
			Read      int64 `json:"Shared Read Blocks"`
			Temporary int64 `json:"Temp Written Blocks"`
		}
	}
	if err = json.Unmarshal(raw, &document); err != nil || len(document) != 1 {
		return pgconn.CommandTag{}, fmt.Errorf("invalid presence source explain document")
	}
	plan := document[0].Plan
	p.plans = append(p.plans, presenceSourcePlan{plan.Hit, plan.Read, plan.Temporary})
	// EXPLAIN ANALYZE already performed this INSERT inside the caller's transaction.
	return pgconn.NewCommandTag("INSERT 0 0"), nil
}

func TestPresenceReadmodelSourceBatchBoundsReadsAndKeepsExactHourPairs(t *testing.T) {
	p, pool := newRestrictedProjectorFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	prepareFixtureFactDay(t, p.admin, day)
	devices := make([]string, 32)
	for i := range devices {
		devices[i] = fmt.Sprintf("f3830000-0000-4000-8000-%012d", i+1)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,d.id,decode(md5(d.id::text)||md5('synthetic-cohort-credential'),'hex'),'Synthetic cohort','test','1','approved'
 FROM unnest($2::uuid[]) d(id)`, p.org, devices); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,d.id,md5('cohort-fact/'||d.id::text||'/'||h||'/'||n)::uuid,
 $3::timestamptz+h*interval '1 hour'+(4+n)*interval '1 minute','navigation',
 CASE WHEN n=2 THEN 'two.example.invalid' ELSE 'one.example.invalid' END,'browser','synthetic',
 CASE WHEN n=2 THEN 'blocked' ELSE 'observed' END,1,0,'unknown',
 CASE WHEN n=3 THEN 'network' ELSE 'presence' END
 FROM unnest($2::uuid[]) d(id) CROSS JOIN generate_series(0,3) h CROSS JOIN generate_series(1,3) n`, p.org, devices, day); err != nil {
		t.Fatal(err)
	}
	// The first half requests hours zero/two, the second hours one/three.
	// All four hours exist for every device, exposing an accidental cross-product.
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1 AND device_id=ANY($2::uuid[])
 AND ((device_id=ANY($4::uuid[]) AND bucket_start IN($3::timestamptz+interval '1 hour',$3::timestamptz+interval '3 hours'))
 OR (device_id<>ALL($4::uuid[]) AND bucket_start IN($3::timestamptz,$3::timestamptz+interval '2 hours')))`, p.org, devices, day, devices[:16]); err != nil {
		t.Fatal(err)
	}
	// Keep the fixture's existing device outside the page. No ANALYZE or planner
	// switch masks the cold-statistics case which previously chose a broad index.
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,$2,md5('cohort-unrelated/'||n)::uuid,$3::timestamptz+interval '10 minutes',
 'navigation','unrelated.example.invalid','browser','synthetic','observed',1,0,'unknown','presence'
 FROM generate_series(1,8000)n`, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	tx, err := beginReadmodelWork(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	claims, err := claimReadmodelBatch(ctx, tx, p.org, 64)
	if err != nil || len(claims) != 64 {
		t.Fatal("cohort did not claim its bounded page", len(claims), err)
	}
	buckets := make([]readmodelBucket, 0, 64)
	wanted := map[string]map[int64]bool{}
	for i, device := range devices {
		offset := time.Duration(i/16) * time.Hour
		wanted[device] = map[int64]bool{day.Add(offset).Unix(): true, day.Add(offset + 2*time.Hour).Unix(): true}
	}
	for _, claim := range claims {
		if !wanted[claim.Bucket.DeviceID][claim.Bucket.Start.Unix()] {
			t.Fatal("cohort claimed an unrequested scope")
		}
		buckets = append(buckets, claim.Bucket)
	}
	explained := &presenceSourcePlanTx{Tx: tx}
	if err = rebuildPresenceBuckets(ctx, explained, buckets); err != nil {
		t.Fatal(err)
	}
	if len(explained.plans) != 1 {
		t.Fatal("hourly presence rebuild did not share its source scan", len(explained.plans))
	}
	for i, plan := range explained.plans {
		t.Logf("presence_source_cohort statement=%d targets=64 unrelated_events=8000 hit=%d read=%d temp=%d", i, plan.Hit, plan.Read, plan.Temporary)
		if plan.Hit+plan.Read > 20000 || plan.Temporary > 256 {
			t.Error("bounded cohort reread unrelated source or spilled excessive aggregate state", plan)
		}
	}
	var roots, facts, hours, visits, blocked, widened int
	if err = tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.readmodel_presence_buckets WHERE organization_id=$1 AND device_id=ANY($2::uuid[])),
 (SELECT coalesce(sum(source_events),0) FROM public.readmodel_presence_buckets WHERE organization_id=$1 AND device_id=ANY($2::uuid[])),
 count(*),coalesce(sum(visits),0),coalesce(sum(blocked),0),
 count(*) FILTER(WHERE
 (device_id=ANY($4::uuid[]) AND bucket_start<>ALL(ARRAY[$3::timestamptz,$3::timestamptz+interval '2 hours']))
 OR (device_id<>ALL($4::uuid[]) AND bucket_start<>ALL(ARRAY[$3::timestamptz+interval '1 hour',$3::timestamptz+interval '3 hours'])))
 FROM public.readmodel_presence_hours WHERE organization_id=$1 AND device_id=ANY($2::uuid[])`, p.org, devices, day, devices[:16]).
		Scan(&roots, &facts, &hours, &visits, &blocked, &widened); err != nil ||
		roots != 64 || facts != 128 || hours != 128 || visits != 128 || blocked != 64 || widened != 0 {
		t.Fatal("cohort changed its exact source, detector or device/hour scope", roots, facts, hours, visits, blocked, widened, err)
	}
	rollbackReadmodelWork(tx)
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_presence_buckets WHERE organization_id=$1 AND device_id=ANY($2::uuid[])`, p.org, devices).Scan(&roots); err != nil || roots != 0 {
		t.Fatal("diagnostic publication escaped its transaction", roots, err)
	}
}
