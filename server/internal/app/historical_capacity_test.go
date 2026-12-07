package app

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
)

func TestHistoricalCapacityConfigurationUsesDurableBudget(t *testing.T) {
	historicalServingConfigFixture(t)
	for _, size := range []int64{64<<20 + 1, 256 << 20, historicalMaximumReservation} {
		t.Setenv("HISTORICAL_JOB_RESERVATION_BYTES", strconv.FormatInt(size, 10))
		config, err := LoadConfig()
		if err != nil || config.HistoricalReservation != size {
			t.Fatal("valid storage reservation rejected", size, err)
		}
	}
	t.Setenv("HISTORICAL_JOB_RESERVATION_BYTES", strconv.FormatInt(historicalMaximumReservation+1, 10))
	if _, err := LoadConfig(); err == nil {
		t.Fatal("reservation exceeded the database hard ceiling")
	}
}

func TestHistoricalCapacityAdmissionKeepsActorQuotaAndIdempotency(t *testing.T) {
	p, _, q := historicalAuditFixture(t)
	ctx := context.Background()
	const reservation = int64(256 << 20)
	if _, err := p.admin.Exec(ctx, `UPDATE public.historical_budget SET max_jobs=4,org_jobs=4,actor_jobs=4,max_bytes=$1,org_bytes=$2,actor_bytes=$3`, reservation*2, reservation+reservation/2, reservation); err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	if err := p.a.registerHistoricalAuditRoutes(ring, reservation); err != nil {
		t.Fatal("large durable budget could not be registered", err)
	}
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	first := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", raw, historicalTestID(4300), nil)
	requireHTTP(t, first, 202)
	id := historicalHTTPID(t, first)
	retry := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", raw, historicalTestID(4300), nil)
	requireHTTP(t, retry, 202)
	if historicalHTTPID(t, retry) != id {
		t.Fatal("retry created another storage reservation")
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", raw, historicalTestID(4301), nil), 429)
	var jobs, count int
	var reserved, used, total int64
	if err = p.admin.QueryRow(ctx, `SELECT reserved_jobs,reserved_bytes,(SELECT count(*) FROM public.historical_jobs),(SELECT used_bytes FROM public.historical_jobs WHERE job_id=$1),(SELECT reserved_bytes FROM public.historical_jobs WHERE job_id=$1) FROM public.historical_budget`, id).Scan(&jobs, &total, &count, &used, &reserved); err != nil {
		t.Fatal(err)
	}
	if jobs != 1 || count != 1 || reserved != reservation || total != reservation || used <= 0 || used > 16384 {
		t.Fatal("large quota allocated payloads or bypassed accounting", jobs, count, reserved, total, used)
	}
}

func TestHistoricalCapacityBootstrapRefusesActorBudgetOverflow(t *testing.T) {
	p := newProjectionFixture(t)
	config := historicalBootstrapFixtureConfig(p)
	config.HistoricalReservation = 256 << 20
	if err := initializeHistoricalBootstrap(context.Background(), p.admin, config); err == nil {
		t.Fatal("configuration exceeded the declared actor budget")
	}
}
