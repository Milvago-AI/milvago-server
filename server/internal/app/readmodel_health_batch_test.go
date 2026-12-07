package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func seedHealthBatchDevices(t *testing.T, p *projectionFixture, at time.Time, counts []int) []string {
	t.Helper()
	devices := make([]string, len(counts))
	for n, count := range counts {
		devices[n] = fmt.Sprintf("00000000-0000-0000-0000-%012d", n)
		if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2::uuid,sha256(convert_to($2::uuid::text,'UTF8')),'Synthetic batch host','test','test','approved')`, p.org, devices[n]); err != nil {
			t.Fatal(err)
		}
		seedHealthProjectionReport(t, p, devices[n], "00000000-0000-0000-0000-000000000000", at, fmt.Sprintf(`[{"domain":"synthetic.example.invalid","count":%d}]`, count))
	}
	return devices
}

func TestHealthProjectionManySharesReportBudgetAcrossDistinctDevices(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	seedHealthBatchDevices(t, p, at, []int{1, 2, 3})
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_candidate_observations WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 2)
	if err != nil || pass.Claimed != 3 || pass.Completed != 2 || pass.Reports != 2 || pass.Candidates != 2 || pass.Deferred {
		t.Fatal("health batch multiplied its report budget or acknowledged unprocessed work", pass, err)
	}
	assertHealthProjectionState(t, p, 1, 1, 2, 3)
	makeHealthProjectionDue(t, p)
	if pass, err = processHealthProjectionMany(ctx, pool, p.org, 32, 2); err != nil || pass.Claimed != 1 || pass.Completed != 1 || pass.Reports != 1 || pass.Candidates != 1 {
		t.Fatal("health batch did not finish its remaining device", pass, err)
	}
	assertHealthProjectionState(t, p, 0, 0, 3, 6)
	for _, invalid := range []int{0, maxHealthPublicationPage + 1} {
		if _, err = processHealthProjectionMany(ctx, nil, p.org, invalid, 32); err == nil {
			t.Fatal("invalid hour bound accepted")
		}
		if _, err = processHealthProjectionMany(ctx, nil, p.org, 32, invalid); err == nil {
			t.Fatal("invalid report bound accepted")
		}
	}
}

func TestHealthProjectionManySupportsWidePage(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := t.Context()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	counts := make([]int, maxHealthPublicationPage)
	for i := range counts {
		counts[i] = 1
	}
	devices := seedHealthBatchDevices(t, p, at, counts)
	pass, err := processHealthProjectionMany(ctx, pool, p.org, maxHealthPublicationPage, maxHealthPublicationPage)
	if err != nil || pass.Claimed != len(counts) || pass.Completed != len(counts) || pass.Reports != len(counts) || pass.Candidates != int64(len(counts)) {
		t.Fatal("wide health publication did not consume exactly one bounded page", pass, err)
	}
	assertHealthProjectionState(t, p, 0, 0, len(counts), len(counts))
	_, err = p.admin.Exec(ctx, "SELECT reports FROM public.publish_health_projection_hours($1,$2::uuid[],$3::timestamptz[],$4)",
		p.org, devices[:1], []time.Time{at.Truncate(time.Hour)}, maxHealthPublicationPage+1)
	var invalid *pgconn.PgError
	if !errors.As(err, &invalid) || invalid.Code != "22023" {
		t.Fatal("wide health publication accepted an oversized request", err)
	}
}

func TestHealthProjectionManyFailurePreservesAllClaimsAndRecoversMissingSource(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	devices := seedHealthBatchDevices(t, p, at, []int{1, 1, -1})
	pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 32)
	if err == nil || !pass.Deferred || pass.Claimed != 3 || pass.Completed != 0 || pass.Reports != 0 || pass.Candidates != 0 {
		t.Fatal("failed health batch partially acknowledged work", pass, err)
	}
	assertHealthProjectionState(t, p, 3, 3, 3, 1)
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND device_id=$2`, p.org, devices[2]); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	var candidates int64
	for range 3 {
		pass, err = processHealthProjectionMany(ctx, pool, p.org, 32, 32)
		if err != nil || pass.Claimed != 1 || pass.Completed != 1 || pass.Reports != 1 {
			t.Fatal("failed health hours did not retry individually", pass, err)
		}
		candidates += pass.Candidates
	}
	if candidates != 2 {
		t.Fatal("health batch lost deleted-source cleanup", candidates)
	}
	assertHealthProjectionState(t, p, 0, 0, 2, 2)
}

func TestHealthProjectionManyPinsSourceWithoutForeignKeyWait(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	devices := seedHealthBatchDevices(t, p, at, []int{1, 1})
	holder, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(context.Background())
	if _, err = holder.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	tx, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var id string
	if err = tx.QueryRow(ctx, `SELECT id::text FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 FOR UPDATE`, p.org, devices[1]).Scan(&id); err != nil {
		t.Fatal(err)
	}
	pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 32)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55P03" || !strings.Contains(failure.Message, "could not obtain lock on row in relation") || !pass.Deferred || pass.Claimed != 2 || pass.Reports != 0 || pass.Candidates != 0 {
		t.Fatal("health batch waited on a deleting source FK", pass, err)
	}
	assertHealthProjectionState(t, p, 2, 2, 2, 2)
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	makeHealthProjectionDue(t, p)
	for range 2 {
		if pass, err = processHealthProjectionMany(ctx, pool, p.org, 32, 32); err != nil || pass.Reports != 1 || pass.Completed != 1 || pass.Candidates != 1 {
			t.Fatal("health batch did not recover its exact source set individually", pass, err)
		}
	}
}

func TestHealthProjectionManyRejectsMalformedHourArraysBeforeAcknowledgement(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	devices := seedHealthBatchDevices(t, p, at, []int{1})
	for _, arguments := range []string{
		`ARRAY[$2::uuid,$2::uuid],ARRAY[$3::timestamptz,$3::timestamptz]`,
		`ARRAY[$2::uuid],ARRAY[$3::timestamptz,$3::timestamptz+interval '1 hour']`,
		`ARRAY[$2::uuid,$2::uuid],ARRAY[$3::timestamptz,$3::timestamptz+interval '24 hours']`,
		`ARRAY[ARRAY[$2::uuid]],ARRAY[ARRAY[$3::timestamptz]]`,
		`ARRAY[$2::uuid,NULL::uuid],ARRAY[$3::timestamptz,$3::timestamptz+interval '1 hour']`,
	} {
		tx, err := beginReadmodelWork(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer rollbackReadmodelWork(tx)
			_, err = tx.Exec(ctx, `SELECT * FROM public.publish_health_projection_hours($1,`+arguments+`,32)`, p.org, devices[0], at.Truncate(time.Hour))
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "22023" {
				t.Fatal("invalid health scope arrays reached publication", arguments, err)
			}
		}()
	}
	assertHealthProjectionState(t, p, 1, 1, 1, 1)
}

func TestHealthProjectionManyBoundsDenseCandidateReportsAcrossThirtyTwoDevices(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	counts := make([]int, 32)
	for n := range counts {
		counts[n] = 1
	}
	seedHealthBatchDevices(t, p, at, counts)
	candidates := make([]string, 128)
	for n := range candidates {
		candidates[n] = fmt.Sprintf(`{"domain":"service%d.example.invalid","count":1}`, n)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.detector_health SET payload=jsonb_set(payload,'{candidates}',$2::jsonb) WHERE organization_id=$1`, p.org, "["+strings.Join(candidates, ",")+"]"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_candidate_observations WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	pass, err := processHealthProjectionMany(ctx, pool, p.org, 32, 4)
	if err != nil || pass.Claimed != 32 || pass.Completed != 4 || pass.Reports != 4 || pass.Candidates != 512 {
		t.Fatal("dense health scopes multiplied the shared report budget", pass, err)
	}
	assertHealthProjectionState(t, p, 28, 28, 512, 512)
	makeHealthProjectionDue(t, p)
	if pass, err = processHealthProjectionMany(ctx, pool, p.org, 32, 32); err != nil || pass.Claimed != 28 || pass.Completed != 28 || pass.Reports != 28 || pass.Candidates != 3584 {
		t.Fatal("dense health scopes lost the unprocessed remainder", pass, err)
	}
	assertHealthProjectionState(t, p, 0, 0, 4096, 4096)
}

func TestHealthProjectionManyDoesNotStarveShortHoursBehindBusyDevice(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	devices := seedHealthBatchDevices(t, p, at, []int{1, 7})
	for n := 1; n < 40; n++ {
		seedHealthProjectionReport(t, p, devices[0], fmt.Sprintf("00000000-0000-0000-0000-%012d", n), at.Add(time.Duration(n)*time.Microsecond), `[{"domain":"synthetic.example.invalid","count":1}]`)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.detector_candidate_observations WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := processHealthProjectionMany(ctx, pool, p.org, 2, 2); err != nil || pass.Claimed != 2 || pass.Completed != 1 || pass.Reports != 2 || pass.Candidates != 2 {
		t.Fatal("busy health hour monopolized another device's first report", pass, err)
	}
	assertHealthProjectionState(t, p, 39, 1, 2, 8)
}
