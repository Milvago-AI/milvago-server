package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func seedDiscoveryCurrent(t *testing.T, p *projectionFixture, device string, count int) {
	t.Helper()
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.discovery_entities(organization_id,device_id,scope,id,kind,sequence)
 SELECT $1,$2,'host','synthetic/'||n,'process',1 FROM generate_series(1,$3::integer) n`, p.org, device, count); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.discovery_identifications
 (organization_id,device_id,scope,entity_id,application_id,signature_id,signature_revision,state,evidence,sequence)
 SELECT $1,$2,'host','synthetic/'||n,'synthetic-current',s,1,
 CASE WHEN s='one' THEN 'executed' ELSE 'installed' END,'[]',1
 FROM generate_series(1,$3::integer) n CROSS JOIN unnest(ARRAY['one','two']) s`, p.org, device, count); err != nil {
		t.Fatal(err)
	}
}

func drainDiscoveryCurrent(t *testing.T, p *projectionFixture, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	for range 8 {
		if _, err := maintainDiscoveryCurrent(ctx, pool, p.org); err != nil {
			t.Fatal(err)
		}
	}
	for range 32 {
		if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_discovery_current_work SET queued_at=clock_timestamp()-interval '1 second',available_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
			t.Fatal(err)
		}
		pass, err := processDiscoveryCurrentBatch(ctx, pool, p.org)
		if err != nil || pass.Deferred != 0 {
			t.Fatal(pass, err)
		}
		if pass.Claimed == 0 {
			return
		}
	}
	t.Fatal("current discovery queue did not drain within finite fixture bound")
}

func discoveryCurrentRuntimeTx(t *testing.T, p *projectionFixture) pgx.Tx {
	t.Helper()
	tx, err := tenantTx(context.Background(), p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func assertDiscoveryCurrentExactTx(t *testing.T, p *projectionFixture, tx pgx.Tx) int64 {
	t.Helper()
	var same bool
	var total int64
	if err := tx.QueryRow(context.Background(), `WITH actual AS MATERIALIZED(
 SELECT * FROM public.read_discovery_current_scopes($1,ARRAY[]::text[],true)), expected AS (
 SELECT application_id,device_id,scope,count(*)::bigint observations,count(DISTINCT entity_id)::bigint instances,
 min(first_seen),max(last_seen),bool_or(state='executed'),bool_or(state='indication'),bool_or(state='installed'),bool_or(state='interface_recognized')
 FROM public.discovery_identifications WHERE organization_id=$1 AND expires_at>now() GROUP BY application_id,device_id,scope)
 SELECT NOT EXISTS((SELECT * FROM actual EXCEPT ALL SELECT * FROM expected) UNION ALL
 (SELECT * FROM expected EXCEPT ALL SELECT * FROM actual)),coalesce((SELECT sum(observations) FROM actual),0)::bigint`, p.org).Scan(&same, &total); err != nil || !same {
		t.Fatal("current inventory differs from independent source oracle", same, err)
	}
	if err := tx.QueryRow(context.Background(), `WITH actual AS(SELECT * FROM public.read_discovery_current_keys($1,'','',101)),
 expected AS(SELECT DISTINCT application_id FROM public.discovery_identifications WHERE organization_id=$1 AND expires_at>now() AND application_id>'' ORDER BY application_id LIMIT 101)
 SELECT NOT EXISTS((SELECT * FROM actual EXCEPT ALL SELECT * FROM expected) UNION ALL (SELECT * FROM expected EXCEPT ALL SELECT * FROM actual))`, p.org).Scan(&same); err != nil || !same {
		t.Fatal("current inventory key pages differ from source", same, err)
	}
	return total
}

func assertDiscoveryCurrentExact(t *testing.T, p *projectionFixture) int64 {
	t.Helper()
	tx := discoveryCurrentRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	return assertDiscoveryCurrentExactTx(t, p, tx)
}

func requireDiscoveryCurrentRejection(t *testing.T, err error, codes ...string) {
	t.Helper()
	var failure *pgconn.PgError
	if !errors.As(err, &failure) {
		t.Fatal("expected a PostgreSQL rejection", err)
	}
	for _, code := range codes {
		if failure.Code == code {
			return
		}
	}
	t.Fatal("unexpected rejection instead of tested authority or bound", failure.Code, err)
}

func TestDiscoveryCurrentCachedReadsAvoidSourceScan(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	seedDiscoveryCurrent(t, p, p.device, 8192)
	if got := assertDiscoveryCurrentExact(t, p); got != 16384 {
		t.Fatal(got)
	}
	drainDiscoveryCurrent(t, p, pool)
	if got := assertDiscoveryCurrentExact(t, p); got != 16384 {
		t.Fatal(got)
	}
	tx := discoveryCurrentRuntimeTx(t, p)
	scans := func() int64 {
		var n int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_scan+coalesce(idx_scan,0)),0)::bigint FROM pg_stat_xact_user_tables WHERE relid='public.discovery_identifications'::regclass`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var total, instances int64
	before := scans()
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.discovery_identifications WHERE organization_id=$1 AND expires_at>now()`, p.org).Scan(&total); err != nil || total != 16384 {
		t.Fatal(total, err)
	}
	if scans() <= before {
		t.Fatal("source scan oracle missed raw negative control")
	}
	before = scans()
	if err := tx.QueryRow(ctx, `SELECT sum(observations)::bigint,sum(instances)::bigint FROM public.read_discovery_current_scopes($1,ARRAY['synthetic-current'],false)`, p.org).Scan(&total, &instances); err != nil || total != 16384 || instances != 8192 {
		t.Fatal(total, instances, err)
	}
	var keys int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.read_discovery_current_keys($1,'','CURRENT',2)`, p.org).Scan(&keys); err != nil || keys != 1 {
		t.Fatal(keys, err)
	}
	if scans() != before {
		t.Fatal("warm current inventory scanned raw identifications", scans()-before)
	}
	rollbackReadmodelWork(tx)
	response := p.as("owner", "GET", "/api/discovery/applications?q=synthetic-current", nil)
	requireHTTP(t, response, 200)
	var page struct {
		Items []struct {
			ID        string `json:"id"`
			Instances int    `json:"instances"`
			Devices   int    `json:"devices"`
		} `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) != 1 || page.Items[0].Instances != 8192 || page.Items[0].Devices != 1 {
		t.Fatal("application page lost distinct entity semantics", page, err)
	}
	tx = discoveryCurrentRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	for _, projected := range []bool{false, true} {
		var review string
		var first, last any
		if err := tx.QueryRow(ctx, discoveryApplicationTotalsQuery(nil, projected), p.org, "synthetic-current").Scan(&total, &review, &first, &last); err != nil || total != 16384 {
			t.Fatal("application detail lost signature observations", total, err)
		}
	}
}

func TestDiscoveryCurrentMutationsAndClockExpiryRemainExact(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	seedDiscoveryCurrent(t, p, p.device, 2)
	drainDiscoveryCurrent(t, p, pool)
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_identifications SET evidence='[{"synthetic":true}]' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_discovery_current_work WHERE organization_id=$1`, p.org).Scan(&pending); err != nil || pending != 0 {
		t.Fatal("evidence-only update dirtied aggregate", pending, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_identifications SET application_id='synthetic-moved',state='interface_recognized',last_seen=clock_timestamp() WHERE organization_id=$1 AND signature_id='one'`, p.org); err != nil {
		t.Fatal(err)
	}
	if got := assertDiscoveryCurrentExact(t, p); got != 4 {
		t.Fatal(got)
	}
	drainDiscoveryCurrent(t, p, pool)
	if got := assertDiscoveryCurrentExact(t, p); got != 4 {
		t.Fatal(got)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.discovery_entities WHERE organization_id=$1 AND id='synthetic/2'`, p.org); err != nil {
		t.Fatal(err)
	}
	if got := assertDiscoveryCurrentExact(t, p); got != 2 {
		t.Fatal(got)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_identifications SET expires_at=clock_timestamp()+interval '3 seconds' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	drainDiscoveryCurrent(t, p, pool)
	time.Sleep(3100 * time.Millisecond)
	if got := assertDiscoveryCurrentExact(t, p); got != 0 {
		t.Fatal("expired rows survived without a new report", got)
	}
	drainDiscoveryCurrent(t, p, pool)
	var empty bool
	if err := p.admin.QueryRow(ctx, `SELECT source_rows=0 AND valid_until IS NULL FROM public.readmodel_discovery_current_buckets WHERE organization_id=$1 AND device_id=$2`, p.org, p.device).Scan(&empty); err != nil || !empty {
		t.Fatal("empty current model would continuously expire", empty, err)
	}
}

func TestDiscoveryCurrentOlderReaderCannotUseNewerExpirySnapshot(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	seedDiscoveryCurrent(t, p, p.device, 1)
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_identifications SET expires_at=clock_timestamp()+interval '2 seconds' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	reader := discoveryCurrentRuntimeTx(t, p)
	defer rollbackReadmodelWork(reader)
	if got := assertDiscoveryCurrentExactTx(t, p, reader); got != 2 {
		t.Fatal(got)
	}
	time.Sleep(2100 * time.Millisecond)
	drainDiscoveryCurrent(t, p, pool)
	if got := assertDiscoveryCurrentExactTx(t, p, reader); got != 2 {
		t.Fatal("newer publication changed a reader's transaction-time expiry", got)
	}
	if got := assertDiscoveryCurrentExact(t, p); got != 0 {
		t.Fatal(got)
	}
}

func TestDiscoveryCurrentPublicationRollbackRetainsMarker(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	seedDiscoveryCurrent(t, p, p.device, 1)
	pass, err := processReadmodelBatchQueue(ctx, pool, p.org, 64, 0, false, "discovery", discoveryCurrentReadmodelQueue, func(ctx context.Context, tx pgx.Tx, b []readmodelBucket) error {
		if err := publishDiscoveryCurrentBuckets(ctx, tx, b); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT 1/0`)
		return err
	})
	if err == nil || pass.Deferred != 1 || pass.Published != 0 {
		t.Fatal(pass, err)
	}
	var clean bool
	if err := p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.readmodel_discovery_current_buckets WHERE organization_id=$1)
 AND EXISTS(SELECT 1 FROM public.readmodel_discovery_current_work WHERE organization_id=$1 AND attempts=1 AND available_at>now())`, p.org).Scan(&clean); err != nil || !clean {
		t.Fatal("failed publication leaked model or acknowledged its marker", clean, err)
	}
	if got := assertDiscoveryCurrentExact(t, p); got != 2 {
		t.Fatal(got)
	}
	drainDiscoveryCurrent(t, p, pool)
	if got := assertDiscoveryCurrentExact(t, p); got != 2 {
		t.Fatal(got)
	}
}

func TestDiscoveryCurrentPrivateAuthorityAndMalformedInputs(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	for _, principal := range []*pgxpool.Pool{p.a.db, pool} {
		for _, sql := range []string{`SELECT * FROM public.readmodel_discovery_current_rows`, `SELECT evidence FROM public.discovery_identifications`} {
			if principal == p.a.db && sql == `SELECT evidence FROM public.discovery_identifications` {
				continue
			}
			tx, err := tenantTx(ctx, principal, p.org)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, sql)
			requireDiscoveryCurrentRejection(t, err, "42501")
			rollbackReadmodelWork(tx)
		}
	}
	for _, sql := range []string{
		`SELECT public.publish_discovery_current_devices($1,ARRAY[]::uuid[])`,
		`SELECT public.maintain_discovery_current($1,1)`,
		`DELETE FROM public.readmodel_discovery_current_work WHERE organization_id=$1`,
		`SELECT * FROM public.read_discovery_current_keys('d4330000-0000-4000-8000-000000000001','','',1) WHERE $1::uuid IS NOT NULL`,
		`SELECT * FROM public.read_discovery_current_keys($1,'','',102)`,
		`SELECT * FROM public.read_discovery_current_keys($1,repeat('x',201),'',1)`,
		`SELECT * FROM public.read_discovery_current_scopes($1,ARRAY[NULL]::text[],false)`,
	} {
		tx := discoveryCurrentRuntimeTx(t, p)
		_, err := tx.Exec(ctx, sql, p.org)
		requireDiscoveryCurrentRejection(t, err, "42501", "22023")
		rollbackReadmodelWork(tx)
	}
	for _, sql := range []string{
		`SELECT public.publish_discovery_current_devices($1,ARRAY[]::uuid[])`,
		`SELECT public.publish_discovery_current_devices($1,ARRAY[$2::uuid,$2::uuid])`,
		`SELECT public.publish_discovery_current_devices($1,ARRAY[$2::uuid])`,
		`SELECT public.maintain_discovery_current($1,65) WHERE $2::uuid IS NOT NULL`,
	} {
		tx, err := tenantTx(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		// All queries use both parameters, including the empty-array case.
		if sql == `SELECT public.publish_discovery_current_devices($1,ARRAY[]::uuid[])` {
			sql += ` WHERE $2::uuid IS NOT NULL`
		}
		_, err = tx.Exec(ctx, sql, p.org, p.device)
		requireDiscoveryCurrentRejection(t, err, "22023", "55000")
		rollbackReadmodelWork(tx)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.discovery_identifications DISABLE TRIGGER queue_discovery_current_change`); err != nil {
		t.Fatal(err)
	}
	if _, err := discoveryCurrentInstalled(ctx, p.admin); err == nil {
		t.Fatal("disabled producer admitted a stale model")
	}
}

func TestDiscoveryCurrentRealGoReportAndReplay(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	_, report := discoveryCurrentReportFixture(t, p.observabilityFixture)
	ctx := context.Background()
	requireHTTP(t, report(ctx, 100), 200)
	requireHTTP(t, report(ctx, 100), 200)
	if got := assertDiscoveryCurrentExact(t, p); got != 1 {
		t.Fatal("replayed ingestion changed observations", got)
	}
	drainDiscoveryCurrent(t, p, pool)
	if got := assertDiscoveryCurrentExact(t, p); got != 1 {
		t.Fatal(got)
	}
	requireHTTP(t, report(ctx, 101), 200)
	if got := assertDiscoveryCurrentExact(t, p); got != 1 {
		t.Fatal(got)
	}
	drainDiscoveryCurrent(t, p, pool)
	if got := assertDiscoveryCurrentExact(t, p); got != 1 {
		t.Fatal(got)
	}
	requireHTTP(t, p.as("owner", "GET", "/api/discovery/applications/openclaw", nil), 200)
}

func TestDiscoveryCurrentZeroUUIDAndOnlineIndexRepair(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	const zero = "00000000-0000-0000-0000-000000000000"
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,$3,'','test','0.7.0','approved')`, p.org, zero, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	seedDiscoveryCurrent(t, p, zero, 1)
	drainDiscoveryCurrent(t, p, pool)
	for _, index := range []string{"readmodel_discovery_current_work_due", "readmodel_discovery_current_expiry", "readmodel_discovery_current_application"} {
		if _, err := p.admin.Exec(ctx, `DROP INDEX public.`+pgx.Identifier{index}.Sanitize()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := discoveryCurrentInstalled(ctx, p.admin); err == nil {
		t.Fatal("missing model indexes did not close readiness")
	}
	if err := prepareProductionReadmodelIndexes(ctx, p.admin); err != nil {
		t.Fatal(err)
	}
	if installed, err := discoveryCurrentInstalled(ctx, p.admin); err != nil || !installed {
		t.Fatal(installed, err)
	}
	if got := assertDiscoveryCurrentExact(t, p); got != 2 {
		t.Fatal("zero UUID omitted from bootstrap", got)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.devices WHERE organization_id=$1 AND id=$2`, p.org, zero); err != nil {
		t.Fatal(err)
	}
	if got := assertDiscoveryCurrentExact(t, p); got != 0 {
		t.Fatal("device cascade left projected inventory", got)
	}
}

func TestDiscoveryCurrentPaginationSummaryAndReadOnlyRefresh(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx := context.Background()
	const second = "d4330000-0000-4000-8000-000000000002"
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,$3,'','test','0.7.0','approved')`, p.org, second, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	seedDiscoveryCurrent(t, p, p.device, 120)
	seedDiscoveryCurrent(t, p, second, 1)
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_identifications SET application_id=CASE
 WHEN device_id=$2::uuid OR entity_id='synthetic/120' THEN 'z-qualified' ELSE 'a-'||lpad(split_part(entity_id,'/',2),3,'0') END WHERE organization_id=$1`, p.org, second); err != nil {
		t.Fatal(err)
	}
	drainDiscoveryCurrent(t, p, pool)
	tx := discoveryCurrentRuntimeTx(t, p)
	for _, projected := range []bool{false, true} {
		rows, err := tx.Query(ctx, discoverySummaryQuery(nil, projected), p.org, 2)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for rows.Next() {
			var app string
			var devices int
			if err := rows.Scan(&app, &devices); err != nil {
				t.Fatal(err)
			}
			if app != "z-qualified" || devices != 2 {
				t.Fatal("summary applied page limit before k-anonymity", app, devices)
			}
			count++
		}
		if err := rows.Err(); err != nil || count != 1 {
			t.Fatal(count, err)
		}
		rows.Close()
	}
	var keys []string
	if err := tx.QueryRow(ctx, `SELECT array_agg(application_id ORDER BY application_id) FROM public.read_discovery_current_keys($1,'a-050','A-',2)`, p.org).Scan(&keys); err != nil || len(keys) != 2 || keys[0] != "a-051" || keys[1] != "a-052" {
		t.Fatal(keys, err)
	}
	rollbackReadmodelWork(tx)
	key := discoveryReadKey{organization: p.org, query: "a-", after: "a-050", limit: 2}
	raw, err := p.a.refreshDiscoveryApplications(ctx, key, discoveryAdditionalInventoryDevices(nil))
	if err != nil {
		t.Fatal("current projection cannot run inside independent read-only refresh", err)
	}
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
		Next string `json:"next_cursor"`
	}
	if err := json.Unmarshal(raw, &page); err != nil || len(page.Items) != 2 || page.Items[0].ID != "a-051" || page.Items[1].ID != "a-052" || page.Next == "" {
		t.Fatal(page, err)
	}
	for _, family := range []string{"", "shadow", "health", "legacy"} {
		if _, err := processReadmodelBatchQueue(ctx, nil, p.org, 1, 0, false, family, discoveryCurrentReadmodelQueue, publishDiscoveryCurrentBuckets); err == nil {
			t.Fatal("crossed discovery queue consumer accepted", family)
		}
	}
}

func TestDiscoveryCurrentConcurrentUpdateKeepsDirtyMarker(t *testing.T) {
	p, pool := newLegacyOverviewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// The observer keeps the fixture's single migration connection. A second
	// fixture-only pool lets the producer wait without starving that observer.
	writerConfig := p.admin.Config().Copy()
	writerConfig.MaxConns, writerConfig.MinConns = 1, 0
	writerPool, err := pgxpool.NewWithConfig(ctx, writerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writerPool.Close)
	seedDiscoveryCurrent(t, p, p.device, 1)
	drainDiscoveryCurrent(t, p, pool)
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_identifications SET state='indication' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_discovery_current_work SET queued_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND family='discovery'`, p.org); err != nil {
		t.Fatal(err)
	}
	writerPID := make(chan uint32, 1)
	writerDone := make(chan error, 1)
	started := false
	pass, err := processReadmodelBatchQueue(ctx, pool, p.org, 64, 0, false, "discovery", discoveryCurrentReadmodelQueue, func(work context.Context, tx pgx.Tx, b []readmodelBucket) error {
		if err := publishDiscoveryCurrentBuckets(work, tx, b); err != nil {
			return err
		}
		started = true
		go func() {
			source, err := tenantTx(ctx, writerPool, p.org)
			if err != nil {
				writerDone <- err
				return
			}
			defer rollbackReadmodelWork(source)
			writerPID <- source.Conn().PgConn().PID()
			if _, err = source.Exec(ctx, `UPDATE public.discovery_identifications SET application_id='synthetic-racing',last_seen=clock_timestamp() WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err == nil {
				err = source.Commit(ctx)
			}
			writerDone <- err
		}()
		var pid uint32
		select {
		case pid = <-writerPID:
		case err := <-writerDone:
			writerDone <- err
			return errors.New("concurrent writer did not acquire its fixture connection")
		case <-work.Done():
			return work.Err()
		}
		deadline := time.NewTimer(2 * time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			var blocked bool
			if err := p.admin.QueryRow(work, `SELECT $1::integer=ANY(pg_blocking_pids($2::integer))`, tx.Conn().PgConn().PID(), pid).Scan(&blocked); err != nil {
				return err
			}
			if blocked {
				return nil
			}
			select {
			case err := <-writerDone:
				writerDone <- err
				return errors.New("source committed before publication released its dirty-marker lock")
			case <-deadline.C:
				return errors.New("source did not reach the expected publication fence")
			case <-work.Done():
				return work.Err()
			case <-tick.C:
			}
		}
	})
	if started {
		select {
		case writerErr := <-writerDone:
			if writerErr != nil {
				t.Fatal("concurrent ingestion failed", writerErr)
			}
		case <-ctx.Done():
			t.Fatal("concurrent source did not finish after publication", ctx.Err())
		}
	}
	if err != nil || pass.Published != 1 {
		t.Fatal("publication could not coordinate with its source producer", pass, err)
	}
	var dirty int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_discovery_current_work WHERE organization_id=$1 AND family='discovery' `, p.org).Scan(&dirty); err != nil || dirty != 1 {
		t.Fatal("publication acknowledged the concurrent writer's next marker", dirty, err)
	}
	if got := assertDiscoveryCurrentExact(t, p); got != 2 {
		t.Fatal("dirty overlay lost the writer racing publication", got)
	}
	drainDiscoveryCurrent(t, p, pool)
	if got := assertDiscoveryCurrentExact(t, p); got != 2 {
		t.Fatal("retry lost the writer racing publication", got)
	}
}

func discoveryCurrentReportFixture(t *testing.T, f *observabilityFixture) (string, func(context.Context, int64) *httptest.ResponseRecorder) {
	t.Helper()
	ctx := context.Background()
	credential := randomToken()
	var device string
	if err := f.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status,kind,capabilities) VALUES($1,$2,'Synthetic summary concurrency device','test','0.7.0','approved','browser','["discovery-v1"]') RETURNING id`, f.org, hash(credential)).Scan(&device); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO discovery_settings(organization_id,revision,configuration) VALUES($1,700,'{"host":true,"interval_seconds":300}')`, f.org); err != nil {
		t.Fatal(err)
	}
	policyRequest := httptest.NewRequest("GET", "/v1/discovery/policy", nil)
	policyRequest.Header.Set("Authorization", "Bearer "+credential)
	policyResponse := httptest.NewRecorder()
	f.a.Handler().ServeHTTP(policyResponse, policyRequest)
	requireHTTP(t, policyResponse, 200)
	var envelope map[string]string
	if err := json.Unmarshal(policyResponse.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.StdEncoding.DecodeString(envelope["payload"])
	if err != nil {
		t.Fatal(err)
	}
	var authorization struct {
		Revision int64 `json:"revision"`
	}
	if err = json.Unmarshal(payload, &authorization); err != nil || authorization.Revision <= 0 {
		t.Fatal("missing discovery authorization", err)
	}
	// A retry transmits the original observation, even across a clock tick.
	now := time.Now().Unix()
	return device, func(ctx context.Context, sequence int64) *httptest.ResponseRecorder {
		report := map[string]any{
			"version": 1, "catalog_revision": discoveryFixtureCatalogRevision, "settings_revision": authorization.Revision, "run_id": nil,
			"scope": "endpoint", "sequence": sequence, "page": 0, "pages": 1, "observed_at": now, "complete": false,
			"entities": []any{map[string]string{"id": "process/summary", "kind": "process"}}, "relations": []any{}, "coverage": []any{},
			"result": map[string]any{"identifications": []any{map[string]any{"application_id": "openclaw", "signature_id": "openclaw.process", "signature_revision": 1, "entity_id": "process/summary", "state": "executed", "evidence": []any{map[string]any{"fact_id": "fact/summary", "source": "host_process", "observed_at": now, "fields": []string{"executable"}}}}}, "communications": []any{}, "evaluated_facts": 0, "unknown_conditions": 0},
		}
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest("POST", "/v1/discovery/reports", bytes.NewReader(raw)).WithContext(ctx)
		request.Header.Set("Authorization", "Bearer "+credential)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		f.a.Handler().ServeHTTP(response, request)
		return response
	}
}
