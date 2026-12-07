package app

import (
	"context"
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReadmodelWorkerInventoryPreservesFiltersAndUsesPublishedCounts(t *testing.T) {
	p, _, at := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	queries := []string{"", "app=" + snapshotFixtureHost, "service=" + snapshotFixtureHost,
		"query=snapshot&regex=query", "environment=browser", "source=presence", "state=presence", "type=web", "vendor=missing", "source=missing", "app=%27%3BSELECT&regex=app"}
	baseline := make([]map[string]any, len(queries))
	for i, query := range queries {
		response := p.as("owner", "GET", "/api/discovery/inventory?"+query, nil)
		requireHTTP(t, response, 200)
		if err := json.Unmarshal(response.Body.Bytes(), &baseline[i]); err != nil {
			t.Fatal(err)
		}
	}
	publishFixtureSnapshot(t, p)
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	var first time.Time
	var sourceScans, sourceBefore int64
	stat := `SELECT coalesce(sum(seq_scan+idx_scan),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'shadow_events%' OR relname LIKE 'readmodel_presence_account_%'`
	if err = read.QueryRow(ctx, stat).Scan(&sourceBefore); err != nil {
		t.Fatal(err)
	}
	if err = read.QueryRow(ctx, `SELECT first_seen FROM public.read_current_presence_inventory($1,90,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, snapshotFixtureHost).Scan(&first); err != nil || !first.Equal(at.Add(time.Minute)) {
		t.Fatal("cached inventory first observation changed", first, err)
	}
	if err = read.QueryRow(ctx, stat).Scan(&sourceScans); err != nil || sourceScans != sourceBefore {
		t.Fatal("warm inventory touched source facts or account sets", sourceBefore, sourceScans, err)
	}
	_ = read.Rollback(ctx)
	p.a.config.ProjectorRole = "milvago_projector"
	for i, query := range queries {
		response := p.as("owner", "GET", "/api/discovery/inventory?"+query, nil)
		requireHTTP(t, response, 200)
		var got map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil || !reflect.DeepEqual(got, baseline[i]) {
			t.Fatalf("provider-level filter changed: %s: %s; want %v; %v", query, response.Body.String(), baseline[i], err)
		}
	}
	seedPresenceReadmodel(t, p, at.Add(3*time.Minute), 3, snapshotFixtureHost, "observed", "presence")
	response := p.as("owner", "GET", "/api/discovery/inventory", nil)
	requireHTTP(t, response, 200)
	var cached map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &cached); err != nil || !reflect.DeepEqual(cached, baseline[0]) {
		t.Fatal("actual inventory route bypassed its published snapshot", response.Body.String(), err)
	}
	// A device filter cannot reuse a provider-wide count. It still sees the new
	// observation immediately through the exact observation-level path.
	cipher, err := p.a.sealIdentity(p.org, "device-name:"+p.device, "Synthetic inventory workstation")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE devices SET hostname_ciphertext=$2 WHERE organization_id=$1 AND id=$3`, p.org, cipher, p.device); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"device", "query"} {
		response = p.as("owner", "GET", "/api/discovery/inventory?"+field+"="+url.QueryEscape("Synthetic inventory workstation"), nil)
		requireHTTP(t, response, 200)
		var page struct {
			Items []struct{ Observations int } `json:"items"`
		}
		if err = json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) != 1 || page.Items[0].Observations != 3 {
			t.Fatal("device predicate used a global cached count", field, response.Body.String(), err)
		}
	}
}

func TestReadmodelWorkerInventoryFirstSeenUsesOriginalVisibilityAfterExpiry(t *testing.T) {
	p, _, at := newPresenceSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	prepareFixtureFactDay(t, p.admin, time.Now().UTC().Add(-30*24*time.Hour))
	prepareFixtureFactDay(t, p.admin, time.Now().UTC().Add(-29*24*time.Hour))
	late, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close(context.Background())
	tx, err := late.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 VALUES($1,$2,'d6000000-0000-4000-8000-000000000004',clock_timestamp()-interval '29 days','navigation',$3,'browser','chrome','observed',1,0,'unknown','presence')`, p.org, p.device, snapshotFixtureHost); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(1500 * time.Millisecond)
	seedPresenceReadmodel(t, p, expires.Add(-30*24*time.Hour), 3, snapshotFixtureHost, "observed", "presence")
	publishFixtureSnapshot(t, p)
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if remaining := time.Until(expires.Add(10 * time.Millisecond)); remaining > 0 {
		time.Sleep(remaining)
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	var first time.Time
	var visits int
	if err = read.QueryRow(ctx, `SELECT visits,first_seen FROM public.read_current_presence_inventory($1,90,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, snapshotFixtureHost).Scan(&visits, &first); err != nil || visits != 2 || !first.Equal(at.Add(time.Minute)) {
		t.Fatal("expired first fact retained or late commit mixed into older counts", visits, first, err)
	}
	var current bool
	if err = p.admin.QueryRow(ctx, `SELECT valid_until>clock_timestamp() FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&current); err != nil || !current {
		t.Fatal("first-fact assertion exercised an expired snapshot", current, err)
	}
}

func TestReadmodelWorkerInventoryObservationIdentityIncludesDevice(t *testing.T) {
	p, _, at := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	var device string
	if err := p.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'','synthetic','1','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&device); err != nil {
		t.Fatal(err)
	}
	other := *p
	other.device = device
	// Event IDs are unique per device, not per tenant.
	seedPresenceReadmodel(t, &other, at.Add(time.Minute), 1, snapshotFixtureHost, "observed", "presence")
	for _, projector := range []string{"", "milvago_projector"} {
		p.a.config.ProjectorRole = projector
		response := p.as("owner", "GET", "/api/discovery/inventory", nil)
		requireHTTP(t, response, 200)
		var page struct {
			Items []struct{ Instances, Observations, Devices int } `json:"items"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) != 1 || page.Items[0].Instances != 3 || page.Items[0].Observations != 3 || page.Items[0].Devices != 2 {
			t.Fatal("event IDs from different devices were merged", projector, response.Body.String(), err)
		}
	}
}

func TestReadmodelWorkerInventoryLargeColdFleetSignalsPreparationAndEraseRechecks(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	p.a.config.ProjectorRole = "milvago_projector"
	if _, err := p.admin.Exec(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status)
 SELECT $1,decode(md5('synthetic-cold-fleet-'||n)||md5('synthetic-cold-fleet-key-'||n),'hex'),'','synthetic','1','approved' FROM generate_series(1,1000) n`, p.org); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/discovery/inventory", "/api/detection/candidates"} {
		response := p.as("owner", "GET", path, nil)
		requireHTTP(t, response, 202)
		if response.Header().Get("Retry-After") != "2" || response.Body.String() != "{\"preparing\":true,\"retry_after_ms\":2000}\n" {
			t.Fatal("cold fleet returned an empty or partial inventory", path, response.Body.String())
		}
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	var rows int
	var sourceScans, sourceBefore int64
	stat := `SELECT coalesce(sum(seq_scan+idx_scan),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'shadow_events%' OR relname LIKE 'readmodel_presence_account_%'`
	if err = read.QueryRow(ctx, stat).Scan(&sourceBefore); err != nil {
		t.Fatal(err)
	}
	if err = read.QueryRow(ctx, `SELECT count(*) FROM public.read_current_presence_inventory($1,90,0,ARRAY[]::text[])`, p.org).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("cold fleet executed a synchronous fallback", rows, err)
	}
	if err = read.QueryRow(ctx, stat).Scan(&sourceScans); err != nil || sourceScans != sourceBefore {
		t.Fatal("cold fleet touched source facts or private account sets", sourceBefore, sourceScans, err)
	}
	_ = read.Rollback(ctx)
	publishFixtureSnapshot(t, p)
	for _, path := range []string{"/api/discovery/inventory", "/api/detection/candidates"} {
		requireHTTP(t, p.as("owner", "GET", path, nil), 200)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE shadow_events SET user_key='' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	// Invalidated private data is neither returned nor replaced with fake zeroes.
	requireHTTP(t, p.as("owner", "GET", "/api/discovery/inventory", nil), 202)
	publishFixtureSnapshot(t, p)
	response := p.as("owner", "GET", "/api/discovery/inventory", nil)
	requireHTTP(t, response, 200)
	if !strings.Contains(response.Body.String(), `"accounts":0`) {
		t.Fatal("a refresh resurrected erased identity counts", response.Body.String())
	}
}

func TestReadmodelWorkerInventorySmallColdFleetDoesNotTruncateProviderPagination(t *testing.T) {
	p, pool, at := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,$2,md5('synthetic-inventory-provider-'||n)::uuid,$3,'navigation','synthetic-provider-'||lpad(n::text,3,'0')||'.example.invalid','browser','chrome','observed',1,0,'unknown','presence' FROM generate_series(1,270) n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	p.a.config.ProjectorRole = "milvago_projector"
	seen := map[string]bool{}
	cursor := ""
	for {
		path := "/api/discovery/inventory?limit=100"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		response := p.as("owner", "GET", path, nil)
		requireHTTP(t, response, 200)
		var page struct {
			Items []struct{ ID string } `json:"items"`
			Total int                   `json:"total"`
			Next  string                `json:"next_cursor"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || page.Total != 271 {
			t.Fatal("inventory reused the legacy 256-provider limit", response.Body.String(), err)
		}
		for _, item := range page.Items {
			if seen[item.ID] {
				t.Fatal("provider repeated across pages", item.ID)
			}
			seen[item.ID] = true
		}
		if page.Next == "" {
			break
		}
		cursor = page.Next
	}
	if len(seen) != 271 {
		t.Fatal("provider pagination lost results", len(seen))
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status)
 SELECT $1,decode(md5('synthetic-large-catalogue-'||n)||md5('synthetic-large-catalogue-key-'||n),'hex'),'','synthetic','1','approved' FROM generate_series(1,1000) n`, p.org); err != nil {
		t.Fatal(err)
	}
	publishFixtureSnapshot(t, p)
	var rows int
	var overflow bool
	if err := p.admin.QueryRow(ctx, `SELECT row_store AND payload='[]'::jsonb AND expirations='{}'::jsonb,
 (SELECT count(*) FROM readmodel_presence_snapshot_rows r WHERE r.organization_id=h.organization_id)
 FROM readmodel_presence_snapshots h WHERE h.organization_id=$1`, p.org).Scan(&overflow, &rows); err != nil || !overflow || rows != 271 {
		t.Fatal("large catalogue was truncated or remained unready", overflow, rows, err)
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	if err = setIdentityRetentionContext(ctx, read, 90, time.Now()); err != nil {
		t.Fatal(err)
	}
	stat := `SELECT coalesce(sum(seq_scan+idx_scan),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'shadow_events%' OR relname LIKE 'readmodel_presence_account_%'`
	var before, after int64
	if err = read.QueryRow(ctx, stat).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err = read.QueryRow(ctx, `SELECT count(*) FROM read_current_presence_inventory($1,90,0,ARRAY[]::text[])`, p.org).Scan(&rows); err != nil || rows != 271 {
		t.Fatal("cached large catalogue lost providers", rows, err)
	}
	if err = read.QueryRow(ctx, stat).Scan(&after); err != nil || before != after {
		t.Fatal("large catalogue cache read source facts or private identities", before, after, err)
	}
	_ = read.Rollback(ctx)
	for _, login := range []*pgxpool.Pool{p.a.db, pool} {
		if _, err = login.Exec(ctx, `SELECT provider FROM public.readmodel_presence_snapshot_rows`); err == nil {
			t.Fatal("runtime acquired direct private snapshot row access")
		}
	}
	response := p.as("owner", "GET", "/api/discovery/inventory?limit=100", nil)
	requireHTTP(t, response, 200)
	if !strings.Contains(response.Body.String(), `"total":271`) {
		t.Fatal("large fleet still blocked or truncated its catalogue", response.Body.String())
	}
	if _, err = p.admin.Exec(ctx, `UPDATE shadow_events SET user_key='' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_presence_snapshot_rows WHERE organization_id=$1`, p.org).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("identity erasure retained private cached rows", rows, err)
	}
	requireHTTP(t, p.as("owner", "GET", "/api/discovery/inventory", nil), 202)
	publishFixtureSnapshot(t, p)
	if _, err = p.admin.Exec(ctx, `UPDATE readmodel_presence_snapshots SET valid_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT purge_presence_snapshot($1)`, p.org).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("large catalogue expiry was not collected", rows, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_presence_snapshot_rows WHERE organization_id=$1`, p.org).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("expired large catalogue retained private rows", rows, err)
	}
}

func TestReadmodelWorkerInventoryKeepsHelpersPrivateAndCurrentTenantScope(t *testing.T) {
	p, _, _ := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	publishFixtureSnapshot(t, p)
	p.a.config.ProjectorRole = "milvago_projector"
	requireHTTP(t, p.as("reporter", "GET", "/api/discovery/inventory", nil), 403)
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	var safe bool
	if err = read.QueryRow(ctx, `SELECT NOT has_function_privilege(current_user,'public.presence_snapshot_first(uuid,text,timestamptz,timestamptz,pg_snapshot)','EXECUTE')
 AND NOT has_function_privilege(current_user,'public.read_current_presence_platform_rows(uuid,integer,integer,text[],boolean)','EXECUTE')
 AND has_function_privilege(current_user,'public.read_current_presence_inventory(uuid,integer,integer,text[])','EXECUTE')`).Scan(&safe); err != nil || !safe {
		t.Fatal("runtime acquired a private reader capability", safe, err)
	}
	var rows int
	if err = read.QueryRow(ctx, `SELECT count(*) FROM public.read_current_presence_inventory('d9530000-0000-4000-8000-000000000001',90,0,ARRAY[]::text[])`).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("inventory reader crossed the current tenant scope", rows, err)
	}
	if err = read.QueryRow(ctx, `SELECT NOT public.current_presence_ready('d9530000-0000-4000-8000-000000000001',90,true)`).Scan(&safe); err != nil || !safe {
		t.Fatal("readiness exposed another tenant", safe, err)
	}
}
