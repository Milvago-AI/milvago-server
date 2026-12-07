package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func historicalConversationRuntimeFixture(t *testing.T, count int, sensitive bool) (*projectionFixture, historicalQuery) {
	t.Helper()
	p, _ := newIdentityBindingProtocolFixture(t)
	initializeFixtureIdentityErasureAPI(t, p)
	ctx := context.Background()
	prepareHistoricalBootstrapSources(t, p)
	config := historicalBootstrapFixtureConfig(p)
	config.HistoricalConversations = true
	for range 2 {
		if err := initializeHistoricalBootstrap(ctx, p.admin, config); err != nil {
			t.Fatal("conversation bootstrap", err)
		}
	}
	configureHistoricalServingFixture(t, p)
	p.a.config.HistoricalConversations = true
	if err := p.a.OpenHistoricalServing(ctx); err != nil {
		t.Fatal("conversation serving", err)
	}
	day := historicalUTCDay(time.Now()).Add(-48 * time.Hour)
	q := historicalQuery{Version: 1, Family: "conversations", From: day, Until: day.Add(24 * time.Hour), Content: sensitive, Identity: sensitive}
	if count > 0 {
		historicalEventWorkerSeed(t, p, q, count)
		if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET conversation_id='synthetic-runtime-thread',collaborator_id=$2 WHERE organization_id=$1`, p.org, p.subject); err != nil {
			t.Fatal(err)
		}
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('c',64),'{}');`, p.org); err != nil {
			t.Fatal(err)
		}
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at) VALUES($1,$2,$3,'00000000-0000-0000-0000-000000000001',$4,$5,'browser',repeat('c',64),'observe','unknown','[]',clock_timestamp()+interval '1 day')`, p.org, historicalTestID(79001), p.device, day.Add(time.Hour), day.Add(2*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if sensitive {
		initializeFixtureIdentityReadFloors(t, p)
		tx := exclusiveRootIdentityFloorTx(t, p)
		if _, err := tx.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{pseudonymous}','false') WHERE organization_id=$1`, p.org); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa=true,mfa_verified_at=clock_timestamp() WHERE organization_id=$1`, p.org); err != nil {
			t.Fatal(err)
		}
		text := "Synthetic runtime prompt"
		wire, err := json.Marshal(historicalEventContent{Prompt: &text})
		if err != nil {
			t.Fatal(err)
		}
		cipher, err := p.a.sealShadow(p.org, "event:"+p.device+":00000000-0000-0000-0000-000000000001", wire)
		clear(wire)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.admin.Exec(ctx, `INSERT INTO public.shadow_content(organization_id,device_id,event_id,event_occurred_at,encrypted,expires_at) VALUES($1,$2,'00000000-0000-0000-0000-000000000001',$3,$4,clock_timestamp()+interval '1 hour')`, p.org, p.device, day.Add(time.Hour), []byte(cipher)); err != nil {
			t.Fatal(err)
		}
	}
	return p, q
}

func TestHistoricalConversationRuntimeOptionIsExplicitAndTyped(t *testing.T) {
	for _, value := range []string{"", "0", "false", "1", "true", "TRUE", "yes", "data:image/png", "true\n"} {
		t.Setenv("MILVAGO_HISTORICAL_CONVERSATIONS", value)
		enabled, err := historicalConversationsOption()
		valid := value == "" || value == "0" || value == "false" || value == "1" || value == "true"
		if (err == nil) != valid || enabled != (value == "1" || value == "true") {
			t.Fatal("ambiguous activation", value, enabled, err)
		}
	}
	t.Setenv("MILVAGO_HISTORICAL_CONVERSATIONS", "true")
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "false")
	config := Config{Role: RoleMigrate}
	if err := loadHistoricalServingSettings(&config); err == nil {
		t.Fatal("conversations enabled without job infrastructure")
	}
	if (Config{}).historicalFamilyOptions().includes("conversations") {
		t.Fatal("conversations enabled by default")
	}
	names := (Config{HistoricalConversations: true}).historicalFamilyOptions().claimNames()
	if len(names) != 2 || names[0] != "audit" || names[1] != "conversations" {
		t.Fatal("incorrect isolated worker families", names)
	}
}

func TestHistoricalConversationRuntimeWorkerHTTPAndLazyDisclosures(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 270, true)
	ctx := context.Background()
	caps := historicalHTTPCall(p, "owner", "GET", "/api/history/capabilities", nil, "", nil)
	requireHTTP(t, caps, 200)
	// Use the actual wire names, independently of Go's default field mapping.
	var c map[string]json.RawMessage
	if err := json.Unmarshal(caps.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"content_families", "identity_families"} {
		var families []string
		if err := json.Unmarshal(c[key], &families); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(c[key], []byte(`"conversations"`)) {
			t.Fatal("missing conversation disclosure capability", key)
		}
	}
	wire, _ := json.Marshal(q)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(79002), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil), 409)
	lifetime, cancel := context.WithTimeout(ctx, 60*time.Second)
	done := make(chan error, 1)
	joined := false
	go func() {
		done <- RunHistoricalWorker(lifetime, Config{Role: RoleHistoricalWorker, MigrationURL: p.admin.Config().ConnConfig.ConnString(), HistoricalConversations: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	defer func() {
		cancel()
		if joined {
			return
		}
		select {
		case err := <-done:
			if err != nil {
				t.Error("worker shutdown", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("worker did not join")
		}
	}()
	for {
		var state string
		if err := p.admin.QueryRow(lifetime, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "complete" {
			break
		}
		if state == "failed" {
			t.Fatal("actual worker failed HTTP conversation job")
		}
		select {
		case err := <-done:
			joined = true
			t.Fatal("conversation worker stopped before completion", err)
		case <-lifetime.Done():
			t.Fatal("conversation executor timed out", lifetime.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
	var connections, attempts int
	if err := p.admin.QueryRow(lifetime, `SELECT (SELECT count(*) FROM pg_stat_activity WHERE application_name='milvago-historical-worker'),attempts FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&connections, &attempts); err != nil || connections != 1 || attempts != 1 {
		t.Fatal("single-connection worker lease", connections, attempts, err)
	}
	status := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil)
	requireHTTP(t, status, 200)
	var s struct{ Pages int }
	if err := json.Unmarshal(status.Body.Bytes(), &s); err != nil || s.Pages != 1 {
		t.Fatal("footer exposed as a public page", s, err)
	}
	base := "/api/history/jobs/" + id + "/pages/0"
	page := historicalHTTPCall(p, "owner", "GET", base, nil, "", nil)
	requireHTTP(t, page, 200)
	var headerWire struct{ Items []map[string]any }
	if err := json.Unmarshal(page.Body.Bytes(), &headerWire); err != nil || len(headerWire.Items) != 1 {
		t.Fatal("conversation header count", err)
	}
	h := headerWire.Items[0]
	if h["members"] != float64(270) || h["events"] != float64(270) || h["prompts"] != float64(270) || h["dlp_events"] != float64(1) {
		t.Fatal("conversation header counters", h)
	}
	memberBase := base + "/conversations/0/"
	seen := map[string]bool{}
	after := uint64(0)
	for _, want := range []int{128, 128, 14} {
		res := historicalHTTPCall(p, "owner", "GET", memberBase+"messages/"+strconv.FormatUint(after, 10), nil, "", nil)
		requireHTTP(t, res, 200)
		var body struct {
			Items []struct {
				ID      string
				Ordinal uint64
			}
			Next    uint64
			HasMore bool `json:"has_more"`
			Total   uint64
		}
		if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil || len(body.Items) != want || body.Total != 270 {
			t.Fatal("bounded actual message route", len(body.Items), body.Total, err)
		}
		for _, item := range body.Items {
			if seen[item.ID] {
				t.Fatal("duplicate conversation member")
			}
			seen[item.ID] = true
		}
		after = body.Next
	}
	if len(seen) != 270 {
		t.Fatal("missing conversation members", len(seen))
	}
	for _, part := range []string{"content", "identity", "dlp"} {
		res := historicalHTTPCall(p, "owner", "GET", memberBase+"members/270/"+part, nil, "", nil)
		requireHTTP(t, res, 200)
		if part == "content" && !bytes.Contains(res.Body.Bytes(), []byte("Synthetic runtime prompt")) {
			t.Fatal("lazy content did not resolve the selected ordinal")
		}
		if part == "dlp" && !bytes.Contains(res.Body.Bytes(), []byte(`"dlp_state":"available"`)) {
			t.Fatal("lazy DLP did not resolve admission snapshot")
		}
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/1", nil, "", nil), 404)
	foreign := historicalHTTPCall(p, "admin", "GET", memberBase+"messages/0", nil, "", nil)
	requireHTTP(t, foreign, 403)
	if bytes.Contains(foreign.Body.Bytes(), []byte(`"items"`)) {
		t.Fatal("lower-privilege actor received private members")
	}
	for _, path := range []string{"messages/00", "messages/-1", "messages/1099511627777", "messages/0?source=other"} {
		res := historicalHTTPCall(p, "owner", "GET", memberBase+path, nil, "", nil)
		if res.Code < 400 || bytes.Contains(res.Body.Bytes(), []byte(`"items"`)) {
			t.Fatal("invalid selector disclosed members", path, res.Code)
		}
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=clock_timestamp()-interval '6 minutes' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", memberBase+"members/270/content", nil, "", nil), 403)
	t.Log("actual_conversation_worker_http source_rows=270 headers=1 message_pages=3 lazy_content_identity_dlp=true owner_connections=1 lease_attempts=1")
}

func TestHistoricalConversationRuntimeEntryRejectsDriftWithoutRepair(t *testing.T) {
	p, _ := historicalConversationRuntimeFixture(t, 0, false)
	ctx := context.Background()
	for _, ddl := range []string{
		`ALTER FUNCTION public.historical_conversation_source_ready() SECURITY INVOKER`,
		`GRANT EXECUTE ON FUNCTION public.historical_conversation_source_ready() TO PUBLIC`,
		`CREATE FUNCTION public.historical_conversation_source_ready(integer) RETURNS boolean LANGUAGE sql AS 'SELECT true'`,
	} {
		if _, err := p.admin.Exec(ctx, ddl); err != nil {
			t.Fatal(err)
		}
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		err = requireHistoricalConversations(ctx, tx, p.a.config.RuntimeRole)
		rollbackReadmodelWork(tx)
		if err == nil {
			t.Fatal("runtime accepted weakened source contract", ddl)
		}
		if err = initializeHistoricalConversationSourceEntry(ctx, p.admin, p.a.config.RuntimeRole); err == nil {
			t.Fatal("bootstrap repaired altered source contract", ddl)
		}
		res := historicalHTTPCall(p, "owner", "GET", "/api/history/capabilities", nil, "", nil)
		// Capabilities are descriptive; admission and all actual reads check readiness.
		requireHTTP(t, res, 200)
		if _, err = p.admin.Exec(ctx, `DROP FUNCTION IF EXISTS public.historical_conversation_source_ready(integer);REVOKE EXECUTE ON FUNCTION public.historical_conversation_source_ready() FROM PUBLIC;ALTER FUNCTION public.historical_conversation_source_ready() SECURITY DEFINER`); err != nil {
			t.Fatal(err)
		}
	}
	var denied bool
	if err := p.a.db.QueryRow(ctx, `SELECT NOT has_table_privilege(current_user,'public.historical_conversation_members','SELECT,INSERT,UPDATE,DELETE') AND NOT has_table_privilege(current_user,'public.dlp_registry','SELECT')`).Scan(&denied); err != nil || !denied {
		t.Fatal("runtime gained raw private storage access", denied, err)
	}
}

func TestHistoricalConversationRuntimeResumesEveryStageAndHidesEmptyFooter(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 270, false)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	wire, _ := json.Marshal(q)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(79003), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	poolConfig := p.admin.Config().Copy()
	poolConfig.MaxConns, poolConfig.MinConns, poolConfig.MinIdleConns = 1, 0, 0
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store, err := openHistoricalJobStorage(ctx, pool, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker := &historicalExecutor{store: store, keys: p.a.historicalKeys, role: p.a.config.RuntimeRole}
	if _, worked, err := worker.pass(ctx, ""); err != nil || worked {
		t.Fatal("disabled worker claimed conversations", worked, err)
	}
	worker.families.conversations = true
	phases := map[string]bool{}
	restarts := 0
	for iteration := 0; iteration < 200; iteration++ {
		if _, worked, err := worker.pass(ctx, ""); err != nil || !worked {
			t.Fatal("executor failed durable continuation", iteration, worked, err)
		}
		var state string
		if err = p.admin.QueryRow(ctx, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "complete" {
			break
		}
		active, present := worker.active[p.org]
		if !present {
			t.Fatal("executor lost active job")
		}
		phase, err := store.conversationExecutionPhase(ctx, active, p.a.config.RuntimeRole, p.a.historicalKeys)
		if err != nil {
			t.Fatal(err)
		}
		phases[phase] = true
		if iteration == 6 || iteration == 20 || iteration == 40 {
			// A dead process cannot release its lease. Database expiry permits reclaim;
			// the successor uses only the durable checkpoint and a new lease identity.
			if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2 AND state='running'`, p.org, id); err != nil {
				t.Fatal(err)
			}
			reopened, err := openHistoricalJobStorage(ctx, pool, nil)
			if err != nil {
				t.Fatal(err)
			}
			worker = &historicalExecutor{store: reopened, keys: p.a.historicalKeys, role: p.a.config.RuntimeRole, families: historicalFamilies{conversations: true}}
			restarts++
		}
	}
	for _, phase := range []string{"context", "links", "raw-groups", "counts", "dlp", "dlp-rollup", "raw-sort", "aliases", "canonical", "members-sort", "members", "headers-sort", "publish"} {
		if !phases[phase] {
			t.Fatal("executor skipped required stage", phase)
		}
	}
	if restarts < 2 {
		t.Fatal("fixture did not exercise durable reclaim", restarts)
	}
	res := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	requireHTTP(t, res, 200)
	q.Filters.Providers = []string{"no-match.invalid"}
	wire, _ = json.Marshal(q)
	created = historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(79004), nil)
	requireHTTP(t, created, 202)
	emptyID := historicalHTTPID(t, created)
	for range 80 {
		if _, worked, err := worker.pass(ctx, ""); err != nil || !worked {
			t.Fatal("empty executor continuation", worked, err)
		}
		var state string
		if err = p.admin.QueryRow(ctx, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, emptyID).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "complete" {
			break
		}
	}
	status := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+emptyID, nil, "", nil)
	requireHTTP(t, status, 200)
	var empty struct {
		State string
		Pages int
	}
	if err = json.Unmarshal(status.Body.Bytes(), &empty); err != nil || empty.State != "complete" || empty.Pages != 0 {
		t.Fatal("empty completion footer exposed", empty, err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+emptyID+"/pages/0", nil, "", nil), 404)
	t.Log("conversation_executor_all_stages=true actual_lease_reclaims=", restarts, " empty_public_pages=0")
}
