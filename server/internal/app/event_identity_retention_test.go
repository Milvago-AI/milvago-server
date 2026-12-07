package app

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestEventIdentityRetentionPreservesHistoryWithoutLinks(t *testing.T) {
	p := newProjectionFixture(t)
	f := p.observabilityFixture
	ctx := context.Background()
	if _, err := f.admin.Exec(ctx, `UPDATE settings SET retention_days=1095 WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	privacy := defaultPrivacy()
	privacy.IdentityDays, privacy.Pseudonymous = 7, false
	privacy.Justification = "Synthetic retention qualification"
	requireHTTP(t, putPrivacyTest(t, f, privacy), 200)
	const event = "60000000-0000-4000-8000-000000000001"
	at := time.Now().UTC().Add(-60 * 24 * time.Hour).Truncate(time.Microsecond)
	prepareFixtureFactDay(t, f.admin, at)
	sealed, err := f.a.sealIdentity(f.org, "event-user:"+p.device+":"+event, "Expired synthetic account")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,collaborator_id,"user",user_key)
 VALUES($1,$2,$3,$4,'prompt','claude.ai','chrome','browser','observed',1,42,'normal',$5,$6,'expired-synthetic-key')`, f.org, p.device, event, at, p.subject, sealed); err != nil {
		t.Fatal(err)
	}
	detail := "/api/shadow/events/" + event + "?device_id=" + p.device
	w := f.call("GET", detail, nil, "")
	requireHTTP(t, w, 200)
	var response struct {
		Event ShadowEventView `json:"event"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Event.ID != event || response.Event.ActorID != "unknown" || response.Event.User != "" || response.Event.UserKnown {
		t.Fatalf("expired identity projected: %+v", response.Event)
	}
	if strings.Contains(w.Body.String(), p.s.name) || strings.Contains(w.Body.String(), "Expired synthetic account") {
		t.Fatal("expired person was revealed")
	}
	window := "/api/shadow/events?from=" + url.QueryEscape(at.Add(-time.Hour).Format(time.RFC3339Nano)) + "&to=" + url.QueryEscape(at.Add(time.Hour).Format(time.RFC3339Nano))
	items := func(path string) []ShadowEventView {
		t.Helper()
		w := f.call("GET", path, nil, "")
		requireHTTP(t, w, 200)
		var response struct {
			Items []ShadowEventView `json:"items"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return response.Items
	}
	if got := items(window); len(got) != 1 || got[0].ID != event {
		t.Fatal("historical metadata disappeared", got)
	}
	if got := items(window + "&actor_id=" + p.subject); len(got) != 0 {
		t.Fatal("expired identity matched a filter", got)
	}
	// No maintenance has run yet: the SQL read boundary, not an hourly purge,
	// must already enforce expiry in predicates and in the final projection.
	var rawUser string
	if err = f.admin.QueryRow(ctx, `SELECT "user" FROM shadow_events WHERE id=$1`, event).Scan(&rawUser); err != nil || rawUser == "" {
		t.Fatal("missing unpurged identity precondition", err)
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.a.maintainPrivacy(ctx, tx, f.org, time.Now().UTC()); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var linked bool
	if err = f.admin.QueryRow(ctx, `SELECT collaborator_id IS NOT NULL OR "user"<>'' OR user_key<>'' FROM shadow_events WHERE id=$1`, event).Scan(&linked); err != nil || linked {
		t.Fatal("history was deleted or expired links remained", linked, err)
	}
	if got := items(window); len(got) != 1 || got[0].ID != event {
		t.Fatal("maintenance deleted retained metadata", got)
	}
	// A connection with no privacy context withholds links, including recent ones.
	tx, err = tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var visible int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM shadow_event_metadata WHERE collaborator_id IS NOT NULL OR "user"<>'' OR user_key<>''`).Scan(&visible); err != nil || visible != 0 {
		t.Fatal("missing context revealed links", visible, err)
	}
	var writable bool
	if err = tx.QueryRow(ctx, `SELECT has_table_privilege(current_user,'public.shadow_event_metadata','INSERT,UPDATE,DELETE')`).Scan(&writable); err != nil || writable {
		t.Fatal("read view was writable", writable, err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id','60000000-0000-4000-8000-000000000099',true)`); err != nil {
		t.Fatal(err)
	}
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM shadow_event_metadata`).Scan(&visible); err != nil || visible != 0 {
		t.Fatal("metadata view bypassed tenant RLS", visible, err)
	}
}

func TestEventIdentityRetentionLateIngestionKeepsOnlyAuthorizedLifetimes(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	if _, err := x.f.admin.Exec(ctx, `UPDATE settings SET retention_days=1095 WHERE organization_id=$1`, x.f.org); err != nil {
		t.Fatal(err)
	}
	privacy := defaultPrivacy()
	privacy.IdentityDays = 7
	raw, _ := json.Marshal(privacy)
	if _, err := x.f.admin.Exec(ctx, `INSERT INTO privacy_settings(organization_id,configuration) VALUES($1,$2) ON CONFLICT(organization_id) DO UPDATE SET configuration=excluded.configuration`, x.f.org, raw); err != nil {
		t.Fatal(err)
	}
	// Simulate a delayed association window to prove admission's identity cutoff
	// takes precedence over a still-matching device association.
	if _, err := x.f.admin.Exec(ctx, `UPDATE device_collaborators SET bound_at=now()-interval '90 days' WHERE device_id=$1`, x.device); err != nil {
		t.Fatal(err)
	}
	event := x.events[0]
	event.OccurredAt = time.Now().UTC().Add(-60 * 24 * time.Hour)
	x.call(t, []V2Event{event}, 200)
	var linked, content bool
	if err := x.f.admin.QueryRow(ctx, `SELECT collaborator_id IS NOT NULL OR "user"<>'' OR user_key<>'',EXISTS(SELECT 1 FROM shadow_content c WHERE c.organization_id=e.organization_id AND c.device_id=e.device_id AND c.event_id=e.id) FROM shadow_events e WHERE id=$1`, event.ID).Scan(&linked, &content); err != nil || linked || content {
		t.Fatal("late ingest lost metadata or extended expired identity/content", linked, content, err)
	}
}

func TestEventIdentityRetentionPurgeCommitsBoundedBatches(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	prepareFixtureFactDay(t, p.admin, time.Now().UTC().AddDate(0, 0, -60))
	privacy := defaultPrivacy()
	privacy.IdentityDays = 7
	raw, _ := json.Marshal(privacy)
	if _, err := p.admin.Exec(ctx, `UPDATE privacy_settings SET configuration=$2 WHERE organization_id=$1`, p.org, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,collaborator_id)
 SELECT $1,$2,md5('identity-batch-'||n)::uuid,now()-interval '60 days','prompt','claude.ai','chrome','browser','observed',1,42,'normal',$3 FROM generate_series(1,5001)n`, p.org, p.device, p.subject); err != nil {
		t.Fatal(err)
	}
	if n, err := p.a.purgeIdentityLinkBatch(ctx, p.org); err != nil || n != 5000 {
		t.Fatal("first purge checkpoint", n, err)
	}
	var remaining int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM shadow_events WHERE occurred_at<now()-interval '7 days' AND collaborator_id IS NOT NULL`).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatal("unbounded or uncommitted purge", remaining, err)
	}
	if n, err := p.a.purgeIdentityLinkBatch(ctx, p.org); err != nil || n != 1 {
		t.Fatal("second purge checkpoint", n, err)
	}
	var facts int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM shadow_events WHERE occurred_at<now()-interval '7 days'`).Scan(&facts); err != nil || facts != 5001 {
		t.Fatal("identity purge removed metadata", facts, err)
	}
}
