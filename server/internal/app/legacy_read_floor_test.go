package app

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"
)

func TestLegacyReadFloorActualJournalAndOverviewRespectRetainedPrefixAndFutureBound(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	setDays := func(days int) {
		t.Helper()
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if err = sharedBarrier(ctx, tx, p.org, false); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, p.org); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `UPDATE public.settings SET retention_days=$2 WHERE organization_id=$1`, p.org, days); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	setDays(90)
	now := time.Now().UTC()
	old, recent, future := now.Add(-10*24*time.Hour), now.Add(-time.Hour), now.Add(2*time.Hour)
	const provider = "synthetic-legacy-floor.example.invalid"
	for _, at := range []time.Time{old, recent, future} {
		if err := prepareFactStorageDay(ctx, p.admin, "events", at); err != nil {
			t.Fatal(err)
		}
	}
	prepareFixtureFactDay(t, p.admin, future)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity)
 VALUES($1,$2,'a8350000-0000-4000-8000-000000000014',$3,'prompt',$4,'chrome','browser','blocked',1,12,'unknown')`, p.org, p.device, future, provider); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.events(organization_id,device_id,id,occurred_at,provider,action,source,characters,labels)
 SELECT $1,$2,id,at,$3,action,'browser',12,'[]'::jsonb FROM (VALUES
 ('a8350000-0000-4000-8000-000000000011'::uuid,$4::timestamptz,'observed'),
 ('a8350000-0000-4000-8000-000000000012'::uuid,$5::timestamptz,'observed'),
 ('a8350000-0000-4000-8000-000000000013'::uuid,$6::timestamptz,'blocked')) v(id,at,action)`, p.org, p.device, provider, old, recent, future); err != nil {
		t.Fatal(err)
	}
	type page struct {
		Items      []Event `json:"items"`
		NextCursor string  `json:"next_cursor"`
	}
	read := func(query string, count int) page {
		t.Helper()
		response := p.as("owner", "GET", "/api/events?"+query, nil)
		requireHTTP(t, response, 200)
		var result page
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || len(result.Items) != count {
			t.Fatal("legacy journal lost retained/future visibility", len(result.Items), count, err)
		}
		for _, item := range result.Items {
			if item.OccurredAt.After(now) {
				t.Fatal("legacy journal included a future observation")
			}
		}
		return result
	}
	before := read("provider="+provider+"&limit=1", 1)
	if before.Items[0].ID != "a8350000-0000-4000-8000-000000000012" || before.NextCursor == "" {
		t.Fatal("legacy fixture did not expose the genuine retained prefix/page boundary")
	}
	read("provider="+provider+"&cursor="+url.QueryEscape(before.NextCursor), 1)
	setDays(7)
	setDays(90)
	var retained int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE organization_id=$1 AND provider=$2`, p.org, provider).Scan(&retained); err != nil || retained != 3 {
		t.Fatal("legacy regression must preserve unpurged physical rows", retained, err)
	}
	current := read("provider="+provider+"&limit=1", 1)
	if current.NextCursor != "" {
		t.Fatal("expired legacy prefix advertised another page")
	}
	read("provider="+provider+"&cursor="+url.QueryEscape(before.NextCursor), 0)
	read("query="+provider+"&action=blocked", 0)
	response := p.as("owner", "GET", "/api/overview", nil)
	requireHTTP(t, response, 200)
	var overview struct {
		Providers []struct {
			Name    string `json:"name"`
			Events  int    `json:"events"`
			Blocked int    `json:"blocked"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &overview); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range overview.Providers {
		if item.Name == provider {
			found = true
			if item.Events != 1 || item.Blocked != 0 {
				t.Fatal("overview counted future/expired legacy facts", item.Events, item.Blocked)
			}
		}
	}
	if !found {
		t.Fatal("overview omitted its retained legacy provider")
	}
	removed, err := p.a.purgeFactBatch(ctx, p.org, "events")
	if err != nil || removed != 1 {
		t.Fatal("legacy physical purge ignored the committed expired prefix", removed, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE organization_id=$1 AND provider=$2`, p.org, provider).Scan(&retained); err != nil || retained != 2 {
		t.Fatal("legacy floor purge removed current/future facts or kept the expired fact", retained, err)
	}
}
