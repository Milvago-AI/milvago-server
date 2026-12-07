package app

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func nativePartFixture() (time.Time, []byte, historicalArtifactContext, historicalQuery, historicalInventoryNativeDelta) {
	now, key, scope, q, web := historicalInventoryWebPartFixture()
	return now, key, scope, q, historicalInventoryNativeDelta{Application: "synthetic", Device: web.Device, Scope: "endpoint", Entity: "process/one", States: 1, FirstAt: web.FirstAt, LastAt: web.LastAt}
}

func TestHistoricalInventoryNativePartBindsFullIdentityAndCustody(t *testing.T) {
	now, root, scope, q, part := nativePartFixture()
	key, wire, err := sealHistoricalInventoryNativePart(now, root, scope, q, 1, part)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openHistoricalInventoryNativePart(now, root, scope, q, key, 1, wire)
	if err != nil || got != part {
		t.Fatal(got, err)
	}
	_, again, err := sealHistoricalInventoryNativePart(now, root, scope, q, 1, part)
	if err != nil || bytes.Equal(wire, again) {
		t.Fatal("nonce reused", err)
	}
	for _, field := range []string{"application", "device", "scope", "entity"} {
		other := part
		switch field {
		case "application":
			other.Application = "second"
		case "device":
			other.Device = historicalTestID(1509)
		case "scope":
			other.Scope = "guest"
		case "entity":
			other.Entity = "process/two"
		}
		otherKey, err := historicalInventoryNativeAddresses(now, root, scope, other)
		if err != nil || otherKey == key {
			t.Fatal("conflated identity", field, err)
		}
		if _, err = openHistoricalInventoryNativePart(now, root, scope, q, otherKey, 1, wire); err == nil {
			t.Fatal("substituted identity", field)
		}
	}
	for _, field := range []string{"tenant", "job", "actor", "authority", "key", "expiry"} {
		other := scope
		switch field {
		case "tenant":
			other.Organization = historicalTestID(1509)
		case "job":
			other.Job = historicalTestID(1509)
		case "actor":
			other.Actor = historicalTestID(1509)
		case "authority":
			other.Authority = strings.Repeat("b", 64)
		case "key":
			other.KeyID = strings.Repeat("3", 32)
		case "expiry":
			other.ExpiresMicros++
		}
		if _, err := openHistoricalInventoryNativePart(now, root, other, q, key, 1, wire); err == nil {
			t.Fatal("substituted custody", field)
		}
	}
	if _, err := openHistoricalInventoryNativePart(now, root, scope, q, key, 2, wire); err == nil {
		t.Fatal("substituted checkpoint")
	}
	if _, err := openHistoricalInventoryNativePart(now.Add(2*time.Hour), root, scope, q, key, 1, wire); err == nil {
		t.Fatal("expired custody")
	}
	wire[len(wire)-1] ^= 1
	if _, err := openHistoricalInventoryNativePart(now, root, scope, q, key, 1, wire); err == nil {
		t.Fatal("modified ciphertext")
	}
}

func TestHistoricalInventoryNativeDeltasMergePresenceWithoutCountingReports(t *testing.T) {
	_, _, _, q, part := nativePartFixture()
	next := part
	next.States, next.LastAt = 12, part.LastAt.Add(time.Minute)
	got, err := mergeHistoricalInventoryNativeParts(q, part, next)
	if err != nil || got.States != 13 || !got.LastAt.Equal(next.LastAt) || got.FirstAt != part.FirstAt {
		t.Fatal(got, err)
	}
	repeat, err := mergeHistoricalInventoryNativeParts(q, got, got)
	if err != nil || repeat != got {
		t.Fatal("repeated report changed aggregate", err)
	}
	for _, bad := range []historicalInventoryNativeDelta{
		{Application: "data:image/png", Device: part.Device},
		{Application: part.Application, Device: part.Device, Scope: part.Scope, Entity: part.Entity, States: 16, FirstAt: part.FirstAt, LastAt: part.LastAt},
		{Application: part.Application, Device: part.Device, Scope: part.Scope, Entity: "other", States: 1, FirstAt: part.FirstAt, LastAt: part.LastAt},
	} {
		if _, err := mergeHistoricalInventoryNativeParts(q, part, bad); err == nil {
			t.Fatal("accepted incompatible member")
		}
	}
	report := discoveryReport{Scope: part.Scope, ObservedAt: part.FirstAt.Unix(), Complete: true}
	record := discoveryObservationRecord{Device: part.Device, At: time.Unix(report.ObservedAt, 0).UTC(), Report: report}
	if got, err := historicalInventoryNativeDeltas(q, []discoveryObservationRecord{record}); err != nil || len(got) != 0 {
		t.Fatal("complete empty page invented absence", got, err)
	}
	record.Report.Result.Identifications = []discoveryMatch{{ApplicationID: part.Application, EntityID: part.Entity, State: "removed"}}
	if _, err := historicalInventoryNativeDeltas(q, []discoveryObservationRecord{record}); err == nil {
		t.Fatal("accepted unknown state")
	}
}

func TestHistoricalInventoryNativePartRejectsAuthenticatedInvalidPayloads(t *testing.T) {
	now, root, scope, q, part := nativePartFixture()
	key, _, err := sealHistoricalInventoryNativePart(now, root, scope, q, 1, part)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := historicalInventoryNativePartAAD(scope, key, 1)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := historicalArtifactAEAD(root, aad)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := json.Marshal(part)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{
		[]byte(`"data:image/png;base64,synthetic"`),
		append(bytes.Clone(valid), []byte(`{}`)...),
		bytes.Replace(valid, []byte(`"states":1`), []byte(`"states":"1"`), 1),
		bytes.Replace(valid, []byte(`"states":1`), []byte(`"states":1,"states":1`), 1),
		bytes.Replace(valid, []byte(`"entity":"process/one"`), []byte(`"entity":"different"`), 1),
		append([]byte(" "), valid...),
	} {
		if _, err := openHistoricalInventoryNativePart(now, root, scope, q, key, 1, aead.Seal(nil, nil, invalid, aad)); err == nil {
			t.Fatal("accepted malformed or substituted encrypted member")
		}
	}
}

func TestHistoricalInventoryNativeCleanupSharesWebBudget(t *testing.T) {
	p, store, q, job := historicalInventoryNativeFixture(t)
	ctx, ring := context.Background(), historicalAuditWorkerRing(t)
	for range 2 {
		if _, err := store.advanceHistoricalInventoryNativeScan(ctx, job, p.a.config.RuntimeRole, ring); err != nil {
			t.Fatal(err)
		}
	}
	if err := initializeHistoricalInventoryWebParts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	tx, err := store.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var charged int64
	for i := range 32 {
		delta := historicalInventoryWebDelta{Provider: "synthetic.invalid", Device: historicalTestID(3100 + i), Visits: 1, FirstAt: q.From, LastAt: q.From}
		key, wire, err := sealHistoricalInventoryWebPart(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, 1, delta)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO public.historical_inventory_web_parts VALUES($1,$2,$3,$4,1,$5)`, p.org, job.Scope.Job, key.Group[:], key.Device[:], wire); err != nil {
			t.Fatal(err)
		}
		charged += int64(len(wire) + historicalInventoryWebPartCharge)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, charged); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{35, 3, 0} {
		done, err := store.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
		if err != nil || done != (i == 2) {
			t.Fatal("mixed cleanup completion", i, done, err)
		}
		n, _ := nativeStored(t, store, job)
		if n != want {
			t.Fatal("mixed cleanup exceeded shared budget", i, n, want)
		}
	}
}

func historicalInventoryNativeFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	return historicalInventoryNativeFixtureWithWeb(t, false)
}

func historicalInventoryNativeFixtureWithWeb(t *testing.T, web bool) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	t.Helper()
	p, store, q := historicalInventoryWebFixture(t)
	ctx := context.Background()
	q.Filters.Providers = nil
	if err := initializeHistoricalInventoryNativeParts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_observation_coverage SET covered_from=$2 WHERE organization_id=$1`, p.org, q.From); err != nil {
		t.Fatal(err)
	}
	setHistoricalAdditionalInventoryCoverage(t, p, q.From)
	for n := int64(1); n <= 18; n++ {
		var report discoveryReport
		if err := json.Unmarshal(discoveryIdentityPage(t, q.From.Add(time.Hour+time.Duration(n)*time.Second), n), &report); err != nil {
			t.Fatal(err)
		}
		for j := range 35 {
			// All snapshots repeat the same members; two signatures share one member.
			report.Result.Identifications = append(report.Result.Identifications, discoveryMatch{ApplicationID: "synthetic", EntityID: "process/" + historicalTestID(j+2000), SignatureID: "one", State: "executed"})
		}
		report.Result.Identifications = append(report.Result.Identifications, discoveryMatch{ApplicationID: "synthetic", EntityID: "process/" + historicalTestID(2000), SignatureID: "two", State: "installed"})
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		_, err = p.a.recordDiscoveryObservation(ctx, tx, p.org, p.device, raw, q.Until)
		if err == nil {
			err = tx.Commit(ctx)
		}
		rollbackReadmodelWork(tx)
		if err != nil {
			t.Fatal(err)
		}
	}
	if web {
		if err := initializeHistoricalInventoryWebParts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
			t.Fatal(err)
		}
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,detector)
 VALUES($1,$2,$3,$4,'navigation','synthetic.invalid','synthetic','browser','observed',1,0,'unknown','presence')`, p.org, p.device, historicalTestID(3089), q.From.Add(2*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(2079))
	if err != nil {
		t.Fatal(err)
	}
	return p, store, q, job
}

func nativeStored(t *testing.T, store *historicalJobStore, job historicalJob) (int, int64) {
	t.Helper()
	tx, err := store.begin(context.Background(), job.Scope.Organization)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var n int
	var charge int64
	err = tx.QueryRow(context.Background(), `SELECT count(*),coalesce(sum(octet_length(counter_cipher)+192),0) FROM public.historical_inventory_native_parts WHERE organization_id=$1 AND job_id=$2`, job.Scope.Organization, job.Scope.Job).Scan(&n, &charge)
	if err != nil {
		t.Fatal(err)
	}
	return n, charge
}

func TestHistoricalInventoryNativeScanPersistsUniqueMembersAndResumes(t *testing.T) {
	p, store, q, job := historicalInventoryNativeFixture(t)
	ctx, ring := context.Background(), historicalAuditWorkerRing(t)
	for i, expected := range []int{16, 2} {
		work, err := store.advanceHistoricalInventoryNativeScan(ctx, job, p.a.config.RuntimeRole, ring)
		if err != nil || work.Scanned != expected || work.Contributions != expected*36 || work.ScanComplete != (i == 1) {
			t.Fatal(work, err)
		}
	}
	n, charge := nativeStored(t, store, job)
	checkpoint, pages, stored, used, cursor, state := historicalProgressState(t, store, job)
	if n != 35 || checkpoint != 2 || pages != 0 || stored != 0 || state != "running" || used != charge+int64(len(cursor)+len(job.Request)) {
		t.Fatal("wrong unique count, publication or quota", n, checkpoint, pages, stored, state, used, charge)
	}
	root := bytes.Repeat([]byte{71}, 32)
	tx, err := store.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(ctx, `SELECT group_token,device_token,member_token,checkpoint_index,counter_cipher FROM public.historical_inventory_native_parts WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var g, d, m, wire []byte
		var sequence uint32
		if err = rows.Scan(&g, &d, &m, &sequence, &wire); err != nil {
			t.Fatal(err)
		}
		part, err := openHistoricalInventoryNativePart(time.Now(), root, job.Scope, q, historicalInventoryNativeTokens{[32]byte(g), [32]byte(d), [32]byte(m)}, sequence, wire)
		if err != nil || !part.FirstAt.Equal(q.From.Add(time.Hour+time.Second)) || !part.LastAt.Equal(q.From.Add(time.Hour+18*time.Second)) {
			t.Fatal(part, err)
		}
		want := uint8(1)
		if part.Entity == "process/"+historicalTestID(2000) {
			want = 5
		}
		if part.States != want {
			t.Fatal("states omitted or overstated", part)
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	rollbackReadmodelWork(tx)
	work, err := store.advanceHistoricalInventoryNativeScan(ctx, job, p.a.config.RuntimeRole, ring)
	if err != nil || !work.ScanComplete || work.Scanned != 0 {
		t.Fatal("replayed completed source", work, err)
	}
	after, _, _, afterUsed, afterCursor, _ := historicalProgressState(t, store, job)
	if after != checkpoint || afterUsed != used || !bytes.Equal(cursor, afterCursor) {
		t.Fatal("replay changed committed state")
	}
	done, err := store.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
	if err != nil || done {
		t.Fatal("released quota before all members were erased", done, err)
	}
	n, _ = nativeStored(t, store, job)
	if n != 3 {
		t.Fatal("cleanup is not bounded", n)
	}
	done, err = store.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
	if err != nil || !done {
		t.Fatal("cleanup left staging behind", done, err)
	}
}

func TestHistoricalInventoryNativeScanRollsBackQuotaAndRevokedAuthority(t *testing.T) {
	p, store, _, job := historicalInventoryNativeFixture(t)
	ctx, ring := context.Background(), historicalAuditWorkerRing(t)
	before, _, _, used, cursor, _ := historicalProgressState(t, store, job)
	tx, err := store.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job)
	if err == nil {
		err = tx.Commit(ctx)
	}
	rollbackReadmodelWork(tx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.advanceHistoricalInventoryNativeScan(ctx, job, p.a.config.RuntimeRole, ring); err != errHistoricalJobQuota {
		t.Fatal("quota bypass", err)
	}
	after, _, _, afterUsed, afterCursor, _ := historicalProgressState(t, store, job)
	n, _ := nativeStored(t, store, job)
	if n != 0 || after != before || afterUsed != used || !bytes.Equal(cursor, afterCursor) {
		t.Fatal("partial transaction survived quota rejection")
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.memberships WHERE organization_id=$1 AND user_id=$2`, p.org, job.Scope.Actor); err != nil {
		t.Fatal(err)
	}
	if _, err = store.advanceHistoricalInventoryNativeScan(ctx, job, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("revoked authority read source")
	}
}
