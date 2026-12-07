package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHistoricalDeviceNamesTypedRequestAndDirectoryBinding(t *testing.T) {
	now, root, scope := historicalArtifactFixture()
	scope.Purpose, scope.Index = "request", 0
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now, Filters: historicalQueryFilters{Conversation: &historicalConversationFilters{DeviceNames: []string{"Synthetic B", "Synthetic A", "Synthetic A"}}}}
	wire, _ := json.Marshal(q)
	parsed, canonical, err := parseHistoricalQuery(wire, now)
	if err != nil || !slices.Equal(parsed.Filters.Conversation.DeviceNames, []string{"Synthetic A", "Synthetic B"}) {
		t.Fatal("typed name query", err)
	}
	c, err := newHistoricalConversationDeviceSelectionCodec(now, root, scope, "device_names")
	if err != nil {
		t.Fatal(err)
	}
	defer c.clear()
	manifest, parts, err := c.seal(now, []string{historicalTestID(150001)})
	if err != nil {
		t.Fatal(err)
	}
	digest, cipher, err := c.sealDirectory(now, manifest)
	if err != nil || len(cipher) != historicalDeviceSelectionDirectoryCipherSize {
		t.Fatal("directory bound", err)
	}
	plain, err := c.openDirectory(now, digest, cipher)
	if err != nil || !bytes.Equal(plain, manifest) {
		t.Fatal("directory roundtrip", err)
	}
	clear(plain)
	for _, bad := range [][]byte{nil, cipher[:len(cipher)-1], append(slices.Clone(cipher), 0), parts[c.token(historicalTestID(150001))[0]]} {
		if _, err := c.openDirectory(now, digest, bad); err == nil {
			t.Fatal("incompatible directory cipher accepted")
		}
	}
	bad := slices.Clone(cipher)
	bad[len(bad)-1] ^= 1
	if _, err = c.openDirectory(now, digest, bad); err == nil {
		t.Fatal("altered directory accepted")
	}
	if _, err = c.openDirectory(now, strings.Repeat("a", 64), cipher); err == nil {
		t.Fatal("directory crossed original request digest")
	}
	request := historicalRequest{Version: 1, AdmittedAt: now, Snapshot: "3:4:", Query: canonical, DeviceNames: digest}
	encoded, _ := json.Marshal(request)
	job := historicalJob{Scope: scope, Created: now, Query: q.summary()}
	_, decoded, err := decodeHistoricalRequest(now, job, encoded)
	if err != nil || decoded.deviceNamesDigest != digest {
		t.Fatal("private digest not bound to decoded query", err)
	}
	request.DeviceNames = ""
	encoded, _ = json.Marshal(request)
	if _, _, err = decodeHistoricalRequest(now, job, encoded); err == nil {
		t.Fatal("name query accepted without frozen selection")
	}
	for _, value := range []any{map[string]string{"image": "data:image/png"}, []any{nil}, []string{strings.Repeat("x", 201)}} {
		var raw map[string]any
		_ = json.Unmarshal(wire, &raw)
		raw["filters"] = map[string]any{"conversation": map[string]any{"device_names": value}}
		bad, _ := json.Marshal(raw)
		if _, _, err = parseHistoricalQuery(bad, now); err == nil {
			t.Fatal("malformed name query accepted")
		}
	}
	q.Filters.Conversation.Regex = []string{"device_names"}
	q.Filters.Conversation.DeviceNames = []string{"(?=image)"}
	wire, _ = json.Marshal(q)
	if _, _, err = parseHistoricalQuery(wire, now); err == nil {
		t.Fatal("unsupported name regex accepted")
	}
}

func historicalNameWorkerFinish(t *testing.T, p *projectionFixture, id string, maxPasses int) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	store, err := openHistoricalJobStorage(ctx, p.admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker := historicalExecutor{store: store, keys: p.a.historicalKeys, role: p.a.config.RuntimeRole, families: historicalFamilies{conversations: true}}
	for n := 1; n <= maxPasses; n++ {
		if _, worked, err := worker.pass(ctx, ""); err != nil || !worked {
			t.Fatal("public name job failed to advance", n, worked, err)
		}
		var state string
		if err := p.admin.QueryRow(ctx, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "complete" {
			return n
		}
	}
	t.Fatal("public names job did not complete within bounded passes")
	return 0
}

func seedHistoricalNamedFleet(t *testing.T, p *projectionFixture, total int) {
	t.Helper()
	ctx := context.Background()
	rows, err := p.admin.Query(ctx, `SELECT id::text FROM public.devices WHERE organization_id=$1 ORDER BY id`, p.org)
	if err != nil {
		t.Fatal(err)
	}
	existing := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		existing = append(existing, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range existing {
		cipher, err := p.a.sealIdentity(p.org, "device-name:"+id, fmt.Sprintf("Synthetic-node-%04d", i))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.admin.Exec(ctx, `UPDATE public.devices SET hostname=$3,hostname_ciphertext=$4 WHERE organization_id=$1 AND id=$2`, p.org, id, deviceAlias(id), cipher); err != nil {
			t.Fatal(err)
		}
	}
	ids, names, ciphers := []string{}, []string{}, []string{}
	credentials := [][]byte{}
	for i := len(existing); i < total; i++ {
		id := historicalTestID(160000 + i)
		cipher, err := p.a.sealIdentity(p.org, "device-name:"+id, fmt.Sprintf("Synthetic-node-%04d", i))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		names = append(names, deviceAlias(id))
		ciphers = append(ciphers, cipher)
		credentials = append(credentials, hash("synthetic-historical-name-"+id))
	}
	if len(ids) > 0 {
		if _, err = p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,hostname_ciphertext,platform,version,status)
 SELECT $1,w.id,w.credential,w.name,w.cipher,'synthetic','1','approved' FROM unnest($2::uuid[],$3::bytea[],$4::text[],$5::text[])w(id,credential,name,cipher)`, p.org, ids, credentials, names, ciphers); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHistoricalDeviceNamesHTTPFullFleetFrozenSelectionAndDisclosures(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 2, true)
	ctx := context.Background()
	seedHistoricalNamedFleet(t, p, 8000)
	q.Filters.Conversation = &historicalConversationFilters{DeviceNames: []string{"^synthetic-node-[0-9]{4}$"}, Regex: []string{"device_names"}}
	wire, _ := json.Marshal(q)
	key := historicalTestID(150010)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, key, nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	var count int
	var used, requestBytes, partsBytes int64
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.historical_conversation_device_selections p WHERE p.organization_id=j.organization_id AND p.job_id=j.job_id),used_bytes,octet_length(request_cipher),
 (SELECT sum(octet_length(fact_cipher)+128) FROM public.historical_conversation_device_selections p WHERE p.organization_id=j.organization_id AND p.job_id=j.job_id)
 FROM public.historical_jobs j WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&count, &used, &requestBytes, &partsBytes); err != nil {
		t.Fatal(err)
	}
	if count != 257 || used != requestBytes+partsBytes || requestBytes > 4096 {
		t.Fatal("full fleet was not atomically stored outside request", count, used, requestBytes, partsBytes)
	}
	var scope historicalArtifactContext
	var digest string
	p.a.sessionOnly("GET /api/test-device-name-envelope", permEventsRead, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
		job, now, err := historicalJobMetadata(r.Context(), tx, p.a.config.RuntimeRole, s, id)
		if err != nil {
			return err
		}
		scope = job.Scope
		plain, err := p.a.historicalKeys.open(now, job.Scope, job.Request)
		if err != nil {
			return err
		}
		defer clear(plain)
		request, decoded, err := decodeHistoricalRequest(now, job, plain)
		if err != nil {
			return err
		}
		digest = request.DeviceNames
		if decoded.deviceNamesDigest != digest || !historicalArtifactHex(digest, 64) || bytes.Contains(plain, []byte(p.device)) {
			t.Fatal("original digest or fleet secrecy violated")
		}
		if job.State == "complete" {
			c, err := newHistoricalConversationDeviceSelectionCodec(now, p.a.historicalKeys.keys[job.Scope.KeyID], job.Scope, "device_names")
			if err != nil {
				return err
			}
			defer c.clear()
			manifest, err := historicalDeviceNamesDirectory(r.Context(), tx, c, now, digest, s.TokenHash)
			if err != nil {
				return err
			}
			defer clear(manifest)
			m, err := decodeHistoricalConversationDeviceSelectionManifest(manifest)
			if err != nil || m.Total != 8000 {
				t.Fatal("admission fleet changed", err, m.Total)
			}
		}
		reply(w, 200, map[string]bool{"ok": true})
		return nil
	})
	requireHTTP(t, p.as("owner", "GET", "/api/test-device-name-envelope", nil), 200)
	cipher, err := p.a.sealIdentity(p.org, "device-name:"+p.device, "Renamed-after-admission")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.devices SET hostname_ciphertext=$3 WHERE organization_id=$1 AND id=$2`, p.org, p.device, cipher); err != nil {
		t.Fatal(err)
	}
	retry := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, key, nil)
	requireHTTP(t, retry, 202)
	if historicalHTTPID(t, retry) != id {
		t.Fatal("name retry created a different job")
	}
	passes := historicalNameWorkerFinish(t, p, id, 512)
	requireHTTP(t, p.as("owner", "GET", "/api/test-device-name-envelope", nil), 200)
	base := "/api/history/jobs/" + id + "/pages/0"
	res := historicalHTTPCall(p, "owner", "GET", base, nil, "", nil)
	requireHTTP(t, res, 200)
	var page struct {
		Items []struct{ Events, Members int }
	}
	if json.Unmarshal(res.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].Events != 2 || page.Items[0].Members != 2 {
		t.Fatal("frozen name selection did not select original messages")
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", base+"/conversations/0/messages/0", nil, "", nil), 200)
	for _, part := range []string{"content", "identity", "dlp"} {
		requireHTTP(t, historicalHTTPCall(p, "owner", "GET", base+"/conversations/0/members/2/"+part, nil, "", nil), 200)
	}
	c, err := newHistoricalConversationDeviceSelectionCodec(time.Now(), p.a.historicalKeys.keys[scope.KeyID], scope, "device_names")
	if err != nil {
		t.Fatal(err)
	}
	defer c.clear()
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.historical_conversation_device_selections WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, id, c.storageScope(), historicalDeviceSelectionDirectoryToken()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{base, base + "/conversations/0/messages/0", base + "/conversations/0/members/2/content", base + "/conversations/0/members/2/identity", base + "/conversations/0/members/2/dlp"} {
		res := historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
		requireHTTP(t, res, 409)
		if bytes.Contains(res.Body.Bytes(), []byte(`"items"`)) || bytes.Contains(res.Body.Bytes(), []byte(`"content"`)) {
			t.Fatal("missing name proof returned private results")
		}
	}
	t.Logf("historical_names_actual_http fleet=8000 private_parts=257 original_digest_only=true rename_keeps_admitted_selection=true headers_messages_content_identity_dlp=true missing_directory_refuses_all=true passes=%d not_capacity_evidence=true", passes)
}

func TestHistoricalDeviceNamesAliasesAndEmptyYearDoNotBecomeUnrestricted(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 2, false)
	ctx := context.Background()
	if tag, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=ARRAY['events.read'] WHERE organization_id=$1 AND name='admin'`, p.org); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("limited name-reader role", err)
	}
	name := "Synthetic-private-node"
	cipher, err := p.a.sealIdentity(p.org, "device-name:"+p.device, name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.devices SET hostname_ciphertext=$3 WHERE organization_id=$1 AND id=$2`, p.org, p.device, cipher); err != nil {
		t.Fatal(err)
	}
	from := q.From
	q.From = q.Until.Add(-365 * 24 * time.Hour)
	q.Filters.Conversation = &historicalConversationFilters{DeviceNames: []string{name}}
	wire, _ := json.Marshal(q)
	created := historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, historicalTestID(150020), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	passes := historicalNameWorkerFinish(t, p, id, 64)
	res := historicalHTTPCall(p, "admin", "GET", "/api/history/jobs/"+id, nil, "", nil)
	requireHTTP(t, res, 200)
	var status struct {
		State string
		Pages int
	}
	if json.Unmarshal(res.Body.Bytes(), &status) != nil || status.State != "complete" || status.Pages != 0 {
		t.Fatal("hidden name became unrestricted", status)
	}
	q.From = from
	q.Filters.Conversation.DeviceNames = []string{strings.ToLower(deviceAlias(p.device))}
	wire, _ = json.Marshal(q)
	created = historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, historicalTestID(150021), nil)
	requireHTTP(t, created, 202)
	id = historicalHTTPID(t, created)
	historicalNameWorkerFinish(t, p, id, 512)
	res = historicalHTTPCall(p, "admin", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	requireHTTP(t, res, 200)
	if !bytes.Contains(res.Body.Bytes(), []byte(`"events":2`)) {
		t.Fatal("literal alias predicate differed from visible machine name")
	}
	t.Logf("historical_names_aliases hidden_real_name_not_searchable=true empty_year_no_event_scan=true empty_year_passes=%d literal_alias_case_insensitive=true", passes)
}

func TestHistoricalDeviceNamesFleetCeilingRefusesBeforeAnyAdmission(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 0, false)
	seedHistoricalNamedFleet(t, p, 10001)
	q.Filters.Conversation = &historicalConversationFilters{DeviceNames: []string{"^synthetic-node"}, Regex: []string{"device_names"}}
	wire, _ := json.Marshal(q)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(150030), nil), 413)
	var jobs, parts int
	if err := p.admin.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM public.historical_jobs WHERE organization_id=$1),(SELECT count(*) FROM public.historical_conversation_device_selections WHERE organization_id=$1)`, p.org).Scan(&jobs, &parts); err != nil {
		t.Fatal(err)
	}
	if jobs != 0 || parts != 0 {
		t.Fatal("oversized fleet left a partially admitted query", jobs, parts)
	}
}
