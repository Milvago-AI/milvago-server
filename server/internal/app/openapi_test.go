package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

type openAPI map[string]any

func (d openAPI) resolve(v any) map[string]any {
	node, _ := v.(map[string]any)
	ref, ok := node["$ref"].(string)
	if !ok {
		return node
	}
	var at any = map[string]any(d)
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		at, _ = at.(map[string]any)[part]
	}
	return at.(map[string]any)
}

// mismatch reports the first difference between a real answer and its description. A
// field the description does not name is a difference: readers would never learn of it.
func (d openAPI) mismatch(at string, v, s any) string {
	schema := d.resolve(s)
	if schema == nil {
		return at + ": no schema"
	}
	if choices, ok := schema["anyOf"].([]any); ok {
		last := ""
		for _, choice := range choices {
			if last = d.mismatch(at, v, choice); last == "" {
				return ""
			}
		}
		return last
	}
	types := []string{}
	switch t := schema["type"].(type) {
	case nil:
		return ""
	case string:
		types = append(types, t)
	case []any:
		for _, one := range t {
			types = append(types, one.(string))
		}
	}
	kind := "null"
	switch x := v.(type) {
	case bool:
		kind = "boolean"
	case string:
		kind = "string"
	case json.Number:
		kind = "integer"
		if _, err := x.Int64(); err != nil {
			kind = "number"
		}
	case []any:
		kind = "array"
	case map[string]any:
		kind = "object"
	}
	if !slices.Contains(types, kind) {
		return fmt.Sprintf("%s is %s, described as %v", at, kind, types)
	}
	switch x := v.(type) {
	case string:
		if enum, ok := schema["enum"].([]any); ok && !slices.Contains(enum, any(x)) {
			return fmt.Sprintf("%s: %q is not in %v", at, x, enum)
		}
		_, notTime := time.Parse(time.RFC3339Nano, x)
		_, notDate := time.Parse(time.DateOnly, x)
		format := schema["format"]
		if format == "date-time" && notTime != nil || format == "date" && notDate != nil || format == "uuid" && !uuidPattern.MatchString(x) {
			return fmt.Sprintf("%s: %q is not a %v", at, x, format)
		}
	case []any:
		for i, item := range x {
			if e := d.mismatch(fmt.Sprintf("%s[%d]", at, i), item, schema["items"]); e != "" {
				return e
			}
		}
	case map[string]any:
		properties, _ := schema["properties"].(map[string]any)
		required, _ := schema["required"].([]any)
		for _, key := range required {
			if _, ok := x[key.(string)]; !ok {
				return fmt.Sprintf("%s.%v is required and absent", at, key)
			}
		}
		for key, value := range x {
			described, ok := properties[key]
			if !ok {
				if described, ok = schema["additionalProperties"]; !ok {
					return at + "." + key + " is not described"
				}
				if described == true {
					continue
				}
			}
			if e := d.mismatch(at+"."+key, value, described); e != "" {
				return e
			}
		}
	}
	return ""
}

func seedOpenAPI(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	seedPresenceEvents(t, p, "aggregator.example.invalid", 3)
	if err := prepareFactStorageDay(ctx, p.admin, "dlp_decisions", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`UPDATE devices SET browsers='{"chrome":"2026-12-01T10:00:00Z"}',collector_health='[{"tool":"fixture","state":"ok","skipped_trees":0,"managed_config_tampered":0}]' WHERE organization_id=$1 AND id=$2`,
		`INSERT INTO candidate_domains(organization_id,domain,count) SELECT $1,'candidate.example.invalid',7 WHERE $2::uuid IS NOT NULL`,
		`INSERT INTO discovery_entities(organization_id,device_id,scope,id,kind,sequence) VALUES($1,$2,'endpoint','process/fixture','process',1)`,
		`INSERT INTO discovery_identifications(organization_id,device_id,scope,entity_id,application_id,signature_id,signature_revision,state,evidence,sequence) VALUES($1,$2,'endpoint','process/fixture','openclaw','openclaw.process',1,'executed','[]',1)`,
		`INSERT INTO discovery_events(organization_id,device_id,scope,entity_id,kind,application_id) VALUES($1,$2,'endpoint','process/fixture','identified','openclaw')`,
		// Enough devices for the count to clear the anonymity threshold.
		`WITH d AS (INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) SELECT $1,sha256(n::text::bytea),'','test','0.5.0','approved' FROM generate_series(1,5) n WHERE $2::uuid IS NOT NULL RETURNING id),
 e AS (INSERT INTO discovery_entities(organization_id,device_id,scope,id,kind,sequence) SELECT $1,id,'endpoint','process/fixture','process',1 FROM d RETURNING device_id)
 INSERT INTO discovery_identifications(organization_id,device_id,scope,entity_id,application_id,signature_id,signature_revision,state,evidence,sequence) SELECT $1,device_id,'endpoint','process/fixture','openclaw','openclaw.process',1,'executed','[]',1 FROM e`,
		`INSERT INTO aggregate_reports(organization_id,week_start,configuration_revision,k,report,expires_at) SELECT $1,'2026-11-02',1,5,'{"cells":[{"team":"unassigned","tool":"chrome","provider":"claude.ai","model":"","prompts":9,"responses":9,"subjects":6}],"suppressed":false,"group_cells":[{"group":"unassigned","tool":"chrome","provider":"claude.ai","model":"","prompts":9,"responses":9,"subjects":6}],"group_suppressed":false}',now()+interval '1 day' WHERE $2::uuid IS NOT NULL`,
		`INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) SELECT $1,repeat('a',64),'{}' WHERE $2::uuid IS NOT NULL`,
		`INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,action,delivery,decisions,expires_at) VALUES($1,gen_random_uuid(),now(),'browser',repeat('a',64),$2,'observe','prepared','[{"rule_id":"r","rule_revision":1,"rule_name":"Fixture","mode":"observe","consequence":"observe","condition":"c","scope":"prompt","outcome":"matched","occurrences":1}]',now()+interval '1 hour')`,
	} {
		if _, err := p.admin.Exec(ctx, statement, p.org, p.device); err != nil {
			t.Fatal(statement[:50], err)
		}
	}
}

// The published description must name real routes with their real permission, only
// parameters the server accepts, and exactly the fields it returns.
func TestOpenAPIDescribesTheServer(t *testing.T) {
	raw, err := os.ReadFile("../../openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc := openAPI{}
	if err = yaml.Unmarshal(raw, (*map[string]any)(&doc)); err != nil {
		t.Fatal(err)
	}
	p := newProjectionFixture(t)
	seedOpenAPI(t, p)
	permissions := map[string]string{}
	for _, route := range p.a.routes {
		permissions[route.Pattern] = route.Permission
	}
	// The server ignores unknown parameters, so an answer cannot reveal a misspelled name.
	// shortcut: only checks that some handler reads this name, compare rows if one slips by.
	source := ""
	files, _ := filepath.Glob("*.go")
	for _, file := range files {
		if !strings.HasSuffix(file, "_test.go") {
			code, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			source += string(code)
		}
	}
	fixture := map[string]string{
		"getEvent.id": p.event, "getEvent.device_id": p.device, "getConversation.key": "event:" + p.event, "getConversation.device_id": p.device,
		"getApplication.id": "openclaw", "listApplicationLocations.id": "openclaw", "listApplicationInstances.id": "openclaw", "listPlatformDevices.provider": "aggregator.example.invalid",
	}
	for path, item := range doc["paths"].(map[string]any) {
		operation := item.(map[string]any)["get"].(map[string]any)
		id := operation["operationId"].(string)
		t.Run(id, func(t *testing.T) {
			permission, mounted := permissions["GET "+path]
			if !mounted || permission != operation["x-permission"] {
				t.Fatalf("%s: mounted %v with %q, described with %q", path, mounted, permission, operation["x-permission"])
			}
			if !strings.Contains(operation["description"].(string), permission) {
				t.Errorf("the description does not name %s", permission)
			}
			target, base, optional := path, url.Values{}, url.Values{}
			parameters, _ := operation["parameters"].([]any)
			for _, one := range parameters {
				parameter := doc.resolve(one)
				name := parameter["name"].(string)
				if parameter["in"] == "query" && !strings.Contains(source, `"`+name+`"`) {
					t.Error("the server never reads the parameter", name)
				}
				if parameter["required"] == true {
					value, ok := fixture[id+"."+name]
					if !ok {
						t.Fatal("no fixture value for", name)
					}
					if parameter["in"] == "path" {
						target = strings.Replace(target, "{"+name+"}", value, 1)
					} else {
						base.Set(name, value)
					}
				} else if name == "from" || name == "to" {
					// A fixed example would leave the period the server accepts.
					optional.Set(name, time.Now().UTC().Add(-time.Hour).Format(time.RFC3339))
				} else if example, ok := parameter["x-example"]; ok {
					optional.Set(name, fmt.Sprint(example))
				} else if name != "cursor" && name != "before" {
					t.Error("no value to check", name)
				}
			}
			schema := operation["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
			check := func(query url.Values) map[string]any {
				t.Helper()
				w := p.as("key", "GET", target+"?"+query.Encode(), nil)
				if w.Code != 200 {
					t.Errorf("%s?%s: HTTP %d %s", target, query.Encode(), w.Code, w.Body)
					return nil
				}
				decoder := json.NewDecoder(w.Body)
				decoder.UseNumber()
				var body map[string]any
				if err := decoder.Decode(&body); err != nil {
					t.Fatal(err)
				}
				if e := doc.mismatch("answer", body, schema); e != "" {
					t.Error(e)
				}
				return body
			}
			if items, listed := check(base)["items"].([]any); listed && len(items) == 0 {
				t.Error("no row was checked")
			}
			if _, limited := operation["responses"].(map[string]any)["409"]; limited != optional.Has("from") {
				t.Error("the 31-day limit of a period must be described")
			} else if limited {
				from := url.Values{"from": {time.Now().UTC().AddDate(0, 0, -32).Format(time.RFC3339)}}
				requireHTTP(t, p.as("key", "GET", target+"?"+from.Encode(), nil), 409)
			}
			for name := range optional {
				query := url.Values{name: optional[name]}
				for key, value := range base {
					query[key] = value
				}
				check(query)
			}
		})
	}
}
