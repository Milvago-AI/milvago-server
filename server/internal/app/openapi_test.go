package app

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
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
		return d.choiceMismatch(at, v, choices)
	}
	if schema["type"] == nil {
		return ""
	}
	types, several := schema["type"].([]any)
	if !several {
		types = []any{schema["type"]}
	}
	if kind := jsonKind(v); !slices.Contains(types, any(kind)) {
		return fmt.Sprintf("%s is %s, described as %v", at, kind, types)
	}
	switch x := v.(type) {
	case string:
		return textMismatch(at, x, schema)
	case []any:
		for i, item := range x {
			if e := d.mismatch(fmt.Sprintf("%s[%d]", at, i), item, schema["items"]); e != "" {
				return e
			}
		}
	case map[string]any:
		return d.objectMismatch(at, x, schema)
	}
	return ""
}

func (d openAPI) choiceMismatch(at string, v any, choices []any) string {
	last := ""
	for _, choice := range choices {
		if last = d.mismatch(at, v, choice); last == "" {
			break
		}
	}
	return last
}

func jsonKind(v any) string {
	switch x := v.(type) {
	case bool:
		return "boolean"
	case string:
		return "string"
	case json.Number:
		if _, err := x.Int64(); err != nil {
			return "number"
		}
		return "integer"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "null"
}

func textMismatch(at, text string, schema map[string]any) string {
	if enum, ok := schema["enum"].([]any); ok && !slices.Contains(enum, any(text)) {
		return fmt.Sprintf("%s: %q is not in %v", at, text, enum)
	}
	valid := true
	switch schema["format"] {
	case "date-time":
		_, err := time.Parse(time.RFC3339Nano, text)
		valid = err == nil
	case "date":
		_, err := time.Parse(time.DateOnly, text)
		valid = err == nil
	case "uuid":
		valid = uuidPattern.MatchString(text)
	}
	if !valid {
		return fmt.Sprintf("%s: %q is not a %v", at, text, schema["format"])
	}
	return ""
}

func (d openAPI) objectMismatch(at string, object, schema map[string]any) string {
	required, _ := schema["required"].([]any)
	for _, key := range required {
		if _, ok := object[key.(string)]; !ok {
			return fmt.Sprintf("%s.%v is required and absent", at, key)
		}
	}
	properties, _ := schema["properties"].(map[string]any)
	for key, value := range object {
		described, ok := properties[key]
		if !ok {
			described, ok = schema["additionalProperties"]
		}
		if !ok {
			return at + "." + key + " is not described"
		}
		if described == true {
			continue
		}
		if e := d.mismatch(at+"."+key, value, described); e != "" {
			return e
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
		`INSERT INTO aggregate_reports(organization_id,week_start,configuration_revision,k,report,expires_at) SELECT $1,'2026-11-02',1,5,'{"cells":[{"team":"unassigned","tool":"chrome","provider":"claude.ai","model":"","prompts":9,"responses":9,"subjects":6}],"suppressed":false,"group_cells":[{"group":"unassigned","tool":"chrome","provider":"claude.ai","model":"","prompts":9,"responses":9,"subjects":6}],"group_suppressed":false,"services":[{"provider":"claude.ai","prompts":9,"responses":9,"blocked":null}],"breakdown":"groups","service_members":[{"name":"unassigned","provider":"claude.ai","prompts":9,"responses":9,"blocked":null}],"services_withheld":false}',now()+interval '1 day' WHERE $2::uuid IS NOT NULL`,
		`INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) SELECT $1,repeat('a',64),'{}' WHERE $2::uuid IS NOT NULL`,
		`INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,action,delivery,decisions,expires_at) VALUES($1,gen_random_uuid(),now(),'browser',repeat('a',64),$2,'observe','prepared','[{"rule_id":"r","rule_revision":1,"rule_name":"Fixture","mode":"observe","consequence":"observe","condition":"c","scope":"prompt","outcome":"matched","occurrences":1}]',now()+interval '1 hour')`,
	} {
		if _, err := p.admin.Exec(ctx, statement, p.org, p.device); err != nil {
			t.Fatal(statement[:50], err)
		}
	}
}

// apiOperation is one described route, ready to be called as an API key would.
type apiOperation struct {
	doc            openAPI
	p              *projectionFixture
	id, target     string
	spec           map[string]any
	base, optional url.Values
}

// handlerSource is the server's code. The server ignores unknown parameters, so an
// answer cannot reveal a misspelled name.
// shortcut: only shows that some handler reads a name, compare rows if one slips by.
func handlerSource(t *testing.T) string {
	t.Helper()
	files, _ := filepath.Glob("*.go")
	source := ""
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		code, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		source += string(code)
	}
	return source
}

func (o *apiOperation) addParameter(t *testing.T, parameter map[string]any, source string, required map[string]string) {
	t.Helper()
	name := parameter["name"].(string)
	if parameter["in"] == "query" && !strings.Contains(source, `"`+name+`"`) {
		t.Error("the server never reads the parameter", name)
	}
	example, hasExample := parameter["x-example"]
	switch {
	case parameter["required"] == true:
		value := required[o.id+"."+name]
		if value == "" {
			t.Fatal("no fixture value for", name)
		}
		if parameter["in"] == "path" {
			o.target = strings.Replace(o.target, "{"+name+"}", value, 1)
		} else {
			o.base.Set(name, value)
		}
	case name == "from" || name == "to":
		// A fixed example would leave the period the server accepts.
		o.optional.Set(name, time.Now().UTC().Add(-time.Hour).Format(time.RFC3339))
	case hasExample:
		o.optional.Set(name, fmt.Sprint(example))
	case name != "cursor" && name != "before":
		t.Error("no value to check", name)
	}
}

// check calls the route and compares its answer with the description.
func (o *apiOperation) check(t *testing.T, query url.Values) map[string]any {
	t.Helper()
	w := o.p.as("key", "GET", o.target+"?"+query.Encode(), nil)
	if w.Code != 200 {
		t.Errorf("%s?%s: HTTP %d %s", o.target, query.Encode(), w.Code, w.Body)
		return nil
	}
	decoder := json.NewDecoder(w.Body)
	decoder.UseNumber()
	var body map[string]any
	if err := decoder.Decode(&body); err != nil {
		t.Fatal(err)
	}
	answer := o.spec["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	if e := o.doc.mismatch("answer", body, answer["schema"]); e != "" {
		t.Error(e)
	}
	return body
}

func (o *apiOperation) checkPeriod(t *testing.T) {
	t.Helper()
	_, limited := o.spec["responses"].(map[string]any)["409"]
	if limited != o.optional.Has("from") {
		t.Error("the 31-day limit of a period must be described")
	}
	if limited {
		from := url.Values{"from": {time.Now().UTC().AddDate(0, 0, -32).Format(time.RFC3339)}}
		requireHTTP(t, o.p.as("key", "GET", o.target+"?"+from.Encode(), nil), 409)
	}
}

// checkAnswers calls the route without its optional parameters, then with each of them.
func (o *apiOperation) checkAnswers(t *testing.T) {
	t.Helper()
	if items, listed := o.check(t, o.base)["items"].([]any); listed && len(items) == 0 {
		t.Error("no row was checked")
	}
	for name, value := range o.optional {
		query := maps.Clone(o.base)
		query[name] = value
		o.check(t, query)
	}
	o.checkPeriod(t)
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
	source := handlerSource(t)
	required := map[string]string{
		"getEvent.id": p.event, "getEvent.device_id": p.device, "getConversation.key": "event:" + p.event, "getConversation.device_id": p.device,
		"getApplication.id": "openclaw", "listApplicationLocations.id": "openclaw", "listApplicationInstances.id": "openclaw", "listPlatformDevices.provider": "aggregator.example.invalid",
	}
	for path, item := range doc["paths"].(map[string]any) {
		spec := item.(map[string]any)["get"].(map[string]any)
		o := &apiOperation{doc: doc, p: p, id: spec["operationId"].(string), target: path, spec: spec, base: url.Values{}, optional: url.Values{}}
		t.Run(o.id, func(t *testing.T) {
			permission, mounted := permissions["GET "+path]
			if !mounted || permission != spec["x-permission"] || !strings.Contains(spec["description"].(string), permission) {
				t.Fatalf("%s: mounted %v with %q, described with %q", path, mounted, permission, spec["x-permission"])
			}
			parameters, _ := spec["parameters"].([]any)
			for _, one := range parameters {
				o.addParameter(t, doc.resolve(one), source, required)
			}
			o.checkAnswers(t)
		})
	}
}
