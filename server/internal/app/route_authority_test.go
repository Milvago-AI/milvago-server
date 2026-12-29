package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Routes that declare no permission. True marks those whose handler must still refuse
// a member without rights. A new route belongs here only by an explicit decision.
var undeclaredRoutes = map[string]bool{
	"POST /auth/logout":                        false,
	"GET /api/session":                         false,
	"GET /api/profile":                         false,
	"PUT /api/profile":                         false,
	"GET /api/profile/permissions":             false,
	"GET /api/profile/api-keys":                false,
	"DELETE /api/profile/api-keys/{id}":        false,
	"GET /api/profile/mobile-sessions":         false,
	"DELETE /api/profile/mobile-sessions/{id}": false,
	"GET /api/permissions/catalog":             false,
	"GET /api/settings":                        false,
	"PUT /api/settings":                        true,
	"GET /api/discovery/inventory":             true,
	"POST " + mcpPath:                          false,
}

var routeWildcard = regexp.MustCompile(`\{[^}]+\}`)

const absentID = "11111111-1111-4111-8111-111111111111"

func refusedAs(w *httptest.ResponseRecorder, code string) bool {
	return w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), `"`+code+`"`)
}

// Every console route is called with no right, then with every right but its own, by a
// session and by an API key: a route mounted without its gate fails here.
func TestRouteAuthorityConsole(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if err := p.a.registerHistoricalRoutes(historicalAuditWorkerRing(t), 1<<20); err != nil {
		t.Fatal(err)
	}
	set := func(sql string, args ...any) {
		t.Helper()
		if tag, err := p.admin.Exec(ctx, sql, args...); err != nil || tag.RowsAffected() == 0 {
			t.Fatal("authority fixture", tag, err)
		}
	}
	set(`INSERT INTO roles(organization_id,name,permissions,builtin) VALUES($1,'sweep','{}',false)`, p.org)
	set(`UPDATE memberships SET role='sweep' WHERE organization_id=$1 AND role='viewer'`, p.org)
	hold := func(rights []string) {
		t.Helper()
		set(`UPDATE roles SET permissions=$2 WHERE organization_id=$1 AND name='sweep'`, p.org, rights)
	}
	call := func(actor, pattern string) *httptest.ResponseRecorder {
		method, path, _ := strings.Cut(pattern, " ")
		return p.as(actor, method, routeWildcard.ReplaceAllString(path, absentID), map[string]any{})
	}
	except := func(all []string, permission string) []string {
		return slices.DeleteFunc(slices.Clone(all), func(p string) bool { return p == permission })
	}

	hold([]string{})
	for _, route := range p.a.routes {
		refuses, listed := undeclaredRoutes[route.Pattern]
		if route.Permission == "" && !listed {
			t.Errorf("%s declares no permission", route.Pattern)
		}
		if (route.Permission != "" || refuses) && !refusedAs(call("viewer", route.Pattern), "forbidden") {
			t.Errorf("%s answers a member without rights", route.Pattern)
		}
	}
	for _, route := range p.a.routes {
		if route.Permission != "" {
			hold(except(permissionCatalog, route.Permission))
			if w := call("viewer", route.Pattern); !refusedAs(w, "forbidden") {
				t.Errorf("%s answers without %s: HTTP %d", route.Pattern, route.Permission, w.Code)
			}
			set(`UPDATE api_keys SET permissions=$2 WHERE organization_id=$1`, p.org, except(availableKeyScopes(), route.Permission))
		}
		switch {
		case route.Mode == accessSession:
			if w := call("key", route.Pattern); !refusedAs(w, "session_required") {
				t.Errorf("%s answers an API key: HTTP %d", route.Pattern, w.Code)
			}
		case route.Permission != "":
			if w := call("key", route.Pattern); !refusedAs(w, "forbidden") {
				t.Errorf("%s answers a key without %s: HTTP %d", route.Pattern, route.Permission, w.Code)
			}
		}
	}
	// Without this, a sweep refused for another reason would pass while proving nothing.
	hold([]string{permEventsRead, permDevicesRead, permMembersRead})
	for _, path := range []string{"/api/events", "/api/devices", "/api/members"} {
		requireHTTP(t, p.as("viewer", "GET", path, nil), 200)
	}
}

// The agent routes sit outside the console gate and are not recorded anywhere, so they
// are read from the sources: one added later is swept without editing this test.
func agentRoutes(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	mounted := regexp.MustCompile(`a\.mux\.HandleFunc\("((?:GET|POST|PUT|PATCH|DELETE) /v\d[^"]*)"`)
	routes := []string{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range mounted.FindAllStringSubmatch(string(source), -1) {
			routes = append(routes, match[1])
		}
	}
	if len(routes) < 20 {
		t.Fatal("agent routes were not found", routes)
	}
	return routes
}

// Only an approved device may use the agent routes, and its credential opens nothing else.
func TestRouteAuthorityAgent(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	// The certificate routes are mounted only with signed policies; no key is needed to refuse.
	p.a.config.signedPolicies = map[string]*policyIssuer{}
	p.a.registerChannelRoutes()
	credentials := map[string]string{"none": "", "unknown": randomToken(), "api key": p.key}
	for _, status := range []string{"approved", "pending", "revoked"} {
		credentials[status] = randomToken()
		if _, err := p.admin.Exec(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'','test','0.5.0',$3)`, p.org, hash(credentials[status]), status); err != nil {
			t.Fatal(err)
		}
	}
	send := func(pattern, credential string) *httptest.ResponseRecorder {
		method, path, _ := strings.Cut(pattern, " ")
		r := httptest.NewRequest(method, routeWildcard.ReplaceAllString(path, absentID), strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		if credential != "" {
			r.Header.Set("Authorization", "Bearer "+credential)
		}
		// A signed-in browser must not stand in for a device.
		r.AddCookie(p.sessions["owner"])
		w := httptest.NewRecorder()
		p.a.Handler().ServeHTTP(w, r)
		return w
	}
	// These admit a new machine: they check an enrollment secret, not a device.
	enrollment := []string{"POST /v1/enroll", "POST /v2/enroll", "POST /v2/install", "POST /v2/install/reinstallation", "POST /v5/install/reinstallation"}
	for _, pattern := range agentRoutes(t) {
		method, path, _ := strings.Cut(pattern, " ")
		if _, mounted := p.a.mux.Handler(httptest.NewRequest(method, routeWildcard.ReplaceAllString(path, absentID), nil)); mounted != pattern {
			t.Errorf("%s is not mounted, so it was not checked", pattern)
			continue
		}
		for name, credential := range credentials {
			w := send(pattern, credential)
			switch {
			case slices.Contains(enrollment, pattern):
				if w.Code < 400 {
					t.Errorf("%s with credential %q: HTTP %d", pattern, name, w.Code)
				}
			case name == "approved" && strings.HasPrefix(path, "/v5/"):
				// These also need the device's certificate, which a bearer cannot replace.
				if w.Code < 400 {
					t.Errorf("%s accepts a device without its certificate: HTTP %d", pattern, w.Code)
				}
			case name == "approved":
				if w.Code == http.StatusUnauthorized {
					t.Errorf("%s refuses an approved device", pattern)
				}
			case w.Code != http.StatusUnauthorized:
				t.Errorf("%s with credential %q: HTTP %d", pattern, name, w.Code)
			}
		}
	}
	for _, route := range p.a.routes {
		if w := send(route.Pattern, credentials["approved"]); w.Code != http.StatusUnauthorized && !refusedAs(w, "session_required") {
			t.Errorf("%s answers a device credential: HTTP %d", route.Pattern, w.Code)
		}
	}
}
