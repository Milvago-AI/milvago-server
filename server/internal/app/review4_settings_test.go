package app

import (
	"encoding/json"
	"slices"
	"testing"
)

// Fourth review, M5: the extension and the engine refuse a destination with a port, so the
// server must not publish one that every agent would then turn into a block.
func TestRedirectDestinationSyntax(t *testing.T) {
	service := func(target string) ShadowConfig {
		return ShadowConfig{Services: []ServiceConfig{{ID: "chatgpt", Domains: []string{"chatgpt.com"}, Mode: "redirect", RedirectURL: target, Enabled: true}}}
	}
	const base = "https://alternative.example.org"
	for _, suffix := range []string{":443/", ":8443/", ":/", "?", "#", "/path?", "/path#", "/path?#", "/?a=b", "/#part", "/a b", "/a\u00a0b", "/a\ufeffb", "/a\\b"} {
		if validateServiceShadow(service(base+suffix)) == nil {
			t.Errorf("accepted invalid redirect suffix %q", suffix)
		}
	}
	for _, suffix := range []string{"", "/path", "/a%20b%3F%23"} {
		if e := validateServiceShadow(service(base + suffix)); e != nil {
			t.Errorf("rejected valid redirect suffix %q: %v", suffix, e)
		}
	}
}

func TestRedirectDestinationSave(t *testing.T) {
	f := newObservabilityFixture(t)
	const path = "/api/shadow/settings"
	read := func() ShadowSettings {
		t.Helper()
		w := f.call("GET", path, nil, f.csrf)
		requireHTTP(t, w, 200)
		var settings ShadowSettings
		if err := json.Unmarshal(w.Body.Bytes(), &settings); err != nil {
			t.Fatal(err)
		}
		if len(settings.Config.Services) == 0 {
			t.Fatal("missing catalogue services")
		}
		return settings
	}
	save := func(settings ShadowSettings, target string, status int) {
		t.Helper()
		s := &settings.Config.Services[0]
		s.Enabled, s.Mode, s.RedirectURL = true, "redirect", target
		body := map[string]any{"revision": settings.Revision, "config": settings.Config, "inherit_sections": settings.InheritSections}
		requireHTTP(t, f.call("PUT", path, body, f.csrf), status)
	}
	const target = "https://alternative.example.org/a%20b%3F%23"
	current := read()
	save(current, target, 200)
	saved := read()
	if saved.Revision <= current.Revision || saved.Config.Services[0].RedirectURL != target {
		t.Fatal("encoded path did not round-trip")
	}
	for _, suffix := range []string{"?", "#"} {
		save(saved, target+suffix, 400)
		after := read()
		if after.Revision != saved.Revision || after.Config.Services[0].RedirectURL != target {
			t.Fatal("rejected redirect changed the published configuration")
		}
	}
}

// Fourth review, M6: the engine always keeps the keyword label, so "keyword" is no longer a
// classification choice. A stored policy that still lists it loads, the value dropped.
func TestKeywordClassificationIsIgnoredNotRefused(t *testing.T) {
	cfg, err := overlayShadow(defaultShadowConfig(), map[string]json.RawMessage{"classification": json.RawMessage(`{"browser":["iban","keyword"],"coding":["keyword"],"medical_terms":[]}`)})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Classification.Browser, []string{"iban"}) || len(cfg.Classification.Coding) != 0 {
		t.Fatalf("keyword kept: %v %v", cfg.Classification.Browser, cfg.Classification.Coding)
	}
	if e := validateClassificationShadow(cfg); e != nil {
		t.Fatal(e)
	}
	if slices.Contains(classificationChoices, "keyword") {
		t.Fatal("keyword still offered as a classification choice")
	}
}

// A route that posts its message as binary protobuf names it; any other encoding is refused.
func TestNetworkRuleBodyFormat(t *testing.T) {
	provider := DetectionProvider{ID: "claude", Domains: []string{"claude.ai"}}
	rule := DetectionNetwork{Method: "POST", Host: "claude.ai", Path: "/rpc/Send", TextPaths: []string{"2[*].3[*]"}}
	for _, format := range []string{"", "protobuf"} {
		rule.BodyFormat = format
		if e := validateProviderNetworkRule(provider, rule); e != nil {
			t.Fatalf("%q refused: %v", format, e)
		}
	}
	for _, format := range []string{"xml", "Protobuf", "json"} {
		rule.BodyFormat = format
		if validateProviderNetworkRule(provider, rule) == nil {
			t.Fatalf("%q accepted", format)
		}
	}
}
