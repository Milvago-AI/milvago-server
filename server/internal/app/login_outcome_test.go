package app

import (
	"net/url"
	"strings"
	"testing"
)

func TestLoginOutcomeCookieKeepsOnlyBoundedLabels(t *testing.T) {
	raw := keptActionOutcome("synthetic-binding", strings.Repeat("<untrusted>", 4096), strings.Repeat("provider-input", 4096))
	if len(raw) > 180 {
		t.Fatal("untrusted callback text expanded the cookie", len(raw))
	}
	values, err := url.ParseQuery(raw)
	if err != nil || values.Get("a") != "unknown" || values.Get("s") != "unknown" || values.Get("b") != bindingTag("synthetic-binding") {
		t.Fatal("untrusted outcome was not bounded and tied to its continuation", err)
	}
	valid, err := url.ParseQuery(keptActionOutcome("synthetic-binding", "CONFIGURE_TOTP", "success"))
	if err != nil || valid.Get("a") != "CONFIGURE_TOTP" || valid.Get("s") != "success" {
		t.Fatal("valid MFA setup outcome was lost", err)
	}
	if profileReturn(values.Get("a"), values.Get("s")) != "/#profile" {
		t.Fatal("untrusted outcome controlled the redirect")
	}
}
