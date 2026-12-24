package proxyqualification

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const fixture = `{"schema":1,"applications":[{"id":"fixture-app","kind":"native","tool":"fixture-app","platform":"macos","signing":{"origin":"developer_id","team_id":"AAAAAAAAAA","identifier":"com.example.fixture"},"builds":[{"bundle_version":"1.2.3","short_version":"1.2","cdhashes":["1111111111111111111111111111111111111111"],"systems":[{"version":"27.2","build":"26B123","architecture":"arm64"}]}],"routes":[{"provider":"fixture","codec":"fixture-json-v1","codec_revision":1,"hosts":["api.example.test"]}]}]}`

var providers = map[string]bool{"fixture": true}

func TestQualificationRoundTripAndFreshOwnership(t *testing.T) {
	c, e := Parse([]byte(fixture), providers)
	if e != nil {
		t.Fatal(e)
	}
	canonical, e := Canonical([]byte(fixture), providers)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(canonical, []byte(fixture)) {
		t.Fatal("canonical wire differs")
	}
	c.Applications[0].Builds[0].CDHashes[0] = strings.Repeat("2", 40)
	again, e := Parse([]byte(fixture), providers)
	if e != nil || again.Applications[0].Builds[0].CDHashes[0] != strings.Repeat("1", 40) {
		t.Fatal("mutable qualifications shared")
	}
}
func TestQualificationAbsenceNullAndMinimumEngine(t *testing.T) {
	if c, e := Parse(nil, providers); e != nil || c != nil {
		t.Fatal("absent changed")
	}
	if raw, e := Canonical(nil, providers); e != nil || raw != nil {
		t.Fatal("absent serialized")
	}
	for _, legacy := range []string{"0.5.0", "0.7.0"} {
		for _, test := range []struct{ raw, want string }{{`{"providers":[]}`, legacy}, {`{"proxy_applications":null}`, MinBridge}, {`{"proxy_applications":{"schema":1,"applications":[]}}`, MinBridge}} {
			floor, e := MinimumBridge([]byte(test.raw), legacy)
			if e != nil || floor != test.want {
				t.Fatal("incorrect catalogue floor")
			}
		}
	}
	for _, raw := range []string{"null", `{"schema":1,"applications":null}`, `{"schema":1}`, `{"applications":[]}`, `[]`, " ", `{}`} {
		if _, e := Parse([]byte(raw), providers); e == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	if c, e := Parse([]byte(`{"schema":1,"applications":[]}`), providers); e != nil || c == nil {
		t.Fatal("empty explicit schema rejected")
	}
}
func TestQualificationClosedWireAndMalformedFields(t *testing.T) {
	for _, pair := range [][2]string{{`"schema":1`, `"Schema":1`}, {`"schema":1`, `"schema":1,"schema":1`}, {`"schema":1`, `"schema":3`}, {`"origin":"developer_id"`, `"origin":"adhoc"`}, {`"origin":"developer_id"`, `"origin":"developer_id","origin":"app_store"`}, {`"architecture":"arm64"`, `"architecture":"x86_64"`}, {`"platform":"macos"`, `"platform":"linux"`}, {`"codec_revision":1`, `"codec_revision":2`}, {`"team_id":"AAAAAAAAAA"`, `"team_id":"aaaaaaaaaa"`}, {`"hosts":["api.example.test"]`, `"hosts":[{"image":"not-text"}]`}, {`"hosts":["api.example.test"]`, `"hosts":["192.0.2.1"]`}, {`"hosts":["api.example.test"]`, `"hosts":["API.example.test"]`}, {`"hosts":["api.example.test"]`, `"hosts":["*.example.test"]`}, {`"provider":"fixture"`, `"provider":"unknown"`}, {`"bundle_version":"1.2.3"`, `"bundle_version":"01.2.3"`}} {
		if _, e := Parse([]byte(strings.Replace(fixture, pair[0], pair[1], 1)), providers); e == nil {
			t.Fatalf("accepted malformed field %q", pair[1])
		}
	}
	if _, e := Parse(append([]byte(fixture), []byte(fixture)...), providers); e == nil {
		t.Fatal("accepted trailing JSON")
	}
	if _, e := Parse(bytes.Repeat([]byte(" "), 512*1024+1), providers); e == nil {
		t.Fatal("accepted oversized input")
	}
}
func TestQualificationRejectsAmbiguousBindingsAndUnqualifiedSystems(t *testing.T) {
	c, _ := Parse([]byte(fixture), providers)
	c.Applications = append(c.Applications, c.Applications[0])
	if c.Validate(providers) == nil {
		t.Fatal("duplicate app accepted")
	}
	c, _ = Parse([]byte(fixture), providers)
	c.Applications[0].Builds = append(c.Applications[0].Builds, c.Applications[0].Builds[0])
	if c.Validate(providers) == nil {
		t.Fatal("duplicate build accepted")
	}
	c, _ = Parse([]byte(fixture), providers)
	r := c.Applications[0].Routes[0]
	r.Codec = "other-json-v1"
	c.Applications[0].Routes = append(c.Applications[0].Routes, r)
	if c.Validate(providers) == nil {
		t.Fatal("ambiguous host accepted")
	}
	c.Applications[0].Routes[1].Hosts = []string{"other.example.test"}
	if c.Validate(providers) != nil {
		t.Fatal("disjoint codec hosts rejected")
	}
	for _, v := range []string{"15.0", "26.2"} {
		raw := strings.Replace(fixture, `"version":"27.2"`, `"version":"`+v+`"`, 1)
		raw = strings.Replace(raw, `"architecture":"arm64"`, `"architecture":"x86_64"`, 1)
		if _, e := Parse([]byte(raw), providers); e != nil {
			t.Fatal("supported system rejected")
		}
	}
}
func TestQualificationBrowserNativeAndHelperBoundaries(t *testing.T) {
	for _, signer := range []string{"com.google.Chrome", "com.google.Chrome.helper", "com.apple.Safari", "com.apple.WebKit.Networking", "ai.milvago.community.agent"} {
		raw := strings.Replace(fixture, "com.example.fixture", signer, 1)
		if _, e := Parse([]byte(raw), providers); e == nil {
			t.Fatal("native browser/helper accepted")
		}
	}
	c, _ := Parse([]byte(fixture), providers)
	c.Applications[0].Tool = "safari"
	if c.Validate(providers) == nil {
		t.Fatal("native browser tool accepted")
	}
	c.Applications[0].Kind = "browser"
	if c.Validate(providers) == nil {
		t.Fatal("unknown browser signing identity accepted")
	}
	c.Applications[0].Signing.Identifier = "com.apple.Safari"
	if c.Validate(providers) != nil {
		t.Fatal("browser requirements rejected")
	}
	// These remain declarations, not proof of a real Safari signature or process.
	encoded, e := json.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := Parse(encoded, providers); e != nil {
		t.Fatal(e)
	}
}

func TestQualificationRootPresenceCannotHideBehindCasingOrDuplicates(t *testing.T) {
	for _, raw := range []string{
		`{"Proxy_Applications":{"schema":1,"applications":[]}}`,
		`{"proxy_applications":null,"proxy_applications":{"schema":1,"applications":[]}}`,
		`{"providers":[],"providers":[]}`, `{"providers":[]} {"providers":[]}`, `null`,
	} {
		if _, e := CheckCatalogueRoot([]byte(raw)); e == nil {
			t.Fatal("ambiguous root accepted")
		}
		if _, e := MinimumBridge([]byte(raw), "0.7.0"); e == nil {
			t.Fatal("ambiguous floor selected")
		}
	}
	for _, raw := range []string{`{"proxy_applications":null}`, `{"proxy\u005fapplications":{"schema":1,"applications":[]}}`} {
		present, e := CheckCatalogueRoot([]byte(raw))
		if e != nil || !present {
			t.Fatal("canonical presence lost")
		}
		floor, e := MinimumBridge([]byte(raw), "0.5.0")
		if e != nil || floor != MinBridge {
			t.Fatal("presence downgraded")
		}
	}
	for _, h := range []string{"0x7f.0x1", "api.123", "api.0x12"} {
		if _, e := Parse([]byte(strings.Replace(fixture, "api.example.test", h, 1)), providers); e == nil {
			t.Fatal("numeric host accepted")
		}
	}
}

func TestQualificationHostCorpusMatchesTransportContract(t *testing.T) {
	raw, e := os.ReadFile("testdata/hosts.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		Host  string `json:"host"`
		Valid bool   `json:"valid"`
	}
	if e = json.Unmarshal(raw, &cases); e != nil {
		t.Fatal(e)
	}
	for _, test := range cases {
		if host(test.Host) != test.Valid {
			t.Fatalf("host grammar differs for %q", test.Host)
		}
	}
}

func TestQualificationBinarySchemaAndLegacyBundleWire(t *testing.T) {
	raw := strings.Replace(fixture, `"schema":1`, `"schema":2`, 1)
	raw = strings.Replace(raw, `"identifier":"com.example.fixture"`, `"identifier":"fixture-cli"`, 1)
	raw = strings.Replace(raw, `"bundle_version":"1.2.3","short_version":"1.2",`, `"executable":{"version":"1.2.3"},`, 1)
	parsed, e := Parse([]byte(raw), providers)
	if e != nil || parsed == nil {
		t.Fatal("explicit signed binary qualification rejected", e)
	}
	canonical, e := Canonical([]byte(raw), providers)
	if e != nil || !bytes.Equal(canonical, []byte(raw)) {
		t.Fatal("binary wire changed", e)
	}
	legacy, e := Canonical([]byte(fixture), providers)
	if e != nil || !bytes.Equal(legacy, []byte(fixture)) {
		t.Fatal("legacy bundle wire changed", e)
	}
}

func binaryFixture() string {
	raw := strings.Replace(fixture, `"schema":1`, `"schema":2`, 1)
	raw = strings.Replace(raw, `"identifier":"com.example.fixture"`, `"identifier":"fixture-cli"`, 1)
	return strings.Replace(raw, `"bundle_version":"1.2.3","short_version":"1.2",`, `"executable":{"version":"1.2.3"},`, 1)
}
func TestQualificationBinaryFormsStayClosed(t *testing.T) {
	raw := binaryFixture()
	for _, pair := range [][2]string{
		{`"schema":2`, `"schema":1`}, {`"schema":2`, `"schema":3`}, {`"kind":"native"`, `"kind":"browser"`}, {`"origin":"developer_id"`, `"origin":"app_store"`},
		{`"executable":{"version":"1.2.3"}`, `"executable":null`}, {`"executable":{"version":"1.2.3"}`, `"executable":{"image":"synthetic"}`},
		{`"version":"1.2.3"`, `"version":42`}, {`"version":"1.2.3"`, `"version":null`}, {`"version":"1.2.3"`, `"version":""`},
		{`"version":"1.2.3"`, `"version":"1.2.3","command":"synthetic"`}, {`"executable":`, `"executable":null,"executable":`},
		{`"executable":`, `"bundle_version":"","executable":`}, {`"executable":`, `"short_version":"1.2.3","executable":`},
		{`"executable":`, `"bundle_version":null,"executable":`},
	} {
		if _, e := Parse([]byte(strings.Replace(raw, pair[0], pair[1], 1)), providers); e == nil {
			t.Fatalf("accepted malformed binary %q", pair[1])
		}
	}
	c, e := Parse([]byte(raw), providers)
	if e != nil {
		t.Fatal(e)
	}
	next := c.Applications[0].Builds[0]
	next.CDHashes = []string{strings.Repeat("2", 40)}
	next.Executable = &ExecutableBuild{Version: "1.2.4-rc.1+fixture"}
	c.Applications[0].Builds = append(c.Applications[0].Builds, next)
	if c.Validate(providers) != nil {
		t.Fatal("distinct qualified labels alias")
	}
	c.Applications[0].Builds[1].Executable.Version = "1.2.3"
	if c.Validate(providers) == nil {
		t.Fatal("duplicate binary version accepted")
	}
	c, e = Parse([]byte(fixture), providers)
	if e != nil {
		t.Fatal(e)
	}
	c.Schema = 2
	binary, e := Parse([]byte(raw), providers)
	if e != nil {
		t.Fatal(e)
	}
	next = binary.Applications[0].Builds[0]
	next.CDHashes = []string{strings.Repeat("2", 40)}
	c.Applications[0].Builds = append(c.Applications[0].Builds, next)
	if c.Validate(providers) != nil {
		t.Fatal("bundle and binary namespaces alias")
	}
}
func TestQualificationBinaryMinimumEngine(t *testing.T) {
	for _, legacy := range []string{"0.5.0", "0.7.0"} {
		for _, test := range []struct{ raw, want string }{{`{"providers":[]}`, legacy}, {`{"proxy_applications":null}`, MinBridge}, {`{"proxy_applications":{"schema":1,"applications":[]}}`, MinBridge}, {`{"proxy_applications":` + binaryFixture() + `}`, BinaryMinBridge}, {`{"proxy_applications":{"schema":2,"applications":[]}}`, BinaryMinBridge}} {
			floor, e := MinimumBridge([]byte(test.raw), legacy)
			if e != nil || floor != test.want {
				t.Fatalf("incorrect binary floor %q %v", floor, e)
			}
		}
	}
	for _, raw := range []string{`{"proxy_applications":{"schema":2,"schema":1,"applications":[]}}`, `{"proxy_applications":{"Schema":2,"applications":[]}}`, `{"proxy_applications":{"schema":3,"applications":[]}}`, `{"proxy_applications":{"schema":null,"applications":[]}}`} {
		if _, e := MinimumBridge([]byte(raw), "0.7.0"); e == nil {
			t.Fatal("ambiguous binary schema floor accepted")
		}
	}
}
