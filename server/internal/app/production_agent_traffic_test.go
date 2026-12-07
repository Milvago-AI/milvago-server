package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	productionAgentNoControl = iota
	productionAgentPolicy
	productionAgentCatalogue
)

// The client sends policy and catalogue reads independently from its heartbeat.
func productionAgentControlRounds(kind int) int {
	switch kind {
	case productionAgentPolicy:
		return 6
	case productionAgentCatalogue:
		return 12
	default:
		return 0
	}
}

func productionAgentControlDue(index, kind int) bool {
	rounds := productionAgentControlRounds(kind)
	return rounds != 0 && index >= 0 && index < productionMixedMaxPhaseTicks*32 &&
		(index/8000+index%8000)%rounds == 0
}

func productionAgentControlCount(heartbeats, kind int) int {
	rounds := productionAgentControlRounds(kind)
	if rounds == 0 || heartbeats <= 0 || heartbeats > productionMixedMaxPhaseTicks*32 {
		return 0
	}
	count := heartbeats / (rounds * 8000) * 8000
	left := heartbeats % (rounds * 8000)
	for round := 0; left > 0; round++ {
		width := min(8000, left)
		first := (rounds - round%rounds) % rounds
		if width > first {
			count += 1 + (width-1-first)/rounds
		}
		left -= width
	}
	return count
}

func productionAgentControlName(kind int) string {
	switch kind {
	case productionAgentPolicy:
		return "policy"
	case productionAgentCatalogue:
		return "catalogue"
	default:
		return "invalid"
	}
}

func productionAgentResponseLimit(kind int) int64 {
	switch kind {
	case productionAgentPolicy:
		return 768 * 1024
	case productionAgentCatalogue:
		return 1400 * 1024
	default:
		return 4096
	}
}

// Pin the capability generation actually shipped by each edition's server and agent.
func productionAgentEngineFloor() string {
	if Edition == "commercial" {
		return "0.5.0"
	}
	return "0.7.0"
}

func productionAgentHealthOnlyBody(index int, due time.Time, catalogue int64) ([]byte, string, error) {
	body, id, err := productionMixedHealthHeartbeatBody(index, due, catalogue)
	if err != nil {
		return nil, "", err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, "", err
	}
	body, err = json.Marshal(map[string]json.RawMessage{"detector_health": fields["detector_health"]})
	return body, id, err
}

// Reject duplicate envelope fields just as the real client's typed decoder does.
func productionAgentEnvelope(raw []byte) (payload, signature string, ok bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return "", "", false
	}
	seen := 0
	for d.More() {
		token, err = d.Token()
		key, valid := token.(string)
		if err != nil || !valid {
			return "", "", false
		}
		var bit int
		var target *string
		switch key {
		case "payload":
			bit, target = 1, &payload
		case "signature":
			bit, target = 2, &signature
		default:
			return "", "", false
		}
		if seen&bit != 0 || d.Decode(target) != nil {
			return "", "", false
		}
		seen |= bit
	}
	token, err = d.Token()
	if err != nil || token != json.Delim('}') || seen != 3 {
		return "", "", false
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return "", "", false
	}
	return payload, signature, true
}

func productionAgentControlReply(raw []byte, kind int, public ed25519.PublicKey, minimum int64, now time.Time) (int64, bool) {
	if productionAgentControlRounds(kind) == 0 || len(public) != ed25519.PublicKeySize ||
		minimum < 0 || now.IsZero() || len(raw) == 0 || int64(len(raw)) > productionAgentResponseLimit(kind) {
		return 0, false
	}
	encoded, signature, ok := productionAgentEnvelope(raw)
	if !ok || len(signature) != 88 || (strings.ContainsAny(encoded, "\r\n") || strings.ContainsAny(signature, "\r\n")) {
		return 0, false
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(payload) == 0 {
		return 0, false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(public, payload, sig) {
		return 0, false
	}
	var header struct {
		Version     int             `json:"version"`
		Revision    int64           `json:"revision"`
		Issued      time.Time       `json:"issued_at"`
		Expires     time.Time       `json:"expires_at"`
		Config      json.RawMessage `json:"config"`
		Kind        string          `json:"kind"`
		Schema      int             `json:"schema"`
		Content     string          `json:"content"`
		ContentHash string          `json:"content_hash"`
		MinEngine   struct {
			Extension string `json:"extension"`
			Bridge    string `json:"bridge"`
		} `json:"min_engine"`
	}
	if json.Unmarshal(payload, &header) != nil || header.Revision < minimum || header.Revision < 0 ||
		header.Issued.IsZero() || header.Expires.IsZero() || header.Issued.After(now.Add(time.Minute)) ||
		!header.Expires.After(now) || !header.Expires.After(header.Issued) {
		return 0, false
	}
	if kind == productionAgentPolicy {
		var config map[string]json.RawMessage
		if header.Version != 4 || header.Expires.Sub(header.Issued) > 15*time.Minute ||
			json.Unmarshal(header.Config, &config) != nil || len(config) == 0 {
			return 0, false
		}
	} else {
		// This qualification pins the current Rust/extension capability, not a future server floor.
		if header.Kind != "detection_catalog" || header.Schema != 1 ||
			header.MinEngine.Extension != productionAgentEngineFloor() || header.MinEngine.Bridge != productionAgentEngineFloor() ||
			header.Expires.Sub(header.Issued) > 24*time.Hour || len(header.ContentHash) != 64 {
			return 0, false
		}
		content, err := base64.StdEncoding.Strict().DecodeString(header.Content)
		var object map[string]json.RawMessage
		if err != nil || len(content) == 0 || len(content) > 512*1024 || json.Unmarshal(content, &object) != nil || len(object) == 0 {
			return 0, false
		}
		digest := sha256.Sum256(content)
		if hex.EncodeToString(digest[:]) != header.ContentHash {
			return 0, false
		}
	}
	return header.Revision, true
}

func TestProductionAgentControlScheduleCoversEveryDevice(t *testing.T) {
	for _, kind := range []int{productionAgentPolicy, productionAgentCatalogue} {
		rounds := productionAgentControlRounds(kind)
		var seen [8000]int
		count := 0
		for index := range rounds * len(seen) * 2 {
			if productionAgentControlDue(index, kind) {
				seen[index%len(seen)]++
				count++
			}
			if index%997 == 0 && productionAgentControlCount(index+1, kind) != count {
				t.Fatal("control schedule disagrees with independently counted offered work")
			}
		}
		for _, n := range seen {
			if n != 2 {
				t.Fatal("control schedule starved or duplicated a device")
			}
		}
		if productionAgentControlCount(rounds*len(seen)*2, kind) != 16000 {
			t.Fatal("full control rotations have wrong cardinality")
		}
	}
	if productionAgentControlCount(69120000, productionAgentPolicy) != 11520000 ||
		productionAgentControlCount(69120000, productionAgentCatalogue) != 5760000 {
		t.Fatal("twelve-hour client control rates differ from source cooldowns")
	}
	for _, kind := range []int{-1, 0, 3, 1000000} {
		if productionAgentControlDue(0, kind) || productionAgentControlCount(96000, kind) != 0 {
			t.Fatal("unknown control kind was admitted")
		}
	}
	for _, index := range []int{-1, productionMixedMaxPhaseTicks * 32} {
		if productionAgentControlDue(index, productionAgentPolicy) {
			t.Fatal("unbounded control index admitted")
		}
	}
}

func TestProductionAgentHealthBodyIsAnIndependentRequest(t *testing.T) {
	due := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	raw, id, err := productionAgentHealthOnlyBody(0, due, 1)
	var body map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &body) != nil || len(body) != 1 || body["detector_health"] == nil {
		t.Fatal("health-only request altered or included the ordinary heartbeat")
	}
	var batches []DetectorBatch
	if json.Unmarshal(body["detector_health"], &batches) != nil || len(batches) != 1 || batches[0].ID != id {
		t.Fatal("health-only request lost its replay identity")
	}
	again, againID, err := productionAgentHealthOnlyBody(0, due, 1)
	if err != nil || againID != id || !bytes.Equal(raw, again) {
		t.Fatal("health request changed during retry")
	}
}

func TestProductionAgentControlReplyChecksEnvelopeAndAuthority(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	public := private.Public().(ed25519.PublicKey)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	encode := func(value any) []byte {
		payload, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(map[string]string{"payload": base64.StdEncoding.EncodeToString(payload), "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(private, payload))})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	policy := map[string]any{"version": 4, "revision": int64(7), "issued_at": now, "expires_at": now.Add(time.Minute), "config": map[string]any{"collection": map[string]bool{"enabled": true}}}
	raw := encode(policy)
	if revision, ok := productionAgentControlReply(raw, productionAgentPolicy, public, 7, now); !ok || revision != 7 {
		t.Fatal("current signed policy was rejected")
	}
	for _, value := range []struct {
		key   string
		value any
	}{
		{"version", 3}, {"revision", 6}, {"expires_at", now}, {"issued_at", now.Add(2 * time.Minute)},
		{"config", nil}, {"config", []any{}}, {"expires_at", now.Add(16 * time.Minute)},
	} {
		candidate := make(map[string]any, len(policy))
		for k, v := range policy {
			candidate[k] = v
		}
		candidate[value.key] = value.value
		if _, ok := productionAgentControlReply(encode(candidate), productionAgentPolicy, public, 7, now); ok {
			t.Fatal("invalid signed policy accepted", value.key)
		}
	}
	content := []byte(`{"platforms":[]}`)
	digest := sha256.Sum256(content)
	catalogue := map[string]any{"kind": "detection_catalog", "schema": 1, "revision": int64(7), "issued_at": now, "expires_at": now.Add(time.Hour), "min_engine": map[string]string{"extension": productionAgentEngineFloor(), "bridge": productionAgentEngineFloor()}, "content": base64.StdEncoding.EncodeToString(content), "content_hash": hex.EncodeToString(digest[:])}
	if _, ok := productionAgentControlReply(encode(catalogue), productionAgentCatalogue, public, 7, now); !ok {
		t.Fatal("valid catalogue rejected")
	}
	catalogue["min_engine"] = map[string]string{"extension": "0.8.0", "bridge": "0.8.0"}
	if _, ok := productionAgentControlReply(encode(catalogue), productionAgentCatalogue, public, 7, now); ok {
		t.Fatal("incompatible catalogue engine generation accepted")
	}
	catalogue["min_engine"] = map[string]string{"extension": productionAgentEngineFloor(), "bridge": productionAgentEngineFloor()}
	catalogue["content_hash"] = "wrong"
	if _, ok := productionAgentControlReply(encode(catalogue), productionAgentCatalogue, public, 7, now); ok {
		t.Fatal("catalogue content substitution accepted")
	}
	for _, candidate := range [][]byte{nil, []byte(`[]`), []byte(`{}`), []byte(`{"payload":"x","signature":[]}`), append(append([]byte{}, raw...), raw...), bytes.Repeat([]byte{'x'}, 768*1024+1)} {
		if _, ok := productionAgentControlReply(candidate, productionAgentPolicy, public, 0, now); ok {
			t.Fatal("invalid control envelope accepted")
		}
	}
	if _, ok := productionAgentControlReply(raw, productionAgentPolicy, other, 0, now); ok {
		t.Fatal("foreign organization signature accepted")
	}
	if _, ok := productionAgentControlReply(raw, 3, public, 0, now); ok {
		t.Fatal("unknown control accepted")
	}
	var fields map[string]string
	if json.Unmarshal(raw, &fields) != nil {
		t.Fatal("invalid fixture envelope")
	}
	duplicate, _ := json.Marshal(fields["payload"])
	sig, _ := json.Marshal(fields["signature"])
	bad := []byte(`{"payload":` + string(duplicate) + `,"payload":` + string(duplicate) + `,"signature":` + string(sig) + `}`)
	if _, ok := productionAgentControlReply(bad, productionAgentPolicy, public, 0, now); ok {
		t.Fatal("duplicate envelope fields accepted")
	}
}

// Fail on every actual request class, without treating a scheduling delay as a protocol error.
func (r productionMixedReport) failedProtocolObservation() bool {
	if r.Invalid != 0 || len(r.Errors) != 0 {
		return true
	}
	for _, group := range []map[string]productionMixedSummary{r.Classes, r.Health, r.Controls} {
		for _, summary := range group {
			if summary.Failures != 0 {
				return true
			}
		}
	}
	return false
}

func TestProductionAgentMetricsSeparateActualHTTPRequests(t *testing.T) {
	var m productionMixedMetrics
	for _, item := range []productionMixedResult{
		{status: 200}, {status: 200, business: true}, {status: 200, health: true, healthOnly: true},
		{status: 200, control: productionAgentPolicy}, {status: 200, control: productionAgentCatalogue},
	} {
		m.add(item)
	}
	r := m.snapshot()
	if !r.SeparateHealth || r.Classes["phase0_heartbeat"].Count != 1 || r.Classes["phase0_business"].Count != 1 ||
		r.Health["phase0_health"].Count != 1 || r.Controls["phase0_policy"].Count != 1 || r.Controls["phase0_catalogue"].Count != 1 || r.failedProtocolObservation() {
		t.Fatal("independent request counters were combined or lost")
	}
	for _, item := range []productionMixedResult{
		{healthOnly: true}, {control: 3}, {control: productionAgentPolicy, business: true}, {control: productionAgentCatalogue, health: true},
	} {
		m.add(item)
	}
	if m.snapshot().Invalid != 4 || !m.snapshot().failedProtocolObservation() {
		t.Fatal("invalid request class accepted")
	}
	for _, item := range []productionMixedResult{
		{status: 503, health: true, healthOnly: true}, {status: 200, control: productionAgentPolicy, code: "invalid_acknowledgement"},
		{status: 503, control: productionAgentCatalogue, code: "SYNTHETIC_PRIVATE_FAILURE"},
	} {
		var failed productionMixedMetrics
		failed.add(item)
		r := failed.snapshot()
		if !r.failedProtocolObservation() {
			t.Fatal("new request failure was omitted from fail-fast observation")
		}
		for label := range r.Errors {
			if strings.Contains(label, "PRIVATE") {
				t.Fatal("untrusted response label retained")
			}
		}
	}
}

func TestProductionAgentControlHTTPUsesCurrentSignedProtocol(t *testing.T) {
	f, credentials, _ := newProductionFleetFixture(t)
	if err := f.a.OpenServingPools(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	server := httptest.NewServer(f.a.Handler())
	defer server.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	public := f.a.policyKey(f.org).Public().(ed25519.PublicKey)
	for index, kind := range []int{productionAgentPolicy, productionAgentCatalogue} {
		path := "/v4/policy"
		if kind == productionAgentCatalogue {
			path = "/v3/detection-catalog"
		}
		request, err := http.NewRequestWithContext(t.Context(), "GET", server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+credentials[index])
		if kind == productionAgentPolicy {
			request.Header.Set("X-Milvago-Native-Services", "1")
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("owned control request failed", kind)
		}
		raw, readErr := io.ReadAll(io.LimitReader(response.Body, productionAgentResponseLimit(kind)+1))
		response.Body.Close()
		if readErr != nil || response.StatusCode != 200 {
			t.Fatal("control status failed", kind, response.StatusCode)
		}
		if _, ok := productionAgentControlReply(raw, kind, public, 0, time.Now()); !ok {
			t.Fatal("real control handler violated the pinned client protocol", kind)
		}
	}
}
