package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func TestDetectionProxyRootDecodingRejectsAmbiguousSignedImportBytes(t *testing.T) {
	if _, e := decodeDetection(detectionFactory); e != nil {
		t.Fatal(e)
	}
	var value map[string]json.RawMessage
	if e := json.Unmarshal(detectionFactory, &value); e != nil {
		t.Fatal(e)
	}
	qualification := json.RawMessage(`{"schema":1,"applications":[]}`)
	value["proxy_applications"] = qualification
	valid, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = decodeDetection(valid); e != nil {
		t.Fatal(e)
	}
	delete(value, "proxy_applications")
	value["Proxy_Applications"] = qualification
	wrong, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = decodeDetection(wrong); e == nil {
		t.Fatal("case-folded root accepted")
	}
	duplicate := append([]byte(`{"proxy_applications":{"schema":1,"applications":[]},`), valid[1:]...)
	if _, e = decodeDetection(duplicate); e == nil {
		t.Fatal("duplicate root accepted")
	}
}
func TestDetectionProxyRawCloneAndLegacyOmission(t *testing.T) {
	legacy, e := json.Marshal(DetectionContent{})
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(legacy, []byte("proxy_applications")) {
		t.Fatal("legacy gained optional field")
	}
	original := DetectionContent{ProxyApplications: json.RawMessage(`{"schema":1,"applications":[]}`)}
	copy := cloneDetection(original)
	copy.ProxyApplications[0] = ' '
	if original.ProxyApplications[0] != '{' {
		t.Fatal("raw qualification aliases mutable cache")
	}
}

// Exercise the same signed import decoder used by publisherRequest/importPublisher.
// A valid signature cannot make an ambiguous or unsupported document acceptable.
func TestDetectionProxySignedPublisherQualification(t *testing.T) {
	now := time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{44}, ed25519.SeedSize))
	sign := func(content []byte, extension, bridge string) []byte {
		sum := sha256.Sum256(content)
		payload, err := json.Marshal(map[string]any{
			"kind": "detection_catalog", "schema": 1, "revision": 19,
			"issued_at": now, "expires_at": now.Add(time.Hour),
			"min_engine":   map[string]string{"extension": extension, "bridge": bridge},
			"content_hash": hex.EncodeToString(sum[:]), "content": base64.StdEncoding.EncodeToString(content),
		})
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := json.Marshal(publisherEnvelope{base64.StdEncoding.EncodeToString(payload), base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload))})
		if err != nil {
			t.Fatal(err)
		}
		return envelope
	}
	with := func(name, value string) []byte {
		return append(append([]byte(`{"`+name+`":`+value+`,`), detectionFactory[1:]...), '\n')
	}
	qualified := with("proxy_applications", `{"schema":1,"applications":[]}`)
	binary := with("proxy_applications", `{"schema":2,"applications":[{"id":"fixture-app","kind":"native","tool":"fixture-app","platform":"macos","signing":{"origin":"developer_id","team_id":"AAAAAAAAAA","identifier":"fixture-cli"},"builds":[{"executable":{"version":"1.2.3"},"cdhashes":["1111111111111111111111111111111111111111"],"systems":[{"version":"26.1","build":"25B77","architecture":"arm64"}]}],"routes":[{"provider":"chatgpt","codec":"fixture-json-v1","codec_revision":1,"hosts":["api.example.test"]}]}]}`)

	for _, c := range []struct {
		name              string
		content           []byte
		extension, bridge string
		accepted          bool
	}{
		{"legacy", detectionFactory, "0.5.0", "0.5.0", true},
		{"qualified", qualified, detectionEngineVersion, "0.8.0", true},
		{"qualified_binary", binary, detectionEngineVersion, "0.9.0", true},
		{"understated_binary", binary, detectionEngineVersion, "0.8.0", false},
		{"future_binary", binary, detectionEngineVersion, "0.9.1", false},
		{"schema2_bundle", with("proxy_applications", `{"schema":2,"applications":[]}`), detectionEngineVersion, "0.9.0", true},
		{"schema2_understated", with("proxy_applications", `{"schema":2,"applications":[]}`), detectionEngineVersion, "0.8.0", false},

		{"understated_bridge", qualified, detectionEngineVersion, "0.7.0", false},
		{"understated_both", qualified, "0.5.0", "0.5.0", false},
		{"future_bridge", qualified, detectionEngineVersion, "0.9.1", false},
		{"future_extension", qualified, "9.9.9", "0.8.0", false},
		{"null", with("proxy_applications", `null`), detectionEngineVersion, "0.8.0", false},
		{"folded", with("Proxy_Applications", `{"schema":1,"applications":[]}`), detectionEngineVersion, "0.8.0", false},
		{"duplicate", append([]byte(`{"proxy_applications":{"schema":1,"applications":[]},`), qualified[1:]...), detectionEngineVersion, "0.8.0", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			envelope := sign(c.content, c.extension, c.bridge)
			_, content, err := decodePublisherEnvelope(envelope, key.Public().(ed25519.PublicKey), 19, "", now)
			if (err == nil) != c.accepted {
				t.Fatalf("acceptance = %v, want %v: %v", err == nil, c.accepted, err)
			}
			if c.accepted && !bytes.Equal(content, c.content) {
				t.Fatal("signed bytes changed during import")
			}
		})
	}
}
