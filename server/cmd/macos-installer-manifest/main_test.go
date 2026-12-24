package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"milvago/server/internal/macosrelease"
	"milvago/server/internal/updaterelease"
)

func TestDetachedManifest(t *testing.T) {
	pkg := []byte("xar!fixture")
	digest := sha256.Sum256(pkg)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	clock := func() time.Time { return now }
	args := []string{"-edition", "community", "-version", "0.8.21", "-sha256", hex.EncodeToString(digest[:]), "-expires", now.Add(time.Hour).Format(time.RFC3339)}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(append([]string{"prepare"}, args...), bytes.NewReader(pkg), &out, clock); err != nil {
		t.Fatal(err)
	}
	message := bytes.Clone(out.Bytes())
	domain := []byte("milvago.macos-installer-source.v1\x00")
	if !bytes.HasPrefix(message, domain) {
		t.Fatal("incorrect signing domain")
	}
	payload := message[len(domain):]
	var doc macosrelease.Document
	if json.Unmarshal(payload, &doc) != nil || doc.Artifact != "milvago-community-0.8.21-macos.pkg" || doc.Size != int64(len(pkg)) || !doc.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatal("unexpected document")
	}
	signature := ed25519.Sign(priv, message)
	seal := append([]string{"seal"}, args...)
	seal = append(seal, "-public-key", base64.StdEncoding.EncodeToString(pub), "-signature", base64.StdEncoding.EncodeToString(signature))
	out.Reset()
	if err := run(seal, bytes.NewReader(pkg), &out, clock); err != nil {
		t.Fatal(err)
	}
	var envelope map[string][]byte
	if json.Unmarshal(out.Bytes(), &envelope) != nil || len(envelope) != 2 || !bytes.Equal(envelope["payload"], payload) || !bytes.Equal(envelope["signature"], signature) {
		t.Fatal("signature or payload changed during sealing")
	}

	for _, test := range []struct{ name, flag, value string }{
		{"another edition", "-edition", "commercial"}, {"another version", "-version", "0.8.22"},
		{"noncanonical version", "-version", "00.8.21"}, {"oversized version component", "-version", "65536.8.21"},
		{"incorrect receipt hash", "-sha256", strings.Repeat("f", 64)}, {"expired release", "-expires", now.Format(time.RFC3339)},
		{"wrong signature domain", "-signature", base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))},
		{"truncated key", "-public-key", "AA=="}, {"invalid key encoding", "-public-key", "!"},
	} {
		t.Run(test.name, func(t *testing.T) {
			copyArgs := append([]string(nil), seal...)
			for i := range copyArgs {
				if copyArgs[i] == test.flag {
					copyArgs[i+1] = test.value
				}
			}
			var output bytes.Buffer
			if run(copyArgs, bytes.NewReader(pkg), &output, clock) == nil || output.Len() != 0 {
				t.Fatal("unverified input emitted a manifest")
			}
		})
	}

	for _, malicious := range [][]byte{nil, []byte("PK\x03\x04"), []byte("xar!different")} {
		out.Reset()
		if run(seal, bytes.NewReader(malicious), &out, clock) == nil || out.Len() != 0 {
			t.Fatal("incorrect package accepted")
		}
	}
}

func TestDetachedUpdateCampaign(t *testing.T) {
	pkg := []byte("xar!campaign fixture")
	digest := sha256.Sum256(pkg)
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	args := []string{"prepare", "-edition", "community", "-version", "9.8.7", "-expires", now.Add(time.Hour).Format(time.RFC3339), "-sha256", hex.EncodeToString(digest[:])}
	var source, campaign, sealed bytes.Buffer
	if err := run(args, bytes.NewReader(pkg), &source, clock); err != nil {
		t.Fatal(err)
	}
	args = append(args, "-update-campaign")
	if err := run(args, bytes.NewReader(pkg), &campaign, clock); err != nil {
		t.Fatal(err)
	}
	var parsed updaterelease.Manifest
	if json.Unmarshal(campaign.Bytes(), &parsed) != nil || parsed.Platform != "macos" || parsed.Format != "pkg" || parsed.Protocol != 2 || parsed.RollbackFrom == nil || parsed.SHA256 != hex.EncodeToString(digest[:]) || parsed.Size != int64(len(pkg)) || parsed.Artifact != "/v2/update/artifact/"+parsed.SHA256 {
		t.Fatal("incorrect campaign")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	args[0] = "seal"
	args = append(args, "-public-key", base64.StdEncoding.EncodeToString(pub), "-signature", base64.StdEncoding.EncodeToString(ed25519.Sign(key, source.Bytes())))
	if run(args, bytes.NewReader(pkg), &sealed, clock) == nil || sealed.Len() != 0 {
		t.Fatal("installer signature authorized automatic update")
	}
	args[len(args)-1] = base64.StdEncoding.EncodeToString(ed25519.Sign(key, campaign.Bytes()))
	if err := run(args, bytes.NewReader(pkg), &sealed, clock); err != nil {
		t.Fatal(err)
	}
	var env map[string][]byte
	if json.Unmarshal(sealed.Bytes(), &env) != nil || !bytes.Equal(campaign.Bytes(), env["payload"]) || !ed25519.Verify(pub, env["payload"], env["signature"]) {
		t.Fatal("incorrect sealed campaign")
	}
}
