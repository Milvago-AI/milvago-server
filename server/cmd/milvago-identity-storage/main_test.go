package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestObservationRequestDoesNotAcceptAnExpectedBinding(t *testing.T) {
	var complete map[string]any
	if err := json.Unmarshal([]byte(request), &complete); err != nil {
		t.Fatal(err)
	}
	input := map[string]any{"version": complete["version"], "source_url": complete["source_url"], "target_url": complete["target_url"]}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = readOperationRequest(bytes.NewReader(data), true); err != nil {
		t.Fatal("valid observation rejected")
	}
	for _, invalid := range []string{request, string(data) + `{}`, strings.Replace(string(data), `"version":1`, `"version":1,"version":1`, 1)} {
		if _, err = readOperationRequest(strings.NewReader(invalid), true); err == nil {
			t.Fatal("observation accepted an ambiguous binding")
		}
	}
}

const request = `{"version":1,"instance":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","source_system_id":"123","target_system_id":"456","target_database_oid":42,"source_url":"postgres://admin:source@127.0.0.1:5432/postgres?sslmode=disable","target_url":"postgres://admin:target@127.0.0.1:5433/milvago_identity?sslmode=disable"}`

func TestPrivateRequestIsStrictAndBoundsResources(t *testing.T) {
	config, err := readRequest(strings.NewReader(request))
	if err != nil || config.TargetDatabaseOID != 42 || config.ToolsDirectory != "/usr/local/libexec/milvago-identity" || config.ScratchDirectory != "/scratch" {
		t.Fatal("valid private request rejected")
	}
	for _, body := range []string{
		request + `{}`, request + `null`, `[]`, `null`, `"image/png"`,
		strings.Repeat(" ", requestLimit+1),
		strings.Replace(request, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(request, `"version":1`, `"version":2`, 1),
		strings.Replace(request, `"target_database_oid":42`, `"target_database_oid":4294967296`, 1),
		strings.Replace(request, `"target_database_oid":42`, `"target_database_oid":"42"`, 1),
		strings.Replace(request, `"version":1`, `"tools_directory":"/tmp/other","version":1`, 1),
		strings.Replace(request, `"source_system_id":"123",`, ``, 1),
		string([]byte{0xff}),
	} {
		if _, err := readRequest(strings.NewReader(body)); err == nil {
			t.Fatal("ambiguous or oversized private request accepted")
		}
	}
}

func TestUnknownCommandAndInvalidRequestEmitNoSuccess(t *testing.T) {
	for _, command := range [][]string{nil, {"restore"}, {"prepare", "--source-url=private"}, {"check"}} {
		var output bytes.Buffer
		if err := run(context.Background(), command, strings.NewReader(`{}`), &output); err == nil || output.Len() != 0 {
			t.Fatal("invalid invocation was accepted or emitted a success")
		}
	}
}
