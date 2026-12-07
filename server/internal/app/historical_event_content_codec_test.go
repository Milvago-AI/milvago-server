package app

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestHistoricalEventContentCodecRetainsExactBoundedText(t *testing.T) {
	for _, kind := range []string{"prompt", "response"} {
		for _, text := range []string{"", "<script>alert('fixture')</script> & text", strings.Repeat("\x00", 32768), strings.Repeat("é", 16384)} {
			value := historicalEventContent{}
			if kind == "prompt" {
				value.Prompt = &text
			} else {
				value.Response = &text
			}
			wire, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := decodeHistoricalEventContent(wire, kind)
			if err != nil {
				t.Fatal(kind, len(wire), err)
			}
			actual := decoded.Prompt
			if kind == "response" {
				actual = decoded.Response
			}
			if actual == nil || *actual != text {
				t.Fatal("retained text was truncated or rewritten")
			}
			encoded, err := json.Marshal(decoded)
			if err != nil || string(encoded) != string(wire) {
				t.Fatal("canonical result changed")
			}
		}
	}
}

func TestHistoricalEventContentCodecRejectsAmbiguousOrOversizedBodies(t *testing.T) {
	cases := [][]byte{
		[]byte(`null`), []byte(`[]`), []byte(`{}`),
		[]byte(`{"prompt":"text"}`), []byte(`{"Prompt":"text","response":null}`),
		[]byte(`{"prompt":"text","prompt":"other","response":null}`),
		[]byte(`{"prompt":"text","response":null,"extra":"value"}`),
		[]byte(`{"prompt":{"image":"data:image/png;base64,fixture"},"response":null}`),
		[]byte(`{"prompt":["text"],"response":null}`), []byte(`{"prompt":3,"response":null}`),
		[]byte(`{"prompt":null,"response":null}`), []byte(`{"prompt":"text","response":"other"}`),
		[]byte(`{"prompt":"text","response":null} {}`),
		[]byte(`{"prompt":"text","response":null} garbage`),
		[]byte(`{"prompt":"` + strings.Repeat("x", 32769) + `","response":null}`),
		[]byte(`{"prompt":"` + strings.Repeat("é", 16385) + `","response":null}`),
		[]byte(strings.Repeat(" ", historicalContentPlainLimit+1)),
		append([]byte(`{"prompt":"`), append([]byte{0xff}, []byte(`","response":null}`)...)...),
	}
	for index, wire := range cases {
		if _, err := decodeHistoricalEventContent(wire, "prompt"); err == nil {
			t.Fatal("invalid retained body accepted", index)
		}
	}
	for _, kind := range []string{"navigation", "unknown", ""} {
		if _, err := decodeHistoricalEventContent([]byte(`{"prompt":"text","response":null}`), kind); err == nil {
			t.Fatal("body accepted for another event kind", kind)
		}
	}
	if _, err := decodeHistoricalEventContent([]byte(`{"prompt":null,"response":"text"}`), "prompt"); err == nil {
		t.Fatal("response was reinterpreted as a prompt")
	}
}
