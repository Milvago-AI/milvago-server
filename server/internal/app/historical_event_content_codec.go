package app

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

// A retained event holds one body, at most 32 KiB before JSON escaping.
// The ciphertext reader must enforce its separate bound before decryption.
const historicalContentPlainLimit = 6*32768 + 128

type historicalEventContent struct {
	Prompt   *string `json:"prompt"`
	Response *string `json:"response"`
}

// Only the ingestion format is accepted. In particular, duplicate members,
// case-folded names and object/array values must not acquire another meaning
// when the result is rendered by a different JSON implementation.
func decodeHistoricalEventContent(plain []byte, kind string) (historicalEventContent, error) {
	var content historicalEventContent
	if len(plain) < 2 || len(plain) > historicalContentPlainLimit || !utf8.Valid(plain) || (kind != "prompt" && kind != "response") {
		return content, errHistoricalArtifactEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(plain))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return content, errHistoricalArtifactEvidence
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err = decoder.Token()
		if err != nil {
			return historicalEventContent{}, errHistoricalArtifactEvidence
		}
		name, ok := token.(string)
		if !ok || seen[name] || (name != "prompt" && name != "response") {
			return historicalEventContent{}, errHistoricalArtifactEvidence
		}
		seen[name] = true
		var value *string
		if decoder.Decode(&value) != nil || (value != nil && (len(*value) > 32768 || !utf8.ValidString(*value))) {
			return historicalEventContent{}, errHistoricalArtifactEvidence
		}
		if name == "prompt" {
			content.Prompt = value
		} else {
			content.Response = value
		}
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') || len(seen) != 2 {
		return historicalEventContent{}, errHistoricalArtifactEvidence
	}
	if _, err = decoder.Token(); err != io.EOF {
		return historicalEventContent{}, errHistoricalArtifactEvidence
	}
	if (kind == "prompt" && (content.Prompt == nil || content.Response != nil)) ||
		(kind == "response" && (content.Response == nil || content.Prompt != nil)) {
		return historicalEventContent{}, errHistoricalArtifactEvidence
	}
	return content, nil
}
