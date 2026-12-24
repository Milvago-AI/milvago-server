package proxyqualification

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

// Root content is also strict: imports preserve the original signed bytes, so
// Go's field-name folding or last-duplicate-wins behavior cannot be normalized
// away after decoding. Return presence without interpreting it as a valid scope.
func CheckCatalogueRoot(raw []byte) (bool, error) {
	if len(raw) > 512*1024 || !utf8.Valid(raw) {
		return false, invalid()
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, e := decoder.Token()
	if e != nil || start != json.Delim('{') {
		return false, invalid()
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, e := decoder.Token()
		if e != nil {
			return false, invalid()
		}
		key, ok := token.(string)
		if !ok || !insert(seen, key) {
			return false, invalid()
		}
		switch key {
		case "providers", "native_tools", "heuristics", "known_platforms", "proxy_applications":
		default:
			return false, invalid()
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false, invalid()
		}
	}
	end, e := decoder.Token()
	if e != nil || end != json.Delim('}') {
		return false, invalid()
	}
	if _, e = decoder.Token(); e != io.EOF {
		return false, invalid()
	}
	return seen["proxy_applications"], nil
}

// Go's decoder otherwise accepts duplicate keys and case-insensitive field
// names. Match the strict serde wire contract before decoding typed data.
func closedJSON(raw []byte) error {
	if len(raw) > 512*1024 || !utf8.Valid(raw) {
		return invalid()
	}
	allowed := map[string]bool{}
	for _, key := range []string{"schema", "applications", "id", "kind", "tool", "platform", "signing", "origin", "team_id", "identifier", "builds", "bundle_version", "short_version", "executable", "cdhashes", "systems", "version", "build", "architecture", "routes", "provider", "codec", "codec_revision", "hosts"} {
		allowed[key] = true
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := 0
	var walk func(int) error
	walk = func(depth int) error {
		nodes++
		if depth > 16 || nodes > 131072 {
			return invalid()
		}
		token, e := decoder.Token()
		if e != nil {
			return invalid()
		}
		delimiter, container := token.(json.Delim)
		if !container {
			// Optional qualification fields are omitted, never explicit null.
			if token == nil {
				return invalid()
			}
			return nil
		}
		switch delimiter {
		case '{':
			keys := map[string]bool{}
			for decoder.More() {
				key, e := decoder.Token()
				if e != nil {
					return invalid()
				}
				name, ok := key.(string)
				if !ok || !allowed[name] || !insert(keys, name) {
					return invalid()
				}
				if e := walk(depth + 1); e != nil {
					return e
				}
			}
			end, e := decoder.Token()
			if e != nil || end != json.Delim('}') {
				return invalid()
			}
		case '[':
			for decoder.More() {
				if e := walk(depth + 1); e != nil {
					return e
				}
			}
			end, e := decoder.Token()
			if e != nil || end != json.Delim(']') {
				return invalid()
			}
		default:
			return invalid()
		}
		return nil
	}
	if e := walk(0); e != nil {
		return e
	}
	if _, e := decoder.Token(); e != io.EOF {
		return invalid()
	}
	return nil
}

// Absent is permitted; explicit null is not. Returned objects are newly owned,
// with no mutable slices shared with the published raw catalogue or its cache.
func Parse(raw []byte, providers map[string]bool) (*Catalogue, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if e := closedJSON(raw); e != nil {
		return nil, e
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var catalogue Catalogue
	if e := decoder.Decode(&catalogue); e != nil {
		return nil, invalid()
	}
	if e := catalogue.Validate(providers); e != nil {
		return nil, e
	}
	return &catalogue, nil
}

func Canonical(raw []byte, providers map[string]bool) (json.RawMessage, error) {
	catalogue, e := Parse(raw, providers)
	if e != nil || catalogue == nil {
		return nil, e
	}
	return json.Marshal(catalogue)
}
