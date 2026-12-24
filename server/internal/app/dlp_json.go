package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

type dlpJSONReader struct {
	decoder            *json.Decoder
	maxDepth, maxNodes int
	nodes              int
}

// Policy fingerprints reject ambiguous JSON before canonicalization.
func decodeDLPJSONLimits(raw []byte, maxDepth, maxNodes int) (any, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("Invalid JSON encoding")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	reader := dlpJSONReader{decoder: decoder, maxDepth: maxDepth, maxNodes: maxNodes}
	value, err := reader.value(0)
	if err != nil {
		return nil, err
	}
	if _, err = decoder.Token(); err != io.EOF {
		return nil, errors.New("Trailing JSON data")
	}
	return value, nil
}

func (r *dlpJSONReader) value(depth int) (any, error) {
	r.nodes++
	if depth > r.maxDepth || r.nodes > r.maxNodes {
		return nil, errors.New("DLP JSON complexity exceeds its limit")
	}
	token, err := r.decoder.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		return r.object(depth)
	case json.Delim('['):
		return r.array(depth)
	}
	switch token.(type) {
	case nil, string, json.Number, bool:
		return token, nil
	}
	return nil, errors.New("Invalid JSON value")
}

func (r *dlpJSONReader) object(depth int) (any, error) {
	object := map[string]any{}
	for r.decoder.More() {
		keyToken, err := r.decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, errors.New("Invalid JSON key")
		}
		if _, exists := object[key]; exists {
			return nil, errors.New("Duplicate JSON key")
		}
		value, err := r.value(depth + 1)
		if err != nil {
			return nil, err
		}
		object[key] = value
	}
	if end, err := r.decoder.Token(); err != nil || end != json.Delim('}') {
		return nil, errors.New("Invalid JSON object")
	}
	return object, nil
}

func (r *dlpJSONReader) array(depth int) (any, error) {
	array := []any{}
	for r.decoder.More() {
		value, err := r.value(depth + 1)
		if err != nil {
			return nil, err
		}
		array = append(array, value)
	}
	if end, err := r.decoder.Token(); err != nil || end != json.Delim(']') {
		return nil, errors.New("Invalid JSON array")
	}
	return array, nil
}
