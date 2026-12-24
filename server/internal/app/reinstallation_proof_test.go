package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Exercise the actual Rust verifier while leaving both TLS and the
// application handler intact. Failed deployment credentials do not count.
type repairProofCases struct {
	mu       sync.Mutex
	seen     int
	previous []byte
}

func (c *repairProofCases) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seen
}

func (c *repairProofCases) serve(t *testing.T, w http.ResponseWriter, r *http.Request, handler http.Handler) {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		w.WriteHeader(rec.Code)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	raw := rec.Body.Bytes()
	var response struct {
		Envelope json.RawMessage `json:"envelope"`
		Proof    [3][]byte       `json:"proof"`
	}
	if json.Unmarshal(raw, &response) != nil || len(response.Envelope) == 0 || len(response.Proof[1]) == 0 || len(response.Proof[2]) == 0 {
		t.Error("missing confirmation proof")
		w.WriteHeader(500)
		return
	}
	step := c.seen % 6
	c.seen++
	switch step {
	case 0:
		c.previous = bytes.Clone(raw)
		raw = response.Envelope
	case 1:
		raw = []byte(`{"envelope":` + string(response.Envelope) + `}`)
	case 2, 3:
		response.Proof[step-1][0] ^= 1
		var err error
		raw, err = json.Marshal(response)
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
	case 4:
		raw = c.previous
		c.previous = nil
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}
