package app

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestDataReadDeadlinePolicy(t *testing.T) {
	for _, test := range []struct {
		method, path string
		budget       time.Duration
	}{
		{"GET", "/api/overview", 15 * time.Second},
		{"HEAD", "/api/devices", 15 * time.Second},
		{"POST", mcpPath, 15 * time.Second},
		{"POST", "/api/dlp/compile", 15 * time.Second},
		{"POST", "/api/dlp/evaluate", 15 * time.Second},
		{"POST", "/api/discovery/catalog/evaluate", 15 * time.Second},
		{"POST", "/api/ai-governance/systems/validate", 15 * time.Second},
		{"GET", "/api/shadow/export", 90 * time.Second},
		{"GET", "/api/installer/linux", 90 * time.Second},
		{"PUT", "/api/settings", 0},
		{"POST", "/api/discovery/runs", 0},
		{"POST", "/api/discovery/catalog/publish", 0},
		{"GET", "/auth/callback", 0},
		{"GET", "/assets/index.js", 0},
	} {
		t.Run(test.method+test.path, func(t *testing.T) {
			r := httptest.NewRequest(test.method, test.path, nil)
			start := time.Now()
			scoped, cancel := dataReadRequest(r)
			defer cancel()
			deadline, bounded := scoped.Context().Deadline()
			if test.budget == 0 {
				if bounded {
					t.Fatal("unexpected deadline on a mutation, auth or static request")
				}
				return
			}
			if !bounded || deadline.Before(start.Add(test.budget-time.Second)) || deadline.After(time.Now().Add(test.budget)) {
				t.Fatalf("invalid read deadline: %v", deadline)
			}
			cancel()
			if !errors.Is(scoped.Context().Err(), context.Canceled) {
				t.Fatal("read scope not released")
			}
		})
	}
}

func TestDataReadPreservesEarlierCancellationAndErrorBoundaries(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	r := httptest.NewRequest("GET", "/api/devices", nil).WithContext(parent)
	scoped, done := dataReadRequest(r)
	defer done()
	want, _ := parent.Deadline()
	actual, _ := scoped.Context().Deadline()
	if !want.Equal(actual) {
		t.Fatal("read enlarged caller deadline")
	}
	for _, err := range []error{context.DeadlineExceeded, &pgconn.PgError{Code: "57014"}} {
		var api apiError
		if !errors.As(dataReadFailure(r, err), &api) || api.status != 504 || api.code != "read_timeout" {
			t.Fatal("read timeout not actionable")
		}
	}
	permission := forbidden()
	if dataReadFailure(r, permission) != permission {
		t.Fatal("permission refusal changed")
	}
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if dataReadFailure(r.WithContext(expired), permission) != permission {
		t.Fatal("expired read masked an explicit access refusal")
	}
	if dataReadFailure(r.WithContext(expired), nil) != nil {
		t.Fatal("successful handler turned into a failure")
	}
	mutation := httptest.NewRequest("PUT", "/api/settings", nil)
	if dataReadFailure(mutation, context.DeadlineExceeded) != context.DeadlineExceeded {
		t.Fatal("mutation outcome presented as a read failure")
	}
	capacity := &pgconn.PgError{Code: "53400", Message: "synthetic-private-query-details"}
	var refusal apiError
	if !errors.As(dataReadFailure(r, capacity), &refusal) || refusal.status != 503 || refusal.code != "read_capacity" {
		t.Fatal("bounded query resource failure was not actionable")
	}
	if dataReadFailure(mutation, capacity) != capacity {
		t.Fatal("resource mapping hid a mutation failure")
	}
	ordinary := &pgconn.PgError{Code: "42601"}
	if dataReadFailure(r, ordinary) != ordinary {
		t.Fatal("resource mapping hid a SQL defect")
	}
}

func TestDataReadGlobalBacklogAndCoverageRefusalsAreTypedAndRetryable(t *testing.T) {
	read := httptest.NewRequest("GET", "/api/shadow/conversations", nil)
	mutation := httptest.NewRequest("POST", "/api/agent/events", nil)
	for _, test := range []struct{ state, constraint, code string }{
		{"54000", "milvago_conversation_global_backlog", "readmodel_backlog"},
		{"55000", "milvago_conversation_global_coverage", "readmodel_not_ready"},
		{"55000", "milvago_health_not_ready", "readmodel_not_ready"},
	} {
		failure := &pgconn.PgError{Code: test.state, ConstraintName: test.constraint, Message: "synthetic-private-query-details", Detail: "synthetic-private-identifiers"}
		mapped := dataReadFailure(read, failure)
		var api apiError
		if !errors.As(mapped, &api) || api.status != 503 || api.code != test.code {
			t.Fatal("global read refusal lost its typed response", mapped)
		}
		recorder := httptest.NewRecorder()
		(&App{}).fail(recorder, mapped)
		if recorder.Code != 503 || recorder.Header().Get("Retry-After") != "2" || strings.Contains(recorder.Body.String(), "synthetic-private") {
			t.Fatal("global read refusal exposed internals or omitted bounded retry guidance", recorder.Code, recorder.Header(), recorder.Body.String())
		}
		if dataReadFailure(mutation, failure) != failure {
			t.Fatal("global read mapping hid a mutation outcome")
		}
		ordinary := &pgconn.PgError{Code: test.state, ConstraintName: "synthetic_unrelated_constraint"}
		if dataReadFailure(read, ordinary) != ordinary {
			t.Fatal("global read mapping hid an unrelated SQL defect")
		}
	}
}
