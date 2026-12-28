package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestConsoleCandidatesSurvivesBriefPhysicalSourceFence(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	at := time.Now().UTC().Add(-time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	const host = "synthetic-brief-fence.example.invalid"
	seedPresenceReadmodel(t, p, at, 519, host, "observed", "presence")
	baseline := p.as("owner", "GET", "/api/detection/candidates", nil)
	requireHTTP(t, baseline, http.StatusOK)
	var before struct {
		Platforms []struct {
			Provider string `json:"provider"`
			Visits   int    `json:"visits"`
		} `json:"platforms"`
	}
	if err := json.Unmarshal(baseline.Body.Bytes(), &before); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range before.Platforms {
		found = found || row.Provider == host && row.Visits == 1
	}
	if !found {
		t.Fatal("fixture did not expose its exact synthetic presence before maintenance")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	retire, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(retire)
	if _, err = retire.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	var once sync.Once
	var attempts atomic.Int64
	handler := p.a.handler(permPolicyManage, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, session *Session) error {
		attempts.Add(1)
		once.Do(func() { close(entered) })
		return p.a.candidateDomains(w, r, tx, session)
	}, accessBoth)
	finished := make(chan error, 1)
	go func() {
		select {
		case <-entered:
		case <-ctx.Done():
			finished <- ctx.Err()
			return
		}
		timer := time.NewTimer(75 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
			finished <- retire.Commit(ctx)
		case <-ctx.Done():
			finished <- ctx.Err()
		}
	}()
	// Join before any rollback or fixture cleanup can touch this transaction.
	defer func() {
		cancel()
		if finished != nil {
			<-finished
		}
	}()
	request := httptest.NewRequest("GET", "/api/detection/candidates", nil).WithContext(ctx)
	request.Header.Set("Origin", p.a.config.AppURL)
	request.AddCookie(p.sessions["owner"])
	response := httptest.NewRecorder()
	started := time.Now()
	handler.ServeHTTP(response, request)
	maintenanceErr := <-finished
	finished = nil
	if maintenanceErr != nil {
		t.Fatal("brief physical source fence did not release", maintenanceErr)
	}
	var failure struct {
		Code string `json:"error"`
	}
	_ = json.Unmarshal(response.Body.Bytes(), &failure)
	code := "other"
	switch failure.Code {
	case "", "storage_not_ready", "readmodel_not_ready":
		code = failure.Code
	}
	t.Logf("brief_physical_fence status=%d code=%s handler_attempts=%d elapsed_ms=%d", response.Code, code, attempts.Load(), time.Since(started).Milliseconds())
	if response.Code != http.StatusOK {
		t.Fatal("brief physical maintenance interrupted an otherwise valid candidates read", response.Code, code)
	}
	if response.Body.String() != baseline.Body.String() {
		t.Fatal("retry changed the exact candidates result")
	}
}

func TestConsoleSourceFenceRetryRejectsUnsafeModesAndErrors(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		request := httptest.NewRequest(method, "/api/detection/candidates", nil)
		if consoleRetirementRead(request) {
			t.Fatal("mutation may be replayed", method)
		}
	}
	if consoleRetirementRead(httptest.NewRequest("GET", mcpPath, nil)) {
		t.Fatal("streaming/delegated MCP request may be replayed")
	}
	for _, err := range []error{nil, (*pgconn.PgError)(nil), context.DeadlineExceeded, errors.New("synthetic-private-value"),
		&pgconn.PgError{Code: "55P03"}, &pgconn.PgError{Code: "40P01", ConstraintName: "milvago_conversation_retirement"},
		&pgconn.PgError{Code: "55P03", ConstraintName: "synthetic_other_constraint"}} {
		if consoleRetirementConflict(err) {
			t.Fatal("unrelated error permits replay")
		}
	}
	if !consoleRetirementConflict(&pgconn.PgError{Code: "55P03", ConstraintName: "milvago_conversation_retirement"}) {
		t.Fatal("exact physical source fence was not recognized")
	}
	request := httptest.NewRequest("GET", "/api/detection/candidates", nil)
	request.Header.Set("Authorization", "Bearer synthetic-non-key")
	request.AddCookie(&http.Cookie{Name: "session", Value: "synthetic-cookie"})
	_, _, err := (&App{}).retryConsoleReadTx(request, &Session{TokenHash: []byte("synthetic-token")})
	var denied apiError
	if !errors.As(err, &denied) || denied.status != http.StatusUnauthorized {
		t.Fatal("explicit bearer could fall back to a cookie", err)
	}
}

func TestConsoleSourceFenceRetryRechecksCurrentCredentials(t *testing.T) {
	for _, tc := range []struct {
		name, actor string
		want        int
	}{
		{"session-revoked", "owner", 401},
		{"session-mfa-withdrawn", "owner", 403},
		{"key-revoked", "key", 401},
		{"key-ceiling-reduced", "key", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := newConversationGlobalWorkerFixture(t)
			if tc.actor == "key" {
				setupProjectionFixtureKey(t, p)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			retire, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(retire)
			if _, err = retire.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS EXCLUSIVE MODE`); err != nil {
				t.Fatal(err)
			}
			entered := make(chan struct{})
			var once sync.Once
			var attempts atomic.Int64
			handler := p.a.handler(permPolicyManage, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, session *Session) error {
				attempts.Add(1)
				once.Do(func() { close(entered) })
				return p.a.candidateDomains(w, r, tx, session)
			}, accessBoth)
			finished := make(chan error, 1)
			go func() {
				select {
				case <-entered:
				case <-ctx.Done():
					finished <- ctx.Err()
					return
				}
				conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
				if err != nil {
					finished <- err
					return
				}
				defer conn.Close(context.Background())
				change, err := conn.Begin(ctx)
				if err != nil {
					finished <- err
					return
				}
				defer rollbackReadmodelWork(change)
				if _, err = change.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err == nil {
					switch tc.name {
					case "session-revoked":
						_, err = change.Exec(ctx, `DELETE FROM sessions WHERE token_hash=$1`, hash(p.sessions["owner"].Value))
					case "session-mfa-withdrawn":
						_, err = change.Exec(ctx, `UPDATE sessions SET mfa=false,login_trusted_until=NULL WHERE token_hash=$1`, hash(p.sessions["owner"].Value))
						if err == nil {
							_, err = change.Exec(ctx, `UPDATE settings SET require_mfa=true WHERE organization_id=$1`, p.org)
						}
					case "key-revoked":
						_, err = change.Exec(ctx, `UPDATE api_keys SET revoked_at=clock_timestamp() WHERE organization_id=$1 AND secret_hash=$2`, p.org, hash(p.key))
					case "key-ceiling-reduced":
						_, err = change.Exec(ctx, `UPDATE api_keys SET permissions=ARRAY[$3]::text[] WHERE organization_id=$1 AND secret_hash=$2`, p.org, hash(p.key), permEventsRead)
					}
				}
				if err == nil {
					err = change.Commit(ctx)
				}
				if err == nil {
					err = retire.Commit(ctx)
				}
				finished <- err
			}()
			defer func() {
				cancel()
				if finished != nil {
					<-finished
				}
			}()
			request := httptest.NewRequest("GET", "/api/detection/candidates", nil).WithContext(ctx)
			request.Header.Set("Origin", p.a.config.AppURL)
			if tc.actor == "key" {
				request.Header.Set("Authorization", "Bearer "+p.key)
			} else {
				request.AddCookie(p.sessions["owner"])
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			changeErr := <-finished
			finished = nil
			if changeErr != nil {
				t.Fatal("concurrent credential change failed", changeErr)
			}
			requireHTTP(t, response, tc.want)
			if attempts.Load() != 1 {
				t.Fatal("handler ran again after authority was withdrawn", attempts.Load())
			}
		})
	}
}

func TestConsoleSourceFenceRetryNeverReplaysWritesOrResponses(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	for _, mode := range []string{"mutation", "committed-read", "partial-response"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			handler := p.a.handler(permPolicyManage, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, _ *Session) error {
				calls++
				switch mode {
				case "committed-read":
					if err := tx.Commit(r.Context()); err != nil {
						return err
					}
				case "partial-response":
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("synthetic-partial-response"))
				}
				return &pgconn.PgError{Code: "55P03", ConstraintName: "milvago_conversation_retirement"}
			}, accessBoth)
			method := "GET"
			if mode == "mutation" {
				method = "POST"
			}
			request := httptest.NewRequest(method, "/api/detection/candidates", nil)
			request.Header.Set("Origin", p.a.config.AppURL)
			request.Header.Set("X-CSRF-Token", p.csrfs["owner"])
			request.AddCookie(p.sessions["owner"])
			before := heldBytes.Load()
			handler.ServeHTTP(httptest.NewRecorder(), request)
			if calls != 1 || heldBytes.Load() != before {
				t.Fatal("completed response/write was replayed or leaked reservation", calls)
			}
		})
	}
}

func TestConsoleSourceFenceRetryHonorsDeadlineAndReleasesParents(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	requireHTTP(t, p.as("owner", "GET", "/api/detection/candidates", nil), http.StatusOK)
	retire, err := p.admin.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(retire)
	if _, err = retire.Exec(context.Background(), `LOCK TABLE ONLY public.shadow_events IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Millisecond)
	defer cancel()
	request := httptest.NewRequest("GET", "/api/detection/candidates", nil).WithContext(ctx)
	request.Header.Set("Origin", p.a.config.AppURL)
	request.AddCookie(p.sessions["owner"])
	response := httptest.NewRecorder()
	before := heldBytes.Load()
	started := time.Now()
	p.a.handler(permPolicyManage, p.a.candidateDomains, accessBoth).ServeHTTP(response, request)
	if ctx.Err() != context.DeadlineExceeded || time.Since(started) > 500*time.Millisecond || heldBytes.Load() != before {
		t.Fatal("source retry ignored the caller deadline or retained response memory", ctx.Err(), time.Since(started))
	}
	requireHTTP(t, response, http.StatusGatewayTimeout)
	// The request must have discarded its authorization/FK parents before any
	// retry delay. Maintenance can then finish its referenced-table DDL normally,
	// once the server has ended the cancelled backend: a leak would outlast the wait.
	if _, err = retire.Exec(context.Background(), `SET LOCAL lock_timeout='2s'; LOCK TABLE ONLY public.settings IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal("cancelled source read retained its authorization parent", err)
	}
}
