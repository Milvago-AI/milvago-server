package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// A four-second visibility probe plus a strictly smaller than one-second
// observation gap conservatively retains the existing five-second deadline.
const productionVisibilityAge = 4
const productionVisibilityWindow = 10 * time.Second

type productionVisibilityReport struct {
	Samples, EligibleSamples, Invisible, InvalidCaches, CounterErrors, QueryErrors        int
	MaxGapMS, AdmissionMS                                                                 float64
	AdmissionMeasured                                                                     bool
	AcknowledgementClock                                                                  bool
	Acknowledged, CheckedAcknowledgements, PendingAcknowledgements, AcknowledgementErrors int
	ExpectedAcknowledgements                                                              int
	FinalAcknowledgementsReconciled                                                       bool
}

func (r productionVisibilityReport) qualified() bool {
	valid := r.Samples > 0 && r.EligibleSamples > 0 && r.Invisible == 0 &&
		r.InvalidCaches == 0 && r.CounterErrors == 0 && r.QueryErrors == 0 &&
		r.AdmissionMeasured && r.MaxGapMS > 0 && !math.IsInf(r.MaxGapMS, 0)
	if r.AcknowledgementClock {
		return valid && r.Acknowledged > 0 && r.CheckedAcknowledgements > 0 &&
			r.AcknowledgementErrors == 0 && r.PendingAcknowledgements >= 0 &&
			r.Acknowledged == r.CheckedAcknowledgements+r.PendingAcknowledgements &&
			r.FinalAcknowledgementsReconciled && r.ExpectedAcknowledgements == r.Acknowledged
	}
	// The event-window oracle waits four seconds before selecting a receipt.
	// Per-ACK proofs instead enforce the deadline on each actual receipt below.
	return valid && r.MaxGapMS < 1000 && r.AdmissionMS+r.MaxGapMS < 5000
}

type productionProjectionVisibility struct {
	mu                     sync.Mutex
	report                 productionVisibilityReport
	lastStart              time.Time
	from                   time.Time
	provider               string
	origin                 string
	client                 *http.Client
	ackQueue               []productionAcknowledgedEvent
	ackInFlight            int
	ackInFlightOldest      time.Time
	ackInFlightBatch       []productionAcknowledgedEvent
	finalAcknowledgedProof time.Time
}

func (v *productionProjectionVisibility) snapshot() productionVisibilityReport {
	v.mu.Lock()
	defer v.mu.Unlock()
	report := v.report
	if report.AcknowledgementClock {
		report.PendingAcknowledgements = len(v.ackQueue) + v.ackInFlight
		now := time.Now()
		for _, ack := range v.ackQueue {
			if now.Sub(ack.at) >= 5*time.Second {
				report.AcknowledgementErrors++
			}
		}
		if v.ackInFlight != 0 && now.Sub(v.ackInFlightOldest) >= 5*time.Second {
			if v.finalAcknowledgedProof.IsZero() || v.finalAcknowledgedProof.Sub(v.ackInFlightOldest) >= 5*time.Second {
				report.AcknowledgementErrors++
			}
		}
	}
	return report
}

func (v *productionProjectionVisibility) admission(report productionMixedReport) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, name := range []string{"phase0_business", "phase1_business"} {
		s, ok := report.Classes[name]
		if !ok || s.Count <= 0 || s.Failures != 0 || math.IsNaN(s.MaxMS) || math.IsInf(s.MaxMS, 0) || s.MaxMS < 0 ||
			(!v.report.AcknowledgementClock && s.MaxMS >= 5000) || s.MaxMS > float64((14*time.Hour)/time.Millisecond) {
			v.report.QueryErrors++
			return
		}
		v.report.AdmissionMS = max(v.report.AdmissionMS, math.Ceil(s.MaxMS))
	}
	v.report.AdmissionMeasured = true
}

func (v *productionProjectionVisibility) record(start, end time.Time, eligible, invisible, published int, valid bool, observed int, failed bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.report.Samples++
	if start.IsZero() || end.Before(start) || eligible < 0 || invisible < 0 || invisible > eligible || published < 0 || observed < 0 {
		v.report.QueryErrors++
		return
	}
	gap := end.Sub(start)
	if !v.lastStart.IsZero() {
		if start.Before(v.lastStart) {
			v.report.QueryErrors++
			return
		}
		gap = end.Sub(v.lastStart)
	}
	v.lastStart = start
	if gap <= 0 {
		v.report.QueryErrors++
		return
	}
	v.report.MaxGapMS = max(v.report.MaxGapMS, math.Ceil(float64(gap)/float64(time.Millisecond)))
	if eligible > 0 {
		v.report.EligibleSamples++
	}
	v.report.Invisible = max(v.report.Invisible, invisible)
	if !valid {
		v.report.InvalidCaches++
	}
	// A newer published total can overtake HTTP while an ACK is still young.
	// The coordinator retains its unproven keys and their original deadlines.
	if published < eligible || (!v.report.AcknowledgementClock && observed < published) {
		v.report.CounterErrors++
	}
	if failed {
		v.report.QueryErrors++
	}
}

func productionVisibilityCount(raw []byte, provider string) (int, error) {
	var body struct {
		Items []struct {
			ID, Family   string
			Observations int
		}
	}
	if len(raw) > 65536 || json.Unmarshal(raw, &body) != nil {
		return 0, errors.New("invalid inventory visibility response")
	}
	count, found := 0, false
	for _, row := range body.Items {
		if row.Family == "platform" && row.ID == provider {
			if found || row.Observations < 0 {
				return 0, errors.New("invalid inventory visibility counter")
			}
			count, found = row.Observations, true
		}
	}
	return count, nil
}

type productionVisibilityHTTPFailure struct {
	kind   string
	status int
}

func (e *productionVisibilityHTTPFailure) Error() string {
	return "inventory visibility " + e.kind
}

func (v *productionProjectionVisibility) readHTTP(ctx context.Context, f *observabilityFixture) (int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, v.origin+"/api/discovery/inventory", nil)
	if err != nil {
		return 0, &productionVisibilityHTTPFailure{kind: "request"}
	}
	request.AddCookie(f.owner)
	request.Header.Set("Origin", f.a.config.AppURL)
	response, err := v.client.Do(request)
	if err != nil {
		if response != nil {
			response.Body.Close()
		}
		kind := "transport"
		if errors.Is(err, context.DeadlineExceeded) {
			kind = "deadline"
		} else if errors.Is(err, context.Canceled) {
			kind = "canceled"
		}
		return 0, &productionVisibilityHTTPFailure{kind: kind}
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if response.StatusCode != http.StatusOK || err != nil {
		return 0, &productionVisibilityHTTPFailure{kind: "response", status: response.StatusCode}
	}
	count, err := productionVisibilityCount(raw, v.provider)
	if err != nil {
		return 0, &productionVisibilityHTTPFailure{kind: "counter", status: response.StatusCode}
	}
	return count, nil
}

func (v *productionProjectionVisibility) finalReady(ctx context.Context, f *observabilityFixture, want int) (bool, error) {
	if v.snapshot().AcknowledgementClock {
		return v.finalAcknowledgedReady(ctx, f, want)
	}
	eligible, invisible, valid, err := reducedMonthFreshness(ctx, f, v.from, v.provider, 0)
	if err != nil || !valid || invisible != 0 || eligible != want {
		return false, err
	}
	observed, err := v.readHTTP(ctx, f)
	return err == nil && observed == want, err
}

func productionVisibilityHTTPClient(acknowledgementClock bool) (*http.Client, *http.Transport) {
	transport := &http.Transport{MaxIdleConns: 1, MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1}
	timeout := time.Second
	if acknowledgementClock {
		timeout = 5 * time.Second
	}
	return &http.Client{Transport: transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, transport
}

func productionVisibilityProbeContext(parent context.Context, started time.Time, acknowledgementClock bool, acknowledgements []productionAcknowledgedEvent) (context.Context, context.CancelFunc) {
	deadline := started.Add(2 * time.Second)
	if acknowledgementClock {
		// Every operation must finish before the oldest original receipt expires.
		// A separate one-second HTTP timeout would reject otherwise timely proof.
		deadline = started.Add(5 * time.Second)
		for _, ack := range acknowledgements {
			if candidate := ack.at.Add(5 * time.Second); candidate.Before(deadline) {
				deadline = candidate
			}
		}
	}
	return context.WithDeadline(parent, deadline)
}

func startProductionProjectionVisibility(t *testing.T, f *observabilityFixture, p *productionProjectors, from time.Time, provider, origin string, acknowledgementClock bool, cancelLoad context.CancelFunc) {
	t.Helper()
	address, err := url.Parse(origin)
	if err != nil || address.Scheme != "http" || !net.ParseIP(address.Hostname()).IsLoopback() ||
		address.User != nil || address.RawQuery != "" || address.Fragment != "" || address.Path != "" ||
		p.ctx == nil || p.visibility != nil || from.IsZero() || provider == "" {
		t.Fatal("invalid isolated projection visibility observer")
	}
	if acknowledgementClock && cancelLoad == nil {
		t.Fatal("acknowledgement-clock observation needs its qualification cancellation")
	}
	client, transport := productionVisibilityHTTPClient(acknowledgementClock)
	p.visibility = &productionProjectionVisibility{from: from, provider: provider, origin: origin, client: client}
	p.visibility.report.AcknowledgementClock = acknowledgementClock
	p.done.Go(func() {
		defer transport.CloseIdleConnections()
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-p.ctx.Done():
				return
			case <-ticker.C:
			}
			started := time.Now()
			// Read a fixed rolling interval, rather than rescanning twelve hours
			// of receipts on each sample. The legacy event-window oracle also
			// needs a subsecond gap; ACK proofs retain individual five-second clocks.
			window := productionVisibilityWindowStart(from, started.UTC().Add(-productionVisibilityWindow))
			var acknowledgements []productionAcknowledgedEvent
			var acknowledgedVisibility []bool
			var eligible, invisible int
			var valid bool
			var queryErr error
			stage := "presence"
			if acknowledgementClock {
				acknowledgements = p.visibility.takeAcknowledged(started)
			}
			check, cancel := productionVisibilityProbeContext(p.ctx, started, acknowledgementClock, acknowledgements)
			if acknowledgementClock {
				acknowledgedVisibility, valid, queryErr = readProductionAcknowledgedPresenceVisibility(check, f, provider, acknowledgements)
				for _, present := range acknowledgedVisibility {
					if present {
						eligible++
					}
				}
			} else {
				eligible, invisible, valid, queryErr = reducedMonthFreshness(check, f, window, provider, productionVisibilityAge)
			}
			published := 0
			if queryErr == nil {
				stage = "published_count"
				published, queryErr = productionPublishedPresenceCount(check, f, provider)
			}
			observed := 0
			if queryErr == nil {
				stage = "http_inventory"
				observed, queryErr = p.visibility.readHTTP(check, f)
			}
			cancel()
			ended := time.Now()
			if acknowledgementClock {
				if queryErr != nil || !valid || observed < published {
					acknowledgedVisibility = make([]bool, len(acknowledgements))
				}
				p.visibility.finishAcknowledgedKeys(acknowledgements, acknowledgedVisibility, ended)
			}
			if p.ctx.Err() != nil {
				return
			}
			p.visibility.record(started, ended, eligible, invisible, published, valid, observed, queryErr != nil)
			if report := p.visibility.snapshot(); report.failedAcknowledgedObservation() {
				kind, status := "none", 0
				if queryErr != nil {
					kind = "query"
					var failure *productionVisibilityHTTPFailure
					if errors.As(queryErr, &failure) {
						kind, status = failure.kind, failure.status
					} else if errors.Is(queryErr, context.DeadlineExceeded) {
						kind = "deadline"
					} else if errors.Is(queryErr, context.Canceled) {
						kind = "canceled"
					}
				}
				t.Logf("acknowledgement_visibility_failure_stage stage=%s kind=%s http_status=%d elapsed_ms=%.3f", stage, kind, status, float64(ended.Sub(started))/float64(time.Millisecond))
				t.Logf("acknowledgement_visibility_failure_counts eligible=%d published=%d observed=%d valid=%t query_failed=%t", eligible, published, observed, valid, queryErr != nil)
				t.Errorf("acknowledgement visibility observation failed; cancelling load: %+v", report)
				cancelLoad()
				return
			}
		}
	})
}

func productionVisibilityWindowStart(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// A pool may replace a timed-out connection. Scope every observation locally,
// rather than relying on a tenant GUC set once on the fixture's first session.
func productionObservationTx(ctx context.Context, f *observabilityFixture) (pgx.Tx, error) {
	tx, err := f.admin.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	// Instrumentation must not consume JIT CPU or change its caller's settings.
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true),set_config('jit','off',true)`, f.org); err != nil {
		rollbackReadmodelWork(tx)
		return nil, err
	}
	return tx, nil
}

func readProductionProjectionFreshness(ctx context.Context, f *observabilityFixture) (visits, roots int, maximum, percentile float64, err error) {
	tx, err := productionObservationTx(ctx, f)
	if err != nil {
		return
	}
	defer rollbackReadmodelWork(tx)
	var maxAge, p99Age *float64
	err = tx.QueryRow(ctx, productionProjectionFreshnessSQL, f.org).Scan(&visits, &roots, &maxAge, &p99Age)
	if err != nil {
		return
	}
	if maxAge == nil || p99Age == nil {
		err = errors.New("projection age has no source/bucket matches")
		return
	}
	maximum, percentile = *maxAge, *p99Age
	return
}

func readProductionProjectorQueueAge(ctx context.Context, f *observabilityFixture) (age int64, err error) {
	tx, err := productionObservationTx(ctx, f)
	if err != nil {
		return
	}
	defer rollbackReadmodelWork(tx)
	err = tx.QueryRow(ctx, `SELECT greatest(0,coalesce(ceil(extract(epoch FROM clock_timestamp()-min(queued_at))*1000),0))::bigint
 FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow'`, f.org).Scan(&age)
	if err != nil {
		return
	}

	for _, relation := range []string{"public.readmodel_shadow_overview_work", "public.readmodel_discovery_current_work"} {
		var installed bool
		if err = tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, relation).Scan(&installed); err != nil {
			return
		}
		if installed {
			var extra int64
			err = tx.QueryRow(ctx, `SELECT greatest(0,coalesce(ceil(extract(epoch FROM clock_timestamp()-min(queued_at))*1000),0))::bigint FROM `+relation+` WHERE organization_id=$1`, f.org).Scan(&extra)
			if err != nil {
				return
			}
			age = max(age, extra)
		}
	}

	return
}

func readProductionProjectorQueueCount(ctx context.Context, f *observabilityFixture) (pending int, err error) {
	tx, err := productionObservationTx(ctx, f)
	if err != nil {
		return
	}
	defer rollbackReadmodelWork(tx)
	err = tx.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1`, f.org).Scan(&pending)
	if err != nil {
		return
	}

	for _, relation := range []string{"public.readmodel_shadow_overview_work", "public.readmodel_discovery_current_work"} {
		var installed bool
		if err = tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, relation).Scan(&installed); err != nil {
			return
		}
		if installed {
			var extra int
			err = tx.QueryRow(ctx, `SELECT count(*) FROM `+relation+` WHERE organization_id=$1`, f.org).Scan(&extra)
			if err != nil {
				return
			}
			pending += extra
		}
	}

	return
}

// The HTTP counter must include the whole published provider total, rather
// than only the rolling source window. Otherwise an old HTTP cache could hide
// behind the growing total from earlier traffic.
func productionPublishedPresenceCount(ctx context.Context, f *observabilityFixture, provider string) (count int, err error) {
	tx, err := productionObservationTx(ctx, f)
	if err != nil {
		return
	}
	defer rollbackReadmodelWork(tx)
	err = tx.QueryRow(ctx, `SELECT CASE WHEN s.row_store THEN
 coalesce((SELECT r.visits FROM public.readmodel_presence_snapshot_rows r WHERE r.organization_id=s.organization_id AND r.provider=$2),0)
 ELSE (SELECT coalesce(sum((j->>'visits')::bigint),0)::bigint FROM jsonb_array_elements(s.payload) j WHERE j->>'provider'=$2) END
 FROM public.readmodel_presence_snapshots s WHERE s.organization_id=$1 AND s.valid_until>clock_timestamp()`, f.org, provider).Scan(&count)
	return
}
