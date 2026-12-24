package app

import (
	"bytes"
	"context"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

func TestDeviceAdmissionBriefOverlap(t *testing.T) {
	for _, grouped := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var a ingestAdmission
			ctx := context.Background()
			first, err := a.acquire(ctx, "org/device", false, 4)
			if err != nil {
				t.Fatal(err)
			}
			defer first()
			got := make(chan func(), 1)
			go func() {
				if grouped {
					claimed, done, err := a.claimHeartbeatGroup(ctx, []deviceRateRequest{{ctx: ctx, organization: "org", device: "device"}}, 4)
					if err != nil || !claimed[0] {
						got <- nil
						return
					}
					got <- done
				} else {
					release, _ := a.acquire(ctx, "org/device", true, 4)
					got <- release
				}
			}()
			synctest.Wait()
			if active, pending, _ := a.snapshot(true); active != 0 || pending != 1 {
				t.Fatalf("brief overlap did not queue without an active slot: %d %d", active, pending)
			}
			start := time.Now()
			if extra, e := a.acquire(ctx, "org/device", true, 4); e == nil {
				extra()
				t.Fatal("second waiter admitted")
			}
			if time.Since(start) != 0 {
				t.Fatal("second waiter delayed")
			}
			other, err := a.acquire(ctx, "other/device", true, 4)
			if err != nil {
				t.Fatal("different organization blocked", err)
			}
			other()
			time.Sleep(10 * time.Millisecond)
			first()
			first()
			second := <-got
			if second == nil {
				t.Fatal("brief contention returned busy")
			}
			if active, pending, _ := a.snapshot(true); active != 1 || pending != 1 {
				t.Fatal("missing exclusive permit")
			}
			second()
			second()
			if active, pending, _ := a.snapshot(true); active != 0 || pending != 0 {
				t.Fatal("leaked technical permits")
			}
		})
	}
}

func TestDeviceAdmissionTimeoutAndCancellation(t *testing.T) {
	for _, mode := range []string{"deadline", "cancel", "handoff", "request", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var a ingestAdmission
				ctx := t.Context()
				first, err := a.acquire(ctx, "org/device", true, 4)
				if err != nil {
					t.Fatal(err)
				}
				defer first()
				wait, cancel := context.WithCancel(ctx)
				if mode == "deadline" {
					cancel()
					wait, cancel = context.WithTimeout(ctx, 10*time.Millisecond)
				}
				defer cancel()
				failed := make(chan bool, 1)
				go func() {
					if mode == "request" {
						claimed, release, _ := a.claimHeartbeatGroup(ctx, []deviceRateRequest{{ctx: wait, organization: "org", device: "device"}}, 4)
						if release != nil {
							release()
						}
						failed <- len(claimed) == 1 && !claimed[0]
						return
					}
					release, err := a.acquire(wait, "org/device", false, 4)
					if release != nil {
						release()
					}
					failed <- err != nil
				}()
				synctest.Wait()
				start := time.Now()
				switch mode {
				case "deadline":
					time.Sleep(11 * time.Millisecond)
				case "timeout":
					time.Sleep(101 * time.Millisecond)
				case "handoff":
					cancel()
					first()
				default:
					cancel()
				}
				if !<-failed || time.Since(start) > 101*time.Millisecond {
					t.Fatal("unbounded wait or unexpected admission")
				}
				if mode != "handoff" {
					claimed, release, err := a.claimHeartbeatGroup(ctx, []deviceRateRequest{
						{ctx: ctx, organization: "org", device: "device"},
						{ctx: ctx, organization: "org", device: "other"},
					}, 4)
					if err != nil || claimed[0] || !claimed[1] {
						t.Fatal("cancellation lost original device or blocked another device")
					}
					release()
				}
				first()
				next, err := a.acquire(ctx, "org/device", false, 4)
				if err != nil {
					t.Fatal("device not released", err)
				}
				next()
				if len(a.devices) != 0 || len(a.deviceWaiters) != 0 || len(a.businessPending)+len(a.technicalPending) != 0 {
					t.Fatal("leaked device or request")
				}
			})
		})
	}
}

func TestDeviceAdmissionGroupRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var a ingestAdmission
		ctx := t.Context()
		claimed, release, err := a.claimHeartbeatGroup(ctx, []deviceRateRequest{{ctx: ctx, organization: "org", device: "device"}}, 4)
		if err != nil || !claimed[0] {
			t.Fatal("group admission failed")
		}
		defer release()
		done := make(chan func(), 1)
		go func() { next, _ := a.acquire(ctx, "org/device", false, 4); done <- next }()
		synctest.Wait()
		release()
		release()
		next := <-done
		if next == nil {
			t.Fatal("group release lost queued report")
		}
		next()
		if len(a.devices) != 0 || len(a.deviceWaiters) != 0 {
			t.Fatal("leaked reservation")
		}
	})
}

// Exercise the real credential check and grouped heartbeat handler. The
// conflicting reservation is synthetic and holds no database transaction.
func TestDeviceAdmissionHeartbeatHandoff(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := t.Context()
	if err := f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	credential := randomToken()
	var device string
	if err := f.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'overlap-fixture','linux','0.7.0','approved') RETURNING id`, f.org, hash(credential)).Scan(&device); err != nil {
		t.Fatal(err)
	}
	key := f.org + "/" + device
	a := &f.a.ingestAdmission
	for _, revoked := range []bool{false, true} {
		release, err := a.acquire(ctx, key, false, f.a.workloadCapacity())
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		done := make(chan int, 1)
		go func() {
			r := httptest.NewRequest("POST", "/v2/heartbeat", bytes.NewBufferString(`{}`)).WithContext(ctx)
			r.Header.Set("Authorization", "Bearer "+credential)
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			f.a.Handler().ServeHTTP(w, r)
			done <- w.Code
		}()
		deadline := time.Now().Add(2 * time.Second)
		for {
			a.mu.Lock()
			waiting := a.deviceWaiters[key] != nil
			a.mu.Unlock()
			if waiting {
				break
			}
			select {
			case status := <-done:
				t.Fatalf("no device wait before HTTP %d", status)
			case <-time.After(time.Millisecond):
			}
			if time.Now().After(deadline) {
				t.Fatal("missing bounded waiter")
			}
		}
		want := 200
		if revoked {
			want = 401
			if tag, err := f.admin.Exec(ctx, `UPDATE devices SET status='revoked' WHERE organization_id=$1 AND id=$2`, f.org, device); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("cannot revoke test device")
			}
		}
		release()
		select {
		case status := <-done:
			if status != want {
				t.Fatalf("after handoff HTTP %d, want %d", status, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("heartbeat stalled after handoff")
		}
	}
}
