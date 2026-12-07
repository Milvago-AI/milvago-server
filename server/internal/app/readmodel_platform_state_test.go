package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReadmodelWorkerPrivatePlatformStateExpiresLatestDistinctKey(t *testing.T) {
	p, pool := newPrivateReadmodelAccountsFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)
	prepareFixtureFactDay(t, p.admin, day)
	for _, query := range []string{
		`UPDATE settings SET retention_days=30 WHERE organization_id=$1`,
		`INSERT INTO privacy_settings(organization_id,configuration) VALUES($1,'{"identity_link_days":7}')
 ON CONFLICT(organization_id) DO UPDATE SET configuration=privacy_settings.configuration||excluded.configuration`,
	} {
		if _, err := p.admin.Exec(ctx, query, p.org); err != nil {
			t.Fatal(err)
		}
	}
	host := "synthetic-platform-state.example.invalid"
	for n := 1; n <= 3; n++ {
		seedPresenceReadmodel(t, p, day.Add(time.Duration(n)*time.Hour), n, host, "observed", "presence")
	}
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET user_key=CASE WHEN id='d6000000-0000-4000-8000-000000000002' THEN 'synthetic-unique-key' ELSE 'synthetic-shared-key' END WHERE organization_id=$1 AND provider=$2`, p.org, host); err != nil {
		t.Fatal(err)
	}
	if _, err := presenceBackfillBatch(ctx, pool, p.org, day, 500); err != nil {
		t.Fatal(err)
	}
	if pass, err := processReadmodelBatch(ctx, pool, p.org, 64, rebuildPresenceBuckets); err != nil || pass.Published != 3 {
		t.Fatal(pass, err)
	}
	query := `SELECT accounts,visits,first_seen,valid_until,device_last_seen,account_last_seen FROM public.read_presence_platform_state($1,$2,$3,7,0,$4) WHERE provider=$5`
	check := func(cutoff string, wantAccounts int, wantDeadline time.Time) {
		t.Helper()
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.identity_retained_after',$1,true)`, cutoff); err != nil {
			t.Fatal(err)
		}
		var accounts, visits int
		var first, deadline, deviceSeen time.Time
		var accountSeen *time.Time
		if err = tx.QueryRow(ctx, query, p.org, day, day.AddDate(0, 0, 1), []string{}, host).Scan(&accounts, &visits, &first, &deadline, &deviceSeen, &accountSeen); err != nil || accounts != wantAccounts || visits != 3 || !first.Equal(day.Add(time.Hour)) || !deadline.Equal(wantDeadline) {
			t.Fatal("incorrect private aggregate expiry", accounts, visits, first, deadline, wantDeadline, err)
		}
		wantAccountSeen := day.Add(2 * time.Hour)
		if wantAccounts == 1 {
			wantAccountSeen = day.Add(3 * time.Hour)
		}
		if !deviceSeen.Equal(day.Add(3*time.Hour)) || (wantAccounts == 0 && accountSeen != nil) || (wantAccounts > 0 && (accountSeen == nil || !accountSeen.Equal(wantAccountSeen))) {
			t.Fatal("distinct expiry used an old occurrence instead of the latest per device/key", deviceSeen, accountSeen)
		}
	}
	check("-infinity", 2, day.Add(2*time.Hour).AddDate(0, 0, 7))
	check(day.Add(150*time.Minute).Format(time.RFC3339Nano), 1, day.Add(3*time.Hour).AddDate(0, 0, 7))
	check("infinity", 0, day.Add(time.Hour).AddDate(0, 0, 30))
	// A new business policy rejects old model stamps and exercises raw keys.
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=3 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	check("-infinity", 2, day.Add(time.Hour).AddDate(0, 0, 3))
	for _, login := range []*pgxpool.Pool{p.a.db, pool} {
		if _, err := login.Exec(ctx, query, p.org, day, day.AddDate(0, 0, 1), []string{}, host); err == nil {
			t.Fatal("private expiry helper was executable by a runtime principal")
		}
	}
}
