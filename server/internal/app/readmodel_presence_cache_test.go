package app

import (
	"context"
	"testing"
)

// Small tenants are read live, so the coordinator must not spend its time
// rebuilding their snapshot, and their page must still answer.
func TestPresenceCacheSkipsTenantsReadLive(t *testing.T) {
	p, pool, _ := newPresenceSnapshotFixture(t)
	ctx := context.Background()
	p.a.config.ProjectorRole = "milvago_projector"
	if published, err := refreshPresenceCache(ctx, pool, p.org); err != nil || published {
		t.Fatal("a small tenant was cached", published, err)
	}
	var cached bool
	if err := p.admin.QueryRow(ctx, `SELECT valid_until>'-infinity' FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&cached); err != nil || cached {
		t.Fatal("a small tenant kept a snapshot", cached, err)
	}
	requireHTTP(t, p.as("owner", "GET", "/api/detection/candidates", nil), 200)
	if _, err := p.admin.Exec(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status)
 SELECT $1,decode(md5('cache-'||n)||md5('cache-'||n),'hex'),'Synthetic','test','0.7.28','approved' FROM generate_series(1,$2::int) n`, p.org, livePresenceDevices); err != nil {
		t.Fatal(err)
	}
	if published, err := refreshPresenceCache(ctx, pool, p.org); err != nil || !published {
		t.Fatal("a larger tenant lost its snapshot", published, err)
	}
}

// Tests of the published snapshot run a tiny fleet and still need it.
func keepPresenceCache(t *testing.T) {
	t.Helper()
	before := livePresenceDevices
	livePresenceDevices = -1
	t.Cleanup(func() { livePresenceDevices = before })
}
