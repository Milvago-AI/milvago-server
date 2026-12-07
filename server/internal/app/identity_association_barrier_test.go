package app

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestIdentityAssociationPrivacyBarrierPrecedesDeviceAndLinkLocks(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	token := randomToken()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.device_association_requests(organization_id,device_id,token_hash,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '10 minutes')`, p.org, p.device, hash(token)); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	holder, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago-barrier:'||$1::text,0))`, p.org); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "/synthetic-association-callback", nil).WithContext(ctx)
	response := httptest.NewRecorder()
	done := make(chan error, 1)
	go func() {
		done <- p.a.finishDeviceAssociation(response, request, p.org, p.device, hash(token), deviceAssociationIdentity{subject: p.s.subject, email: p.s.email, name: p.s.name})
	}()
	finished := false
	defer func() {
		if !finished {
			cancel()
			rollbackReadmodelWork(holder)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Error("association did not stop before fixture cleanup")
			}
		}
	}()
	waiting := false
	for n := 0; n < 100; n++ {
		select {
		case err := <-done:
			finished = true
			t.Fatal("association crossed the exclusive privacy barrier", err)
		default:
		}
		if err = p.admin.QueryRow(ctx, `SELECT EXISTS(WITH key AS(SELECT hashtextextended('milvago-barrier:'||$1::text,0) id)
 SELECT 1 FROM pg_locks l,key k WHERE NOT l.granted AND l.locktype='advisory' AND l.mode='ShareLock' AND l.objsubid=1
 AND l.classid=((k.id>>32)&4294967295)::oid AND l.objid=(k.id&4294967295)::oid
 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database()))`, p.org).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !waiting {
		t.Fatal("association never requested its tenant privacy pin")
	}
	var device string
	if err = p.admin.QueryRow(ctx, `SELECT id::text FROM public.devices WHERE organization_id=$1 AND id=$2 FOR UPDATE NOWAIT`, p.org, p.device).Scan(&device); err != nil || device != p.device {
		t.Fatal("association held a device row while waiting for privacy ownership", err)
	}
	var links int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.device_association_requests WHERE organization_id=$1 AND token_hash=$2`, p.org, hash(token)).Scan(&links); err != nil || links != 1 {
		t.Fatal("blocked association consumed its single-use link", links, err)
	}
	if err = holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		finished = true
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("association did not resume after privacy released", ctx.Err())
	}
	if response.Code != 200 || !strings.Contains(response.Body.String(), "Installation associated") {
		t.Fatal("resumed association changed its success response", response.Code)
	}
	var subject string
	var audits int
	if err = p.admin.QueryRow(ctx, `SELECT collaborator_id::text,(SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='device.identity.associate' AND target=$2::text)
 FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2::uuid`, p.org, p.device).Scan(&subject, &audits); err != nil || subject != p.subject || audits != 1 {
		t.Fatal("resumed association did not bind and audit once", subject, audits, err)
	}
}
