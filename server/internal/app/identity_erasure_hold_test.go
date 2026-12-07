package app

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestIdentityErasureHoldRejectsReassociationAcrossAliasRotation(t *testing.T) {
	p, _ := newConversationErasureJobFixture(t)
	ctx := context.Background()
	id := enqueueFixtureConversationErasure(t, p)
	for n := 0; n < 2; n++ {
		if n == 1 {
			requireHTTP(t, p.as("owner", "POST", "/api/privacy/alias-key/rotate", map[string]string{"reason": "Synthetic pending erasure rotation"}), 200)
		}
		var before, after []byte
		if err := p.admin.QueryRow(ctx, `SELECT to_jsonb(c) FROM public.collaborators c WHERE organization_id=$1 AND id=$2`, p.org, p.subject).Scan(&before); err != nil {
			t.Fatal(err)
		}
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = p.a.associateIdentity(ctx, tx, p.org, p.s.subject, "different@example.invalid", "Synthetic replacement identity")
		var failure apiError
		if !errors.As(err, &failure) || failure.status != 409 || failure.code != "identity_erasure_pending" {
			rollbackReadmodelWork(tx)
			t.Fatal("pending identity was associated again", n, err)
		}
		rollbackReadmodelWork(tx)
		if err = p.admin.QueryRow(ctx, `SELECT to_jsonb(c) FROM public.collaborators c WHERE organization_id=$1 AND id=$2`, p.org, p.subject).Scan(&after); err != nil || !bytes.Equal(before, after) {
			t.Fatal("rejected association changed pending identity metadata", n, err)
		}
		var jobID string
		if err = p.admin.QueryRow(ctx, `SELECT job_id::text FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&jobID); err != nil || jobID != id {
			t.Fatal("alias rotation lost the pending identity hold", jobID, err)
		}
	}
}

func TestIdentityErasureHoldRequiresScopePinRestrictedACLAndCompleteProtocol(t *testing.T) {
	p, projector := newConversationErasureJobFixture(t)
	ctx := context.Background()
	var digest string
	if err := p.admin.QueryRow(ctx, `SELECT subject FROM public.collaborators WHERE organization_id=$1 AND id=$2`, p.org, p.subject).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, org, value, code string
		pin                    bool
	}{
		{"unpinned", p.org, digest, "42501", false},
		{"foreign", "d7890000-0000-4000-8000-000000000099", digest, "42501", true},
		{"image", p.org, "image/png;base64,AA==", "22023", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := tenantTx(ctx, p.a.db, p.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if test.pin {
				if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
					t.Fatal(err)
				}
			}
			_, err = tx.Exec(ctx, `SELECT public.require_identity_not_erasing($1,$2)`, test.org, test.value)
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != test.code {
				t.Fatal("identity hold accepted a missing pin, foreign tenant or invalid digest", err)
			}
		})
	}
	tx, err := tenantTx(ctx, projector, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT public.require_identity_not_erasing($1,$2)`, p.org, digest); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("projector obtained the runtime identity hold entry")
	}
	rollbackReadmodelWork(tx)
	tx, err = p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.require_identity_not_erasing(uuid,text) TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationErasureJobs(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("unknown identity-function EXECUTE grant was accepted")
	}
	rollbackReadmodelWork(tx)
	if _, err = p.admin.Exec(ctx, `DROP FUNCTION public.require_identity_not_erasing(uuid,text)`); err != nil {
		t.Fatal(err)
	}
	tx, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = requireIdentityAssociationAvailable(ctx, tx, p.org, digest); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("partial erasure hold fell through to unguarded association")
	}
	rollbackReadmodelWork(tx)
}

func TestIdentityErasureHoldValidatesMalformedInputBeforeDatabase(t *testing.T) {
	ctx := context.Background()
	org := "d7890000-0000-4000-8000-000000000001"
	for _, digest := range []string{"", "image/png;base64,AA==", "000000000000000000000000000000000000000000000000000000000000000G00"} {
		if err := requireIdentityAssociationAvailable(ctx, nil, org, digest); err == nil {
			t.Fatal("invalid identity digest reached database")
		}
	}
	if err := requireIdentityAssociationAvailable(ctx, nil, "not-an-organization", "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("invalid organization reached database")
	}
}
