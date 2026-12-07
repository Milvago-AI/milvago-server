package app

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestProductionConversationCustodyBindsScopeAfterSessionReplacement(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET conversation_id='synthetic-mixed-thread-1',correlation_id='synthetic-mixed-correlation-1'
 WHERE organization_id=$1 AND id=$2;
 INSERT INTO public.readmodel_conversation_correlations(organization_id,device_id,bucket_start,source,tool,provider,correlation_id,conversation_id)
 SELECT organization_id,device_id,date_trunc('hour',occurred_at,'UTC'),source,tool,provider,correlation_id,conversation_id
 FROM public.shadow_events WHERE organization_id=$1 AND id=$2`, pgx.QueryExecModeSimpleProtocol, p.org, p.event); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `SELECT set_config('milvago.organization_id','',false),set_config('jit','on',false)`); err != nil {
		t.Fatal(err)
	}
	var hidden int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1`, p.org).Scan(&hidden); err != nil || hidden != 0 {
		t.Fatal("fixture did not reproduce the unscoped RLS observation", hidden, err)
	}
	source, mismatches, err := readProductionConversationCustody(ctx, p.observabilityFixture)
	if err != nil || source != 1 || mismatches != 0 {
		t.Fatal("scoped custody lost acknowledged rows", source, mismatches, err)
	}
	var scope, jit string
	if err = p.admin.QueryRow(ctx, `SELECT current_setting('milvago.organization_id'),current_setting('jit')`).Scan(&scope, &jit); err != nil || scope != "" || jit != "on" {
		t.Fatal("custody instrumentation changed caller settings", scope, jit, err)
	}
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.readmodel_conversation_correlations SET conversation_id='synthetic-mixed-wrong-minimum' WHERE organization_id=$1`, p.org); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	source, mismatches, err = readProductionConversationCustody(ctx, p.observabilityFixture)
	if err != nil || source != 1 || mismatches != 1 {
		t.Fatal("custody failed to detect a wrong minimum", source, mismatches, err)
	}
}
