package app

import (
	"context"
	"maps"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// A selected conversation also needs aliases whose opening was outside the
// display period. Comparing every raw alias catches reverse-lookup shortcuts
// that keep the named records but silently drop their unlabelled opening.
func TestReadmodelChronologyMembersMatchRetainedSourceBeforeAndAfterPublication(t *testing.T) {
	p, pool := newConversationChronologyFixture(t)
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-48*time.Hour + time.Hour)
	seedChronologyEvent(t, p, at, 1, "prompt", "synthetic-members-open", "")
	seedChronologyEvent(t, p, at.Add(time.Minute), 2, "navigation", "", "synthetic-members-target")
	seedChronologyEvent(t, p, at.Add(2*time.Minute), 3, "response", "synthetic-members-linked", "synthetic-members-target")
	seedChronologyEvent(t, p, at.Add(3*time.Minute), 4, "prompt", "synthetic-members-linked", "")
	id5 := seedChronologyEvent(t, p, at.Add(4*time.Minute), 5, "prompt", "", "")
	id6 := seedChronologyEvent(t, p, at.Add(5*time.Minute), 6, "prompt", "", "")
	seedChronologyEvent(t, p, at.Add(6*time.Minute), 7, "response", "", "synthetic-members-last")
	groups := []string{"conv:synthetic-members-target", "conv:synthetic-members-last"}
	compare := func() map[string]string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		queries := []string{
			conversationKeys(`device_id=$1 AND source='browser' AND tool='chrome' AND provider='chatgpt.com' AND NOT(kind='navigation' AND conversation_id='' AND correlation_id='')`) + `
 SELECT CASE WHEN i.conversation_id<>'' THEN 'conv:'||i.conversation_id
 WHEN i.correlation_id<>'' THEN 'corr:'||i.correlation_id ELSE 'event:'||i.id::text END raw_key,
 k.group_key,min(i.occurred_at) first_at FROM identified i
 JOIN conversation_keys k ON k.device_id=i.device_id AND k.id=i.id
 WHERE k.group_key=ANY($2::text[]) GROUP BY 1,2`,
			`SELECT * FROM public.read_conversation_chronology_members(current_setting('milvago.organization_id')::uuid,$1,'browser','chrome','chatgpt.com',$2)`,
			`SELECT initial_key,group_key,first_at FROM public.read_conversation_chronology_bulk_members(current_setting('milvago.organization_id')::uuid,ARRAY[$1::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],jsonb_build_array(to_jsonb($2::text[])))`,
			`SELECT raw_key,group_key,first_at FROM public.read_conversation_chronology_bulk_projection(current_setting('milvago.organization_id')::uuid,ARRAY[$1::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],jsonb_build_array(to_jsonb($2::text[])))`,
		}
		results := make([]map[string]string, 0, 2)
		for _, query := range queries {
			rows, err := tx.Query(ctx, query, p.device, groups)
			if err != nil {
				t.Fatal(err)
			}
			values, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([3]string, error) {
				var key, group string
				var first time.Time
				err := row.Scan(&key, &group, &first)
				return [3]string{key, group, first.UTC().Format(time.RFC3339Nano)}, err
			})
			if err != nil {
				t.Fatal(err)
			}
			result := map[string]string{}
			for _, value := range values {
				if _, exists := result[value[0]]; exists {
					t.Fatal("duplicate chronology member", value[0])
				}
				result[value[0]] = value[1] + "/" + value[2]
			}
			results = append(results, result)
		}
		for _, got := range results[1:] {
			if !maps.Equal(results[0], got) {
				t.Fatal("reverse chronology dropped or reassigned a retained alias", results)
			}
		}
		return results[1]
	}
	assertAliases := func() {
		t.Helper()
		got := compare()
		if len(got) != 5 || got["corr:synthetic-members-open"] == "" || got["corr:synthetic-members-linked"] == "" || got["event:"+id6] == "" || got["event:"+id5] != "" {
			t.Fatal("reverse lookup changed nontransitive attachment or correlation aliases", got)
		}
	}
	assertAliases()
	drainFixtureConversationDirectory(t, p, pool)
	certifyFixtureChronology(t, p)
	assertAliases()
	seedChronologyEvent(t, p, at.Add(7*time.Minute), 8, "response", "synthetic-members-linked", "synthetic-members-earlier")
	// The lexical correlation minimum changes both its normalized opening and
	// the next-thread target, even before the dirty publication is acknowledged.
	compare()
	drainFixtureConversationDirectory(t, p, pool)
	compare()
}
