package app

import (
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed ingest_batch_writer.sql
var ingestBatchWriterSQL string

const ingestBatchWriterSignature = "public.ingest_pipeline_facts(uuid,uuid,jsonb)"
const ingestBatchWriterCallSQL = "SELECT public.ingest_pipeline_facts($1,$2,$3)"

var ingestBatchFields = [...]string{
	"id", "occurred_at", "kind", "provider", "source",
	"tool", "model", "effort", "conversation_id", "correlation_id",
	"url", "action", "characters", "labels", "policy_revision",
	"association_at", "sensitivity", "platform_id", "decision_reason", "files",
	"sealed_user", "user_key", "detector", "catalog_revision", "input_tokens",
	"output_tokens", "body_bytes", "characters_known", "encrypted", "content_days",
	"session", "fingerprint", "dlp_action", "delivery", "decisions",
	"dlp_days", "identity_floor",
}

// The bulk writer follows the same migration-selected fences as the single writer.
func ingestBatchWriterDDL(identityBinding, conversationGlobal bool) string {
	collaborator := `(SELECT collaborator_id FROM public.device_collaborators
   WHERE device_id=$2 AND bound_at<=f.association_at AND expires_at>f.association_at
    AND expires_at>now() AND f.association_at>=f.identity_floor)`
	user, userKey, binding, allowed := "f.sealed_user", "f.user_key", "", "true"
	identities := ""
	if identityBinding {
		identities = `identity_guards AS MATERIALIZED (
 SELECT * FROM public.resolve_identity_binding_batch($1,$2,ARRAY(
  SELECT (entry.value->>'occurred_at')::timestamptz
  FROM jsonb_array_elements($3) WITH ORDINALITY AS entry(value,ordinality)
  ORDER BY entry.ordinality))
 ),`
		binding = "JOIN identity_guards identity_guard ON identity_guard.ordinality=f.ordinality"
		collaborator = "CASE WHEN f.occurred_at>=f.identity_floor THEN identity_guard.collaborator END"
		user = "CASE WHEN identity_guard.identity_allowed AND f.occurred_at>=f.identity_floor THEN f.sealed_user ELSE '' END"
		userKey = "CASE WHEN identity_guard.identity_allowed AND f.occurred_at>=f.identity_floor THEN f.user_key ELSE '' END"
		allowed = "NOT identity_guard.erased"
	}
	retirement := ""
	if conversationGlobal {
		retirement = `IF NOT public.try_conversation_global_ingest_scope($1) THEN
  RAISE EXCEPTION USING ERRCODE='55P03',CONSTRAINT='milvago_conversation_retirement',MESSAGE='conversation source retirement is pending';
 END IF;`
	}
	return strings.NewReplacer(
		"@RETIREMENT@", retirement, "@IDENTITIES@", identities, "@BINDING@", binding, "@ALLOWED@", allowed,
		"@COLLABORATOR@", collaborator, "@USER@", user, "@USER_KEY@", userKey,
	).Replace(ingestBatchWriterSQL)
}

func queueIngestFacts(batch *pgx.Batch, state *ingestBatchState) error {
	if state.writes.Len() == 1 {
		batch.Queue(ingestPipelineCallSQL, state.writes.QueuedQueries[0].Arguments...)
		return nil
	}
	rows := make([]map[string]any, 0, state.writes.Len())
	for _, query := range state.writes.QueuedQueries {
		fact := query.Arguments
		if query.SQL != ingestPipelineCallSQL || len(fact) != len(ingestBatchFields)+2 {
			return errors.New("unexpected ingestion fact shape")
		}
		row := make(map[string]any, len(ingestBatchFields))
		for index, field := range ingestBatchFields {
			value := fact[index+2]
			switch raw := value.(type) {
			case time.Time:
				// Match the microsecond precision of pgx's binary timestamp encoding.
				value = raw.Truncate(time.Microsecond)
			case []byte:
				if raw == nil {
					continue
				}
				if field != "encrypted" {
					value = json.RawMessage(raw)
				}
			}
			if value != nil {
				row[field] = value
			}
		}
		rows = append(rows, row)
	}
	payload, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	batch.Queue(ingestBatchWriterCallSQL, state.org, state.device, payload)
	return nil
}
