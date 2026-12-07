package app

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type historicalConversationDLPRowQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// The link relation is a fixed sixteen-way hash tree, not a daily fact tree.
// Its full ordered index is prepared with the existing resumable leaf builder.
const historicalConversationDLPLinksSQL = `SELECT EXISTS(SELECT 1 FROM pg_class c WHERE c.oid=to_regclass('public.dlp_event_links')
 AND c.relowner=current_user::regrole AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND c.relkind='p' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id, event_id)'
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND (SELECT count(*)=6 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped AND a.attnotnull)
 AND ARRAY(SELECT a.attname::text||':'||a.atttypid::regtype::text FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped AND NOT a.atthasdef AND a.attidentity='' AND a.attgenerated='' ORDER BY a.attnum)
 =ARRAY['organization_id:uuid','device_id:uuid','event_id:uuid','event_occurred_at:timestamp with time zone','id:uuid','occurred_at:timestamp with time zone']
 AND (SELECT count(*)=1 AND bool_and(p.polname='tenant' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND pg_get_expr(p.polqual,p.polrelid)=$1 AND pg_get_expr(p.polwithcheck,p.polrelid)=$1) FROM pg_policy p WHERE p.polrelid=c.oid)
 AND (SELECT count(*)=16 AND bool_and(l.relkind='r' AND l.relpersistence='p' AND l.relowner=c.relowner
 AND l.relrowsecurity AND l.relforcerowsecurity AND ns.nspname='milvago_storage'
 AND l.relname='dlp_event_links_h'||lpad(p.n::text,2,'0')
 AND pg_get_expr(l.relpartbound,l.oid)='FOR VALUES WITH (modulus 16, remainder '||p.n::text||')'
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(l.relacl,acldefault('r',l.relowner))) a WHERE a.grantee<>l.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=l.oid AND a.grantee<>l.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=l.oid))
 FROM generate_series(0,15)p(n) JOIN pg_class l ON l.oid=to_regclass('milvago_storage.dlp_event_links_h'||lpad(p.n::text,2,'0'))
 JOIN pg_namespace ns ON ns.oid=l.relnamespace JOIN pg_inherits h ON h.inhrelid=l.oid AND h.inhparent=c.oid)
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='p' AND k.convalidated AND NOT k.condeferrable
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id','event_id','event_occurred_at','id','occurred_at'])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f' AND k.confrelid='public.shadow_events'::regclass
 AND k.convalidated AND NOT k.condeferrable AND k.confdeltype='c' AND k.confupdtype='a' AND k.confmatchtype='s'
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id','event_id','event_occurred_at']
 AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id','id','occurred_at']))`

const historicalConversationDLPIndexSQL = `WITH indexes AS(
 SELECT to_regclass('public.dlp_event_links_history_order') oid,true root
 UNION ALL SELECT h.inhrelid,false FROM pg_inherits h WHERE h.inhparent=to_regclass('public.dlp_event_links_history_order'))
 SELECT count(*)=17 AND count(DISTINCT i.indrelid)=17 AND bool_and(
 c.relowner=current_user::regrole AND c.relpersistence='p' AND c.relkind=CASE WHEN x.root THEN 'I'::"char" ELSE 'i'::"char" END
 AND i.indisvalid AND i.indisready AND i.indislive AND NOT i.indisunique AND NOT i.indisprimary AND NOT i.indisexclusion
 AND i.indnkeyatts=6 AND i.indnatts=6 AND i.indpred IS NULL AND i.indexprs IS NULL AND am.amname='btree'
 AND ARRAY(SELECT unnest(i.indoption))=ARRAY[0,0,0,0,0,0]::smallint[]
 AND ARRAY(SELECT unnest(i.indcollation))=ARRAY[0,0,0,0,0,0]::oid[]
 AND ARRAY(SELECT o.opcname::text FROM unnest(i.indclass) WITH ORDINALITY k(op,n) JOIN pg_opclass o ON o.oid=k.op WHERE o.opcnamespace='pg_catalog'::regnamespace ORDER BY k.n)=ARRAY['uuid_ops','timestamptz_ops','uuid_ops','uuid_ops','uuid_ops','timestamptz_ops']
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['organization_id','event_occurred_at','device_id','event_id','id','occurred_at']
 AND CASE WHEN x.root THEN i.indrelid='public.dlp_event_links'::regclass ELSE EXISTS(SELECT 1 FROM pg_inherits h WHERE h.inhparent='public.dlp_event_links'::regclass AND h.inhrelid=i.indrelid) END)
 FROM indexes x JOIN pg_index i ON i.indexrelid=x.oid JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam`

func requireHistoricalConversationDLPLinks(ctx context.Context, db historicalConversationDLPRowQuerier) error {
	var valid bool
	err := db.QueryRow(ctx, historicalConversationDLPLinksSQL, `(organization_id = (NULLIF(current_setting('milvago.organization_id'::text, true), ''::text))::uuid)`).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func requireHistoricalConversationDLPIndex(ctx context.Context, tx pgx.Tx) error {
	if err := requireHistoricalConversationDLPLinks(ctx, tx); err != nil {
		return err
	}
	var valid bool
	err := tx.QueryRow(ctx, historicalConversationDLPIndexSQL).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errHistoricalArtifactEvidence
	}
	return nil
}
