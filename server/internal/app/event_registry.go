package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed event_registry.sql
var eventRegistrySQL string

// Resolve a point date before planning the actual read or update. An inline
// locator leaves that date unknown to the outer partition planner.
func retainedEventAnchor(ctx context.Context, tx pgx.Tx, org, device, event string) (*time.Time, error) {
	var at *time.Time
	err := tx.QueryRow(ctx, `SELECT public.retained_event_time($1,$2,$3)`, org, device, event).Scan(&at)
	return at, err
}

// Receipt lookup remains one bounded PK read followed by a timestamp-pruned fact check.
func retainedEventCompletionAnchor(ctx context.Context, tx pgx.Tx, org, device string, c V2Completion) (*time.Time, error) {
	var intent, format any
	if c.DeliveryFormat == 2 {
		intent = c.DeliveryIntent
		format = int16(2)
	}
	var at *time.Time
	err := tx.QueryRow(ctx, `SELECT public.retained_event_completion_time($1,$2,$3,$4,$5)`, org, device, c.ID, intent, format).Scan(&at)
	return at, err
}

func initializeEventRegistry(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, eventRegistrySQL); err != nil {
		return err
	}
	// IF NOT EXISTS cannot certify an operator-created relation. Reject a
	// different partition scheme before it can weaken the global unique key.
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT p.partstrat='h' AND p.partnatts=2
 AND ARRAY(SELECT a.attname::text FROM unnest(p.partattrs) WITH ORDINALITY k(attnum,n)
 JOIN pg_attribute a ON a.attrelid=p.partrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['organization_id','device_id']
 AND (SELECT count(*) FROM pg_inherits WHERE inhparent=p.partrelid)=16
 AND EXISTS(SELECT 1 FROM pg_constraint c WHERE c.conrelid=p.partrelid AND c.contype='p'
 AND ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(attnum,n)
 JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['organization_id','device_id','event_id'])
 FROM pg_partitioned_table p WHERE p.partrelid='public.event_registry'::regclass`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("event registry has an incompatible partition definition")
	}
	if err := tx.QueryRow(ctx, `SELECT bool_and(a.atttypid='xid8'::regtype AND a.attnotnull AND pg_get_expr(d.adbin,d.adrelid)='pg_current_xact_id()') AND count(*)=17
 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attname='admitted_xid' AND NOT a.attisdropped AND a.attrelid IN (
 SELECT 'public.event_registry'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.event_registry'::regclass)`).Scan(&valid); err != nil {
		return err
	} else if !valid {
		return errors.New("event receipt transaction visibility has an incompatible definition")
	}
	if err := tx.QueryRow(ctx, `SELECT count(*)=34 AND bool_and(((a.attname='delivery_intent' AND a.atttypid='uuid'::regtype) OR (a.attname='delivery_format' AND a.atttypid='smallint'::regtype)) AND NOT a.attnotnull
 AND a.attgenerated='' AND a.attidentity='' AND NOT EXISTS(SELECT 1 FROM pg_attrdef d WHERE d.adrelid=a.attrelid AND d.adnum=a.attnum))
 FROM pg_attribute a WHERE a.attname IN('delivery_intent','delivery_format') AND NOT a.attisdropped AND a.attrelid IN(
 SELECT 'public.event_registry'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.event_registry'::regclass)`).Scan(&valid); err != nil {
		return err
	} else if !valid {
		return errors.New("event delivery intent has an incompatible definition")
	}
	for n := 0; n < 16; n++ {
		name := fmt.Sprintf("event_registry_h%02d", n)
		var bound string
		if err := tx.QueryRow(ctx, `SELECT pg_get_expr(c.relpartbound,c.oid) FROM pg_class c JOIN pg_inherits i ON i.inhrelid=c.oid WHERE c.oid=to_regclass($1) AND i.inhparent='public.event_registry'::regclass`, "public."+name).Scan(&bound); err != nil {
			return err
		}
		if bound != fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n) {
			return errors.New("event registry leaf has an incompatible hash bound")
		}
		if _, err := tx.Exec(ctx, `REVOKE ALL ON public.`+pgx.Identifier{name}.Sanitize()+` FROM `+role); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `REVOKE ALL ON public.event_registry FROM `+role+`; REVOKE ALL ON FUNCTION public.register_shadow_event() FROM `+role); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.retained_event_time(uuid,uuid,uuid),public.retained_event_completion_time(uuid,uuid,uuid,uuid,smallint) TO `+role); err != nil {
		return err
	}
	return nil
}
