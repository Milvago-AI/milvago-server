CREATE TABLE public.recovery_journal_boot_anchors (
 instance text NOT NULL CHECK(instance ~ '^[0-9a-f]{32}$'),
 boot text NOT NULL CHECK(boot ~ '^[0-9a-f]{32}$') CHECK(boot<>repeat('0',32)),
 sequence bigint NOT NULL CHECK(sequence>=0),
 record_hash bytea NOT NULL CHECK(octet_length(record_hash)=32),
 head bytea NOT NULL CHECK(octet_length(head) BETWEEN 2 AND 4096),
 identity_verified_at timestamptz NOT NULL CHECK(isfinite(identity_verified_at)),
 released_at timestamptz NOT NULL CHECK(isfinite(released_at)),
 PRIMARY KEY(instance,boot),
 CHECK((sequence=0)=(record_hash=decode(repeat('0',64),'hex'))),
 CHECK(identity_verified_at<=released_at AND identity_verified_at>=released_at-interval '5 seconds'),
 CHECK(((convert_from(head,'UTF8')::jsonb)->>'instance') IS NOT DISTINCT FROM instance),
 CHECK((((convert_from(head,'UTF8')::jsonb)->>'sequence')::bigint) IS NOT DISTINCT FROM sequence),
 CHECK(((convert_from(head,'UTF8')::jsonb)->>'hash') IS NOT DISTINCT FROM encode(record_hash,'hex')),
 CHECK((released_at>=to_timestamp(((convert_from(head,'UTF8')::jsonb)->>'issued')::double precision)
 AND released_at<to_timestamp(((convert_from(head,'UTF8')::jsonb)->>'expires')::double precision)) IS TRUE),
 CHECK(((((convert_from(head,'UTF8')::jsonb)->>'v')::integer)=1) IS TRUE)
);
ALTER TABLE public.recovery_journal_boot_anchors ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_journal_boot_anchors FORCE ROW LEVEL SECURITY;
CREATE POLICY anchor_owner ON public.recovery_journal_boot_anchors USING(true) WITH CHECK(true);
REVOKE ALL ON public.recovery_journal_boot_anchors FROM PUBLIC;

CREATE FUNCTION public.refuse_recovery_journal_boot_anchor_change() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $anchor$
BEGIN
 IF TG_OP<>'INSERT' OR TG_TABLE_SCHEMA<>'public' OR TG_TABLE_NAME<>'recovery_journal_boot_anchors'
 OR current_user<>session_user THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='a released boot anchor is immutable';
 END IF;
 IF NEW.instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='boot anchor instance scope is unavailable';
 END IF;
 IF NEW.head IS NULL OR octet_length(NEW.head) NOT BETWEEN 2 AND 4096
 OR NEW.record_hash IS NULL OR octet_length(NEW.record_hash)<>32
 OR NEW.released_at IS NULL OR NOT isfinite(NEW.released_at)
 OR NEW.released_at>clock_timestamp() OR NEW.released_at<clock_timestamp()-interval '5 seconds' THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='boot anchor is outside its structural or release bounds';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM ONLY public.recovery_journal_checkpoint c WHERE c.singleton
 AND c.instance=NEW.instance AND c.boot=NEW.boot AND NOT c.blocked AND c.pending_erasure_hash IS NULL
 AND c.sequence=NEW.sequence AND c.record_hash=NEW.record_hash AND c.head=NEW.head
 AND c.identity_verified_at=NEW.identity_verified_at AND c.updated_at=NEW.released_at)
 OR (clock_timestamp()<to_timestamp(((convert_from(NEW.head,'UTF8')::jsonb)->>'expires')::double precision)) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='boot anchor lacks its exact fresh release checkpoint';
 END IF;
 RETURN NEW;
END $anchor$;
REVOKE ALL ON FUNCTION public.refuse_recovery_journal_boot_anchor_change() FROM PUBLIC;
CREATE TRIGGER recovery_boot_anchor_no_rewrite BEFORE INSERT OR UPDATE OR DELETE ON public.recovery_journal_boot_anchors
 FOR EACH ROW EXECUTE FUNCTION public.refuse_recovery_journal_boot_anchor_change();
CREATE TRIGGER recovery_boot_anchor_no_truncate BEFORE TRUNCATE ON public.recovery_journal_boot_anchors
 FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_recovery_journal_boot_anchor_change();
ALTER TABLE public.recovery_journal_boot_anchors ENABLE ALWAYS TRIGGER recovery_boot_anchor_no_rewrite;
ALTER TABLE public.recovery_journal_boot_anchors ENABLE ALWAYS TRIGGER recovery_boot_anchor_no_truncate;
