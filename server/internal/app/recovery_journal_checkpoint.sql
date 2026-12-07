CREATE TABLE IF NOT EXISTS public.recovery_journal_checkpoint (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 instance text NOT NULL UNIQUE CHECK(instance ~ '^[0-9a-f]{32}$'),
 sequence bigint NOT NULL CHECK(sequence>=0),
 record_hash bytea NOT NULL CHECK(octet_length(record_hash)=32),
 boot text NOT NULL CHECK(boot ~ '^[0-9a-f]{32}$'),
 blocked boolean NOT NULL,
 identity_verified_at timestamptz CHECK(isfinite(identity_verified_at)),
 head bytea CHECK(octet_length(head) BETWEEN 2 AND 65536),
 updated_at timestamptz NOT NULL CHECK(isfinite(updated_at)),
 CHECK((sequence=0)=(record_hash=decode(repeat('0',64),'hex')))
);
-- Extend the existing singleton under the offline state migration. If the
-- column is already present, the catalog contract below the migration must
-- confirm its exact shape; do not repair a weakened constraint silently.
DO $pending_erasure$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_attribute
  WHERE attrelid='public.recovery_journal_checkpoint'::regclass AND attname='pending_erasure_hash' AND NOT attisdropped) THEN
  ALTER TABLE ONLY public.recovery_journal_checkpoint
   ADD COLUMN pending_erasure_hash bytea,
   ADD CONSTRAINT recovery_checkpoint_pending_erasure CHECK(pending_erasure_hash IS NULL OR
    (octet_length(pending_erasure_hash)=32 AND blocked AND identity_verified_at IS NULL AND head IS NULL));
 END IF;
END $pending_erasure$;
ALTER TABLE public.recovery_journal_checkpoint ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_journal_checkpoint FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS instance_scope ON public.recovery_journal_checkpoint;
CREATE POLICY instance_scope ON public.recovery_journal_checkpoint
 USING(instance=nullif(current_setting('milvago.recovery_instance',true),''))
 WITH CHECK(instance=nullif(current_setting('milvago.recovery_instance',true),''));
REVOKE ALL ON public.recovery_journal_checkpoint FROM PUBLIC;
