-- Read-only preparation: inspect parsed rules, including quoted names/includes.
-- These views describe files on disk, not the rules currently loaded by PG.
BEGIN READ ONLY;
SET LOCAL search_path=pg_catalog;
SET LOCAL statement_timeout='5s';
SET LOCAL lock_timeout='500ms';
DO $backup_auth$
DECLARE
  map_count integer;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper)
     OR pg_catalog.current_setting('server_version_num')::integer NOT BETWEEN 180000 AND 189999 THEN
    RAISE EXCEPTION 'Backup authentication preparation requires a PostgreSQL 18 administrator';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_hba_file_rules WHERE error IS NOT NULL)
     OR EXISTS (SELECT 1 FROM pg_catalog.pg_ident_file_mappings WHERE error IS NOT NULL) THEN
    RAISE EXCEPTION 'Existing PostgreSQL authentication files contain invalid rules';
  END IF;
  SELECT count(*) INTO map_count FROM pg_catalog.pg_ident_file_mappings
  WHERE map_name='milvago_backup_os';
  IF map_count>1 OR (map_count=1 AND NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_ident_file_mappings
    WHERE map_name='milvago_backup_os' AND sys_name='postgres' AND pg_username='milvago_backup'
  )) THEN
    RAISE EXCEPTION 'Reserved backup authentication map has unexpected identities';
  END IF;
END
$backup_auth$;
COMMIT;
