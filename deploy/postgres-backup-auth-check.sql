-- Validate staged files before reload. Real login probes are still required.
BEGIN READ ONLY;
SET LOCAL search_path=pg_catalog;
SET LOCAL statement_timeout='5s';
SET LOCAL lock_timeout='500ms';
DO $backup_auth$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper)
     OR pg_catalog.current_setting('server_version_num')::integer NOT BETWEEN 190000 AND 199999 THEN
    RAISE EXCEPTION 'Backup authentication validation requires a PostgreSQL 19 administrator';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_hba_file_rules WHERE error IS NOT NULL)
     OR EXISTS (SELECT 1 FROM pg_catalog.pg_ident_file_mappings WHERE error IS NOT NULL)
     OR (SELECT count(*) FROM pg_catalog.pg_ident_file_mappings WHERE map_name='milvago_backup_os')<>1
     OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_ident_file_mappings
       WHERE map_name='milvago_backup_os' AND sys_name='postgres' AND pg_username='milvago_backup'
     ) THEN
    RAISE EXCEPTION 'Backup authentication files contain invalid or ambiguous identities';
  END IF;
  IF EXISTS (
    SELECT 1 FROM (VALUES
      (1,'local',ARRAY['milvago']::text[],NULL::text,NULL::text,'peer',ARRAY['map=milvago_backup_os']::text[]),
      (2,'local',ARRAY['all']::text[],NULL::text,NULL::text,'reject',ARRAY[]::text[]),
      (3,'host',ARRAY['all']::text[],'0.0.0.0','0.0.0.0','reject',ARRAY[]::text[]),
      (4,'host',ARRAY['all']::text[],'::','::','reject',ARRAY[]::text[])
    ) AS expected(position,kind,databases,address,netmask,method,options)
    LEFT JOIN pg_catalog.pg_hba_file_rules actual ON actual.rule_number=expected.position
    WHERE actual.rule_number IS NULL OR actual.type IS DISTINCT FROM expected.kind
      OR actual.database IS DISTINCT FROM expected.databases
      OR actual.user_name IS DISTINCT FROM ARRAY['milvago_backup']::text[]
      OR actual.address IS DISTINCT FROM expected.address
      OR actual.netmask IS DISTINCT FROM expected.netmask
      OR actual.auth_method IS DISTINCT FROM expected.method
      OR coalesce(actual.options,ARRAY[]::text[]) IS DISTINCT FROM expected.options
  ) THEN
    RAISE EXCEPTION 'Backup authentication rules must precede generic login rules';
  END IF;
END
$backup_auth$;
COMMIT;
