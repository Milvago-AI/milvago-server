package app

const ingestPipelineSignature = "public.ingest_pipeline_fact(uuid,uuid,uuid,timestamp with time zone,text,text,text,text,text,text,text,text,text,text,integer,jsonb,bigint,timestamp with time zone,text,text,text,jsonb,text,text,text,bigint,bigint,bigint,bigint,boolean,bytea,integer,text,text,text,text,jsonb,integer,timestamp with time zone)"

const ingestPipelineCallSQL = `SELECT public.ingest_pipeline_fact($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,$39)`
