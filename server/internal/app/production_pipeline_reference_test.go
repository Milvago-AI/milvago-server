package app

const productionPipelineReferenceSQL = `WITH inserted AS (
 INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,model,effort,conversation_id,correlation_id,url,action,characters,labels,policy_revision,collaborator_id,sensitivity,platform_id,decision_reason,files,"user",user_key,detector,catalog_revision,input_tokens,output_tokens,body_bytes,characters_known,session)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,
  (SELECT collaborator_id FROM device_collaborators WHERE device_id=$2 AND bound_at<=$18::timestamptz AND expires_at>$18::timestamptz AND expires_at>now() AND $18::timestamptz >= $39::timestamptz),
  $19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$33
 WHERE NOT EXISTS(SELECT 1 FROM shadow_erased_events erased
 WHERE erased.organization_id=$1 AND erased.device_id=$2 AND erased.event_id=$3)
 ON CONFLICT DO NOTHING RETURNING organization_id,device_id,id
)
 , content_written AS (
 INSERT INTO shadow_content(organization_id,device_id,event_id,encrypted,expires_at,event_occurred_at)
 SELECT organization_id,device_id,id,$31::bytea,$4::timestamptz+make_interval(days=>$32),$4::timestamptz
 FROM inserted WHERE $31::bytea IS NOT NULL AND $4::timestamptz+make_interval(days=>$32)>now() RETURNING event_id
 )
 INSERT INTO dlp_decisions(organization_id,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,occurred_at,expires_at)
 SELECT organization_id,$7,$34::text,device_id,id,$35::text,$36::text,$37::jsonb,$4::timestamptz,$4::timestamptz+make_interval(days=>$38)
 FROM inserted WHERE $34::text IS NOT NULL ON CONFLICT DO NOTHING`
