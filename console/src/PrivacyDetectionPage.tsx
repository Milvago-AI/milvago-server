import { VaultPanel } from "./VaultPanel";
import { PublisherPanel } from "./PublisherPanel";
import { DetectionCatalog } from "./DetectionCatalog";
import { useContext, useState } from "react";
import type { SubmitEvent } from "react";
import { AliasRotation } from "./AliasRotation";
import { Card, can, Context, Empty, ErrorNotice, Notice, ResourceView, useMutation, useResource, useText } from "./ui";
import type { TranslationKey } from "./locales/en";
import type { Session } from "./api";
export type PrivacyConfig = {pseudonymous:boolean;aggregate_only:boolean;k_anonymity:number;identity_link_days:number;lock_descendants:boolean;retention_justification:string;team_claim:string;discovery_enabled:boolean;ignored_domains:string[];auto_catalog:boolean;share_health:boolean;share_fleet:boolean};
export type Privacy={config:PrivacyConfig;revision:number;locked_by?:string};
type Health={items:{provider:string;state:string;catalog_revision:number;devices:number;network_prompts:number;dom_prompts:number}[];window_hours:number;thresholds:{min_devices:number;dom_ratio_percent:number};transport:{state:string;devices_reporting:number;devices_approved:number}};
// Shared by the diagnostic table and the banner so the two never name the same state
// differently; the detector verdicts themselves are computed server-side.
const detectionStates:Record<string,TranslationKey>={dom_only:"detectionDOMOnly",no_transport:"detectionNoTransport",partial:"detectionPartialTransport",degraded_dom:"detectionDegraded",suspect:"detectionSuspect",insufficient_data:"reportsInsufficientData",ok:"detectionHealthy"};
export function PrivacyPanel(){const r=useResource<Privacy>("/api/privacy"),{session}=useContext(Context);return <><ResourceView resource={r}>{v=><fieldset disabled={!can(session,"privacy.manage")&&!session.demo_read_only}><PrivacyForm key={v.revision} value={v} reload={r.reload}/><PublisherSharingForm key={`publisher-${v.revision}`} value={v} reload={r.reload}/></fieldset>}</ResourceView>{can(session,"settings.manage")&&<VaultPanel key={session.organization.id} organization={session.organization.id}/> }{can(session,"identity.rotate")&&<AliasRotation done={r.reload}/ >}</>}
export function PrivacyForm({value,reload}:Readonly<{value:Privacy;reload:()=>void}>){
 const t=useText(),{session,refreshSession}=useContext(Context),m=useMutation(),[config,setConfig]=useState(value.config),[reason,setReason]=useState("");
 const set=<K extends keyof PrivacyConfig>(key:K,v:PrivacyConfig[K])=>setConfig(c=>({...c,[key]:v}));
 // Kept apart from the event handler so the second-factor notice can replay exactly
 // what was refused, without the person retyping the reason or the settings.
 async function submit(){if(reason.trim().length<8){return;}try{await m.run("/api/privacy","PUT",{config,revision:value.revision,reason:reason.trim()});window.dispatchEvent(new Event("milvago:privacy-changed"));await refreshSession();reload()}catch{/* Visible server error. */}}
 async function save(e:SubmitEvent){e.preventDefault();await submit()}
 return <Card title={t("privacy")}><form onSubmit={save} className="form-grid"><ErrorNotice error={m.error}/>{value.locked_by&&<Notice tone="warning" title={t("configurationLocked")}/>}
 <PrivacyFields config={config} set={set} locked={!!value.locked_by} edition={session.edition}/>
 <div className="privacy-setting"><label>{t("privacyChangeReason")}<textarea aria-describedby="privacy-help-change-reason" required minLength={8} maxLength={1000} value={reason} onChange={e=>setReason(e.target.value)}/></label><small className="field-help" id="privacy-help-change-reason">{t("privacyChangeReasonHelp")}</small></div>
 <button type="submit" className="button primary" disabled={m.pending||reason.trim().length<8}>{t("save")}</button></form></Card>
}
// The privacy settings themselves, shared by this form and the first-run setup
// wizard, which sets them before any session exists.
export function PrivacyFields({config,set,locked,edition,teamClaim=true}:Readonly<{config:PrivacyConfig;set:<K extends keyof PrivacyConfig>(key:K,v:PrivacyConfig[K])=>void;locked:boolean;edition:Session["edition"];teamClaim?:boolean}>){
 const t=useText();
 const check=(key:"pseudonymous"|"aggregate_only"|"lock_descendants",label:TranslationKey,help:TranslationKey,disabled=false)=><div className="privacy-setting"><label className="checkbox-label"><input type="checkbox" aria-describedby={"privacy-help-"+key} checked={config[key]} disabled={disabled} onChange={e=>set(key,e.target.checked)}/>{t(label)}</label><small className="field-help" id={"privacy-help-"+key}>{t(help)}</small></div>;
 return <>
 {check("pseudonymous","pseudonymous","privacyPseudonymousHelp",locked)}
 {check("aggregate_only","aggregateOnly","privacyAggregateOnlyHelp",locked)}
 <div className="privacy-setting"><label>{t("kAnonymity")}<input type="number" aria-describedby="privacy-help-k" required min={1} max={100} disabled={locked} value={config.k_anonymity} onChange={e=>set("k_anonymity",Number(e.target.value))}/></label><small className="field-help" id="privacy-help-k">{t("privacyKAnonymityHelp")}</small></div>
 <div className="privacy-setting"><label>{t("identityLinkDays")}<input type="number" aria-describedby="privacy-help-identity-days" required min={7} max={1095} disabled={locked} value={config.identity_link_days} onChange={e=>set("identity_link_days",Number(e.target.value))}/></label><small className="field-help" id="privacy-help-identity-days">{t("privacyIdentityLinkDaysHelp")}</small></div>
 {edition==="commercial"&&check("lock_descendants","privacyLockDescendants","privacyLockDescendantsHelp")}
 <div className="privacy-setting"><label>{t("privacyRetentionReason")}<textarea aria-describedby="privacy-help-retention-reason" maxLength={1000} value={config.retention_justification} onChange={e=>set("retention_justification",e.target.value)}/></label><small className="field-help" id="privacy-help-retention-reason">{t("privacyRetentionReasonHelp")}</small></div>
 {teamClaim&&<div className="privacy-setting"><label>{t("privacyTeamClaim")}<input aria-describedby="privacy-help-team-claim" maxLength={100} value={config.team_claim} onChange={e=>set("team_claim",e.target.value)}/></label><small className="field-help" id="privacy-help-team-claim">{t("privacyTeamClaimHelp")}</small></div>}
 </>;
}
export function PublisherSharingForm({value,reload}:Readonly<{value:Privacy;reload:()=>void}>){
 const t=useText(),{session,refreshSession}=useContext(Context),m=useMutation();
 const [choices,setChoices]=useState({auto_catalog:value.config.auto_catalog,share_health:value.config.share_health,share_fleet:value.config.share_fleet});
 const [reason,setReason]=useState("");
 const currentOrg=session.organizations.find(org=>org.id===session.organization.id);
 const rootOrg=session.edition!=="commercial"||!currentOrg?.parent_id;
 async function save(e:SubmitEvent){e.preventDefault();if(reason.trim().length<8){return;}try{
  await m.run("/api/privacy","PUT",{config:{...value.config,...choices},revision:value.revision,reason:reason.trim()});
  window.dispatchEvent(new Event("milvago:privacy-changed"));await refreshSession();reload();
 }catch{/* Visible server error. */}}
 const check=(key:keyof typeof choices,label:TranslationKey,help:TranslationKey)=><div className="privacy-setting"><label className="checkbox-label"><input type="checkbox" aria-describedby={"publisher-help-"+key} checked={choices[key]} onChange={e=>setChoices(c=>({...c,[key]:e.target.checked}))}/>{t(label)}</label><small className="field-help" id={"publisher-help-"+key}>{t(help)}</small></div>;
 return <Card title={t("publisherSharing")}><form onSubmit={save} className="form-grid"><ErrorNotice error={m.error}/>
  {rootOrg&&check("auto_catalog","autoCatalog","autoCatalogHelp")}
  {check("share_health","shareHealth","shareHealthHelp")}
  {check("share_fleet","shareFleet","shareFleetHelp")}
  <Notice>{t("privacyPublisherConsent")}</Notice>
  <div className="privacy-setting"><label>{t("privacyChangeReason")}<textarea aria-describedby="publisher-help-change-reason" required minLength={8} maxLength={1000} value={reason} onChange={e=>setReason(e.target.value)}/></label><small className="field-help" id="publisher-help-change-reason">{t("privacyChangeReasonHelp")}</small></div>
  <button type="submit" className="button primary" disabled={m.pending||reason.trim().length<8}>{t("save")}</button>
 </form>{session.is_instance_owner&&<PublisherPanel/>}</Card>;
}
// The engineer's view of the detectors, kept behind MILVAGO_DEBUG with the editor it
// diagnoses. Its verdicts read in catalogue terms — a network rule that no longer
// matches, selectors the site has renamed — and its real consumer is the publisher
// service, which collects them across consenting fleets to know a site has changed.
// What a customer needs out of it is one sentence, and that is CoverageNotice below.
export function DetectionPanel(){const t=useText(),h=useResource<Health>("/api/detection/health");
 return <><DetectionCatalog/><ResourceView resource={h}>{d=><Card title={t("coverage")}>{/* The state belongs in the title: Notice already wraps its children in a <p>, so a
     <p> passed as a child nested one inside the other. */}
{d.transport&&<Notice tone={d.transport.state==="ok"?"neutral":"warning"} title={detectionStates[d.transport.state]?t(detectionStates[d.transport.state]):t("unknown")}>{t("detectionReporting",[d.transport.devices_reporting,d.transport.devices_approved])}</Notice>}{d.thresholds&&<p>{t("detectionWindow",[d.window_hours])} / {t("detectionThresholds",[d.thresholds.min_devices,d.thresholds.dom_ratio_percent])}</p>}<div className="table-scroll"><table className="privacy-table"><thead><tr><th>{t("service")}</th><th>{t("status")}</th><th>{t("appliedRevision")}</th><th>{t("devices")}</th><th>{t("detectionNetworkPrompts")}</th><th>{t("detectionDOMPrompts")}</th></tr></thead><tbody>{d.items.map(x=><tr key={x.provider+":"+x.catalog_revision}><td>{x.provider}</td><td>{detectionStates[x.state]?t(detectionStates[x.state]):t("unknown")}</td><td>{x.catalog_revision}</td><td>{x.devices}</td><td>{x.network_prompts}</td><td>{x.dom_prompts}</td></tr>)}</tbody></table></div>{!d.items.length&&<Empty title={t("reportsInsufficientData")}/>}</Card>}</ResourceView></>
}
// Ordered worst first. `insufficient_data` and `ok` are deliberately absent: an
// unvisited service is unmeasured, not broken, and neither deserves a banner.
const degradations=["suspect","dom_only","degraded_dom"] as const;
// Says, where the figures are read, that they are incomplete. Without it a fleet that
// stopped capturing looks exactly like a fleet that stopped using AI, and the page
// showing the smaller number gives no hint which one it is.
//
// Mounted only for policy.manage: /api/detection/health demands it, so mounting it for
// anyone else would guarantee a 403 on every render rather than a quieter banner.
export function CoverageNotice(){
 const t=useText(),{session}=useContext(Context),h=useResource<Health>("/api/detection/health");
 const d=h.data;
 if(!d)return null;
 const worst=degradations.find(state=>d.items.some(x=>x.state===state));
 const transport=d.transport&&d.transport.state!=="ok"?d.transport.state:undefined;
 if(!worst&&!transport)return null;
 const affected=worst?d.items.filter(x=>x.state===worst).map(x=>x.provider):[];
 const unique=[...new Set(affected)];
 return <Notice tone="warning" role="status" title={t("coverageIncomplete")} action={session.console_debug?<a className="button small" href="#detection">{t("catalogCoverageDetails")}</a>:undefined}>
  {worst?t("coverageIncompleteServices",[unique.join(", "),t(detectionStates[worst])]):t(detectionStates[transport as string])}
 </Notice>;
}
