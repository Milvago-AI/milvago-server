import { ObjectDrawer, ObjectDrawerClose } from "./ObjectDrawer";
import { useContext, useState } from "react";
import type { SubmitEvent } from "react";
import { ApiError } from "./api";
import type { Role, RoleMember, RoleMembersResponse } from "./api";
import type { TranslationKey } from "./locales/en";
import {
  useText,
  useResource,
  useMutation,
  ResourceView,
  ErrorNotice,
  Notice,
  Dialog,
  Icon,
  Context,
  can,
  canManage,
} from "./ui";
import type { Translate } from "./ui";

type AccessInfo = {id:string; category:string; api_key:boolean; requires?:string[]; fresh_mfa:boolean};
type RolesResponse = { templates?:Record<string,string[]>;metadata?:AccessInfo[]; items: Role[]; catalog: string[] };

const permissionLabels: Record<string, TranslationKey> = {
  "discovery.read": "access_discovery_read",
  "discovery.manage": "access_discovery_manage",
  "discovery.catalog.manage": "access_discovery_catalog_manage",
  "discovery.run": "access_discovery_run",
  "conversations.read": "access_conversations_read",
  "cartography.read": "access_cartography_read",
  "exports.create": "access_exports_create",
  "reports.export": "access_reports_export",
  "history.query": "access_history_query",
  "filters.share": "access_filters_share",
  "devices.enroll": "access_devices_enroll",
  "devices.approve": "access_devices_approve",
  "devices.revoke": "access_devices_revoke",
  "devices.delete": "access_devices_delete",
  "devices.assign_group": "access_devices_assign_group",
  "groups.read": "access_groups_read",
  "groups.manage": "access_groups_manage",
  "policy.read": "access_policy_read",
  "dlp.read": "access_dlp_read",
  "dlp.manage": "access_dlp_manage",
  "dlp.publish": "access_dlp_publish",
  "dlp.decisions.read": "access_dlp_decisions_read",
  "governance.read": "access_governance_read",
  "governance.manage": "access_governance_manage",
  "members.invite": "access_members_invite",
  "members.remove": "access_members_remove",
  "members.assign_role": "access_members_assign_role",
  "members.update_language": "access_members_update_language",
  "roles.read": "access_roles_read",
  "ldap.manage": "access_ldap_manage",
  "sso.manage": "access_sso_manage",
  "privacy.read": "access_privacy_read",
  "privacy.manage": "access_privacy_manage",
  "retention.read": "access_retention_read",
  "retention.manage": "access_retention_manage",
  "identity.rotate": "access_identity_rotate",
  "installers.download": "access_installers_download",
  "deployment_keys.read": "access_deployment_keys_read",
  "deployment_keys.rotate": "access_deployment_keys_rotate",
  "deployment_keys.revoke": "access_deployment_keys_revoke",
  "apikeys.create": "access_apikeys_create",
  "apikeys.audit": "access_apikeys_audit",
  "apikeys.revoke": "access_apikeys_revoke",
  "analyst": "access_analyst",
  "dlp": "access_dlp",
  "dpo": "access_dpo",
  "auditor": "access_auditor",
  "technician": "access_technician",
  "governance": "access_governance",
  "deployment": "access_deployment",
  "management": "access_management",
  "reporter": "access_reporter",
  "template": "access_template",
  "compare": "access_compare",
  "copy": "access_copy",
  "effective": "access_effective",
  "requires": "access_requires",
  "inherited": "access_inherited",
  "publish": "access_publish",
  "saved": "access_saved",
  "private": "access_private",
  "rebase": "access_rebase",
  "overview.read": "permOverviewRead",
  "events.read": "permEventsRead",
  "devices.read": "permDevicesRead",
  "devices.manage": "permDevicesManage",
  "members.read": "permMembersRead",
  "members.manage": "permMembersManage",
  "roles.manage": "permRolesManage",
  "observability.manage": "permObservabilityManage",
  "settings.manage": "permSettingsManage",
  "policy.manage": "permPolicyManage",
  "ai.governance.approve": "permAIGovernanceApprove",
  "installers.manage": "permInstallersManage",
  "content.read": "permContentRead",
  "content.purge": "permContentPurge",
  "audit.read": "permAuditRead",
  "organizations.manage": "permOrganizationsManage",
  "directory.manage": "permDirectoryManage",
  "reports.aggregate": "permReportsAggregate",
  "identity.reveal": "permIdentityReveal",
  "identity.erase": "permIdentityErase",
};

/** Shared with the API keys panel so the two never disagree on a wording. */
export function permLabel(t: Translate, key: string) {
  const label = permissionLabels[key];
  return label ? t(label) : key;
}

export function RolesPanel() {
  const resource = useResource<RolesResponse>("/api/roles");
  // The success message lives above the ResourceView: a reload clears the data,
  // which unmounts the children and would take any message held there with it.
  const [saved, setSaved] = useState("");
  return (
    <>
      {saved && (
        <output className="notice success">
          <Icon name="check" />
          {saved}
        </output>
      )}
      <ResourceView resource={resource}>
        {(data) => <RolesEditor data={data} reload={resource.reload} setSaved={setSaved} />}
      </ResourceView>
    </>
  );
}

function RolesEditor({
  data,
  reload,
  setSaved,
}: Readonly<{
  data: RolesResponse;
  reload: () => void;
  setSaved: (message: string) => void;
}>) {
  const t = useText();
  const { session } = useContext(Context);
  const manage = can(session, "roles.manage");
  const ownRole = session.organization.role;
  const [search,setSearch]=useState("");const [compare,setCompare]=useState(""); const reference=data.items.find(r=>r.name===compare);
  const [editing, setEditing] = useState<{ role?: Role;copy?:Role } | null>(null);
  const [inUse, setInUse] = useState<Role | null>(null);
  const mutation = useMutation();

  async function remove(role: Role) {
    setSaved("");
    try {
      await mutation.run(`/api/roles/${encodeURIComponent(role.name)}`, "DELETE",{revision:role.revision});
      setSaved(t("roleDeleted"));
      reload();
    } catch (error) {
      // A role still held by members cannot be deleted. Show who holds it so the
      // administrator can reassign or remove them without leaving the page.
      if (error instanceof ApiError && error.code === "role_in_use") {
        mutation.clear();
        setInUse(role);
      }
      /* Otherwise displayed via mutation.error below. */
    }
  }

  return (
    <div className="panel">
      <div className="section-heading">
        <h2>{t("rolesAndPermissions")}</h2><label>{t("search")}<input type="search" value={search} onChange={e=>setSearch(e.target.value)}/></label><label>{t("access_compare")}<select value={compare} onChange={e=>setCompare(e.target.value)}><option value="">—</option>{data.items.map(r=><option key={r.name} value={r.name}>{r.name}</option>)}</select></label>
        {manage && (
          <button className="button primary" onClick={() => { setSaved(""); mutation.clear(); setEditing({}); }}>
            <Icon name="plus" />
            {t("newRole")}
          </button>
        )}
      </div>
      <ErrorNotice error={mutation.error} />
      <table>
        <thead>
          <tr>
            <th>{t("role")}</th>
            <th>{t("permissions2")}</th>
            <th>{t("actions")}</th>
          </tr>
        </thead>
        <tbody>
          {data.items.filter(r=>[r.name,...r.permissions.map(p=>permLabel(t,p))].join(" ").toLowerCase().includes(search.trim().toLowerCase())).map((role) => (
            <tr key={role.name}>
              <td>
                <span className="role-badge">{role.name==="reporter"?t("access_reporter"):role.name}</span> {role.count!==undefined&&<small> · {t("members")} ({role.count})</small>}{manage&&<button className="button secondary small" onClick={()=>setEditing({copy:role})}>{t("access_copy")}</button>}
                {role.builtin && <span className="badge"> {t("builtIn")}</span>}
              </td>
              {/* A list of translated labels: it should wrap between them, never
                  inside one. Spanish and Portuguese labels are long enough to be
                  shredded mid-word at 390px where the French ones fit. */}
              <td className="keep-words">
                {role.builtin && role.name==="owner"
                  ? t("all")
                  : role.permissions.map((p) => permLabel(t, p)).join(", ")}{reference&&<div>{role.permissions.filter(p=>!reference.permissions.includes(p)).map(p=><div key={p}>+ {permLabel(t,p)}</div>)}{reference.permissions.filter(p=>!role.permissions.includes(p)).map(p=><div key={p}>− {permLabel(t,p)}</div>)}</div>}
              </td>
              <td>
                <RoleActionsCell
                  role={role}
                  manage={manage}
                  ownRole={ownRole}
                  onEdit={() => { setSaved(""); mutation.clear(); setEditing({ role }); }}
                  onRemove={() => remove(role)}
                />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {editing && (
        <RoleDialog
          catalog={data.catalog}
          existing={editing.role} copy={editing.copy} templates={data.templates} metadata={data.metadata}
          taken={data.items.map((r) => r.name)}
          close={() => setEditing(null)}
          done={(message) => { setSaved(message); setEditing(null); reload(); }}
        />
      )}
      {inUse && (
        <RoleInUseDialog
          role={inUse}
          roles={data.items}
          close={() => setInUse(null)}
          deleted={() => { setInUse(null); setSaved(t("roleDeleted")); reload(); }}
        />
      )}
    </div>
  );
}

function RoleActionsCell({
  role,
  manage,
  ownRole,
  onEdit,
  onRemove,
}: Readonly<{
  role: Role;
  manage: boolean;
  ownRole: string;
  onEdit: () => void;
  onRemove: () => void;
}>) {
  const t = useText();
  if (role.builtin) {
    return (
      <span className="muted readonly-cell">
        <Icon name="lock" />
        {t("readOnly2")}
      </span>
    );
  }
  if (!manage) return <span className="muted">—</span>;
  return (
    <div className="row-actions">
      <button className="button secondary small" onClick={onEdit}>
        <Icon name="settings" />
        {t("edit")}
      </button>
      <button
        className="button danger small"
        disabled={role.name === ownRole}
        title={role.name === ownRole ? t("youCannotDeleteTheRoleYou") : undefined}
        onClick={onRemove}
      >
        <Icon name="trash" />
        {t("delete")}
      </button>
    </div>
  );
}

/**
 * Shown when deleting a role is refused because members still hold it: it lists
 * those members and offers the two ways out — reassign to another role, or
 * remove the member's access — then lets the deletion be retried.
 */
function RoleInUseDialog({
  role,
  roles,
  close,
  deleted,
}: Readonly<{
  role: Role;
  roles: Role[];
  close: () => void;
  deleted: () => void;
}>) {
  const t = useText();
  const { session } = useContext(Context);
  const holders = useResource<RoleMembersResponse>(
    `/api/roles/${encodeURIComponent(role.name)}/members`,
  );
  const mutation = useMutation();
  const manageMembers = canManage(session);
  const replacements = roles.map((r) => r.name).filter((name) => name !== role.name);
  const [target, setTarget] = useState<Record<string, string>>({});

  async function reassign(member: RoleMember) {
    const next = target[member.id] ?? replacements[0];
    if (!next) return;
    try {
      await mutation.run(`/api/members/${member.id}/role`, "PUT", { role: next });
      holders.reload();
    } catch {
      /* Displayed via mutation.error below. */
    }
  }

  async function detach(member: RoleMember) {
    try {
      await mutation.run(`/api/members/${member.id}`, "DELETE", member.membership_generation ? { generation: member.membership_generation } : undefined);
      holders.reload();
    } catch {
      /* Displayed via mutation.error below. */
    }
  }

  async function retryDelete() {
    try {
      await mutation.run(`/api/roles/${encodeURIComponent(role.name)}`, "DELETE",{revision:role.revision});
      deleted();
    } catch {
      /* Displayed via mutation.error below. */
    }
  }

  return (
    <Dialog title={t("roleHeldByMembers")} close={close}>
      <div className="dialog-body">
        <Notice tone="warning">
          {t("theRole0CannotBeDeleted", [role.name])}
        </Notice>
        {!manageMembers && (
          <Notice tone="warning">
            {t("youCannotManageMembersAskA")}
          </Notice>
        )}
        <ErrorNotice error={mutation.error} />
        <ResourceView resource={holders}>
          {(data) =>
            data.items.length === 0 ? (
              <p className="muted">{t("noMemberHoldsThisRoleAny")}</p>
            ) : (
              <>
                <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>{t("member")}</th>
                      <th>{t("emailAddress")}</th>
                      <th>{t("actions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((member) => (
                      <tr key={member.id}>
                        <td>
                          <strong>{member.display_name || "—"}</strong>
                        </td>
                        <td>{member.email}</td>
                        <td>
                          {manageMembers && member.id !== session.user.id ? (
                            <div className="row-actions">
                              <select
                                aria-label={t("newRoleFor0", [member.email])}
                                value={target[member.id] ?? replacements[0] ?? ""}
                                onChange={(e) => setTarget((current) => ({ ...current, [member.id]: e.target.value }))}
                              >
                                {replacements.map((name) => (
                                  <option key={name} value={name}>
                                    {name}
                                  </option>
                                ))}
                              </select>
                              <button
                                className="button secondary small"
                                disabled={mutation.pending || replacements.length === 0}
                                onClick={() => reassign(member)}
                              >
                                <Icon name="shield" />
                                {t("reassign")}
                              </button>
                              <button
                                className="button danger small"
                                disabled={mutation.pending}
                                onClick={() => detach(member)}
                              >
                                <Icon name="trash" />
                                {t("removeAccess")}
                              </button>
                            </div>
                          ) : (
                            <span
                              className="muted readonly-cell"
                              title={
                                member.id === session.user.id
                                  ? t("thisIsYouYouCannotChange")
                                  : t("readOnly")
                              }
                            >
                              <Icon name="lock" />
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                </div>
                {data.total > data.items.length && (
                  <p className="muted">
                    {t("n0MembersHoldThisRoleThe", [data.total, data.items.length])}
                  </p>
                )}
              </>
            )
          }
        </ResourceView>
        <div className="dialog-actions">
          <button type="button" className="button secondary" onClick={close}>
            {t("close")}
          </button>
          <button
            type="button"
            className="button danger"
            disabled={mutation.pending || holders.data === undefined || holders.data.total > 0}
            title={
              holders.data && holders.data.total > 0
                ? t("membersStillHoldThisRole")
                : undefined
            }
            onClick={retryDelete}
          >
            <Icon name="trash" />
            {t("deleteRole")}
          </button>
        </div>
      </div>
    </Dialog>
  );
}

function RoleDialog({ copy,templates,metadata,
  catalog,
  existing,
  taken,
  close,
  done,
}: Readonly<{
  catalog: string[];
  existing?: Role; copy?:Role; templates?:NonNullable<RolesResponse["templates"]>;metadata?:AccessInfo[];
  taken: string[];
  close: () => void;
  done: (message: string) => void;
}>) {
  const t = useText();
  const mutation = useMutation();
  const [name, setName] = useState(existing?.name ?? "");
  // A role saved before roles.manage left the catalog may still carry it: keep
  // only what the server accepts, or saving the role would be refused.
  const [permissions, setPermissions] = useState<string[]>(
    () => (existing??copy)?.permissions.filter((p) => catalog.includes(p)) ?? [],
  );
  const isNew = !existing; const [search,setSearch]=useState(""); const needed=Array.from(new Set(metadata?.filter(item=>permissions.includes(item.id)).flatMap(item=>item.requires??[])??[])).filter(p=>!permissions.includes(p)); const visible=catalog.filter(p=>(p+" "+permLabel(t,p)).toLowerCase().includes(search.trim().toLowerCase()));

  function toggle(permission: string, on: boolean) {
    setPermissions((current) =>
      on ? [...new Set([...current, permission])] : current.filter((p) => p !== permission),
    );
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    try {
      if (isNew) {
        await mutation.run("/api/roles", "POST", { name: name.trim(), permissions });
      } else {
        await mutation.run(`/api/roles/${encodeURIComponent(existing!.name)}`, "PUT", { permissions,revision:existing!.revision });
      }
      done(t("roleSaved"));
    } catch {
      /* Displayed via mutation.error below. */
    }
  }

  const duplicate = isNew && taken.includes(name.trim());
  return (
    <ObjectDrawer dirty={name!==(existing?.name??"")||JSON.stringify(permissions)!==JSON.stringify(existing?.permissions??[])} title={isNew ? t("newRole") : t("editRole")} close={close}>
      <form onSubmit={save}>
        {isNew ? (
          <label>
            {t("roleName")}
            <input required maxLength={60} value={name} onChange={(e) => setName(e.target.value)} />
          </label>
        ) : (
          <p>
            <span className="role-badge">{existing!.name}</span>
          </p>
        )}
        {duplicate && <Notice tone="warning">{t("thisNameIsAlreadyUsed")}</Notice>}
        <fieldset disabled={mutation.pending}>
          <legend>{t("permissions2")}</legend>
          {isNew&&templates&&<label>{t("access_template")}<select defaultValue="" onChange={e=>setPermissions(templates[e.target.value]??[])}><option value="">—</option>{Object.keys(templates).map(k=><option value={k} key={k}>{permLabel(t,k)}</option>)}</select></label>}<label>{t("search")}<input type="search" value={search} onChange={e=>setSearch(e.target.value)}/></label>{needed.length>0&&<Notice tone="warning">{t("access_requires")} {needed.map(p=>permLabel(t,p)).join(", ")} <button className="button secondary" type="button" onClick={()=>setPermissions([...permissions,...needed])}>+ {t("permissions2")}</button></Notice>}{Array.from(new Set(visible.map(p=>p.split(".")[0]))).map(group=><fieldset key={group}><legend>{group} · {permissions.filter(p=>p.startsWith(group+".")).length}/{catalog.filter(p=>p.startsWith(group+".")).length}</legend>{visible.filter(p=>p.startsWith(group+".")).map((permission) => (
            <label className="checkbox-label" key={permission}>
              <input
                type="checkbox"
                checked={permissions.includes(permission)}
                onChange={(e) => toggle(permission, e.target.checked)}
              />
              <span>{permLabel(t, permission)} {metadata?.find(p=>p.id===permission)?.fresh_mfa&&<strong> · MFA</strong>} {metadata?.find(p=>p.id===permission)?.api_key===false&&<small> · {t("access_private")}</small>}</span>
            </label>
          ))}</fieldset>)}
        </fieldset>
        <ErrorNotice error={mutation.error} />
        <div className="dialog-actions">
          <ObjectDrawerClose/><button type="submit" className="button primary" disabled={mutation.pending || needed.length>0 || (isNew && (!name.trim() || duplicate))}>
            {mutation.pending ? t("saving") : t("save")}
          </button>
        </div>
      </form>
    </ObjectDrawer>
  );
}

export function EffectiveAccess({user}:Readonly<{user?:string}>) {
 const t=useText(); const [open,setOpen]=useState(false);
 return <><button className="button secondary small" onClick={()=>setOpen(true)} type="button">{t("access_effective")}</button>{open&&<ObjectDrawer dirty={false} title={t("access_effective")} close={()=>setOpen(false)}><AccessView user={user}/><ObjectDrawerClose/></ObjectDrawer>}</>
}
function AccessView({user}:Readonly<{user?:string}>){
 const t=useText(); const {session}=useContext(Context)
 const data=useResource<{permissions:string[];source:string;role:string;inherited:boolean;aggregate_only:boolean}>(user?"/api/members/"+encodeURIComponent(user)+"/permissions":"/api/profile/permissions");
 const catalog=useResource<AccessInfo[]>("/api/permissions/catalog");
 return <ResourceView resource={data}>{d=><><h3>{d.role}</h3>{d.inherited&&<p>{t("access_inherited")} {session.organizations.find(o=>o.id===d.source)?.name??d.source}</p>}{d.aggregate_only&&<Notice>{t("reports")}</Notice>}<ul>{d.permissions.map(p=><li key={p}>{permLabel(t,p)} {catalog.data?.find(it=>it.id===p)?.fresh_mfa&&" · MFA"}</li>)}</ul></>}</ResourceView>
}
