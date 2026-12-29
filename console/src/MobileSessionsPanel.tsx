import { useContext, useState } from "react";
import type { MobileSession } from "./api";
import { Context, DateValue, ErrorNotice, Icon, ResourceView, readOnly, useMutation, useResource, useText } from "./ui";

/** Phones signed in with this account. Absent while there is none. */
export function MobileSessionsPanel() {
  const t = useText();
  const { session } = useContext(Context);
  const resource = useResource<{ items: MobileSession[] }>("/api/profile/mobile-sessions");
  const mutation = useMutation();
  const [confirming, setConfirming] = useState<string>();
  if (!resource.error && !mutation.error && !resource.data?.items.length) return null;
  async function signOut(id: string) {
    try {
      await mutation.run(`/api/profile/mobile-sessions/${encodeURIComponent(id)}`, "DELETE");
      setConfirming(undefined);
      resource.reload();
    } catch {
      /* rendered by the ErrorNotice below */
    }
  }
  return (
    <section className="panel table-panel">
      <div className="section-heading">
        <div>
          <h2>{t("mobileDevices")}</h2>
          <p>{t("mobileDevicesHelp")}</p>
        </div>
      </div>
      <ErrorNotice error={mutation.error} />
      <ResourceView resource={resource}>
        {(data) => (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t("name")}</th>
                  <th>{t("mobileSignedInOn")}</th>
                  <th>{t("lastUsed")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.items.map((phone) => (
                  <tr key={phone.id}>
                    <td className="nowrap">
                      <strong>{phone.name || t("unnamedDevice")}</strong>
                    </td>
                    <td><DateValue value={phone.created_at} /></td>
                    <td><DateValue value={phone.last_used_at} /></td>
                    <td>
                      <div className="row-actions">
                        {confirming === phone.id ? (
                          <>
                            <button type="button" className="button secondary small" onClick={() => setConfirming(undefined)}>
                              {t("cancel")}
                            </button>
                            <button type="button" className="button danger small" disabled={mutation.pending} onClick={() => signOut(phone.id)}>
                              {t("confirmRevocation")}
                            </button>
                          </>
                        ) : (
                          <button type="button" className="button danger small" disabled={mutation.pending || readOnly(session)} onClick={() => setConfirming(phone.id)}>
                            <Icon name="trash" />
                            {t("revoke")}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </ResourceView>
    </section>
  );
}
