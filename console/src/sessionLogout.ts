import type { Session } from "./api";

// Tabs share the session cookie, but each has its own copy of rendered data.
// This signal can only discard state. It never authenticates or redirects a tab.
const channelName = "milvago.session.end";
const signal = "logout";

export function listenForLogout(clear: () => void) {
  let channel: BroadcastChannel | undefined;
  try {
    channel = new BroadcastChannel(channelName);
    channel.onmessage = event => {
      if (event.data === signal) clear();
    };
  } catch {
    // Older browsers can still receive storage events.
  }
  const receive = (event: StorageEvent) => {
    if (event.key === channelName && event.newValue === signal) clear();
  };
  window.addEventListener("storage", receive);
  const detach = () => {
    window.removeEventListener("storage", receive);
    if (channel) {
      channel.onmessage = null;
      channel.close();
    }
  };
  return { detach, connected: !!channel };
}

export function notifyLogout() {
  // Neither a storage policy nor an unavailable channel should interrupt
  // the identity provider's logout redirect. Never persist session details.
  try {
    const channel = new BroadcastChannel(channelName);
    try {
      channel.postMessage(signal);
    } finally {
      channel.close();
    }
  } catch {
    // Storage below also works without BroadcastChannel.
  }
  try {
    localStorage.setItem(channelName, signal);
    localStorage.removeItem(channelName);
  } catch {
    // Storage can be disabled or full.
  }
}

// With no broadcast channel, local storage may also be unavailable. Keep the
// existing form state mounted but hide it until this exact session is confirmed.
// Never adopt a different user's session from another tab's cookie.
export function guardTabReturn(session: Session, clear: () => void) {
  const hidden = document.body.hidden;
  let active: AbortController | undefined;
  let timer: number | undefined;
  const cancel = () => {
    window.clearTimeout(timer);
    active?.abort();
    active = undefined;
  };
  const check = async () => {
    if (document.hidden) {
      cancel();
      document.body.hidden = true;
      return;
    }
    if (active) return;
    document.body.hidden = true;
    const controller = new AbortController();
    active = controller;
    timer = window.setTimeout(() => {
      cancel();
      clear();
    }, 10000);
    try {
      const response = await fetch("/api/session", {
        cache: "no-store", credentials: "same-origin", redirect: "error", signal: controller.signal,
      });
      const current: Session | null = response.ok ? await response.json() : null;
      if (controller.signal.aborted) return;
      if (!current || !current.csrf_token || current.csrf_token !== session.csrf_token ||
          current.user.id !== session.user.id || current.organization.id !== session.organization.id ||
          current.edition !== session.edition) {
        clear();
        return;
      }
      document.body.hidden = hidden;
    } catch {
      if (!controller.signal.aborted) clear();
    } finally {
      if (active === controller) cancel();
    }
  };
  if (document.hidden) document.body.hidden = true;
  window.addEventListener("focus", check);
  document.addEventListener("visibilitychange", check);
  return () => {
    cancel();
    window.removeEventListener("focus", check);
    document.removeEventListener("visibilitychange", check);
    document.body.hidden = hidden;
  };
}
