import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

const message = 'Runtime readiness was not established; keep ingress closed.';
export async function waitForRuntimeReady({ fetcher = fetch, timeoutMs = 120000, now = Date.now,
  pause = ms => new Promise(done => setTimeout(done, ms)) } = {}) {
  if (typeof fetcher !== 'function' || typeof now !== 'function' || typeof pause !== 'function'
      || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 120000) throw Error(message);
  const deadline = now() + timeoutMs;
  while (now() < deadline) {
    let response;
    try {
      response = await fetcher('http://127.0.0.1:4020/readyz', {
        redirect: 'error', signal: AbortSignal.timeout(Math.max(1, Math.min(5000, deadline - now()))),
      });
    } catch { /* The owned API may still be binding its listener. */ }
    if (response?.status === 200) {
      const chunks = []; let size = 0;
      try {
        for await (const chunk of response.body ?? []) {
          size += chunk.length;
          if (size > 256) throw Error(message);
          chunks.push(chunk);
        }
        const text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, size));
        const value = JSON.parse(text);
        if (value && Object.getPrototypeOf(value) === Object.prototype && Object.keys(value).join(',') === 'status'
            && value.status === 'ready' && text.trim() === JSON.stringify(value)) return;
        throw Error(message);
      } finally { for (const chunk of chunks) chunk.fill(0); }
    }
    await response?.body?.cancel();
    if (response && ![502, 503, 504].includes(response.status)) throw Error(message);
    await pause(Math.min(250, Math.max(1, deadline - now())));
  }
  throw Error(message);
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { if (process.argv.length !== 2) throw Error(message); await waitForRuntimeReady(); }
  catch { process.stderr.write(message + '\n'); process.exitCode = 1; }
}
