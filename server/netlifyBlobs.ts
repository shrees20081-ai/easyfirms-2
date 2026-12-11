import { connectLambda, getStore } from '@netlify/blobs';
import crypto from 'crypto';

export const NETLIFY_VAULT_STORE_NAME = 'easyfirms-vault';

let lambdaBlobsReady = false;
let lastBlobWriteAt = '';
let lastBlobReadAt = '';
let lastBlobError = '';

export interface NetlifyBlobCredentials {
  siteID?: string;
  token?: string;
}

function decodeEnvBlobsContext(): {
  edgeURL?: string;
  uncachedEdgeURL?: string;
  apiURL?: string;
  siteID?: string;
  token?: string;
} {
  try {
    const raw =
      (typeof (globalThis as any).netlifyBlobsContext === 'string' && (globalThis as any).netlifyBlobsContext) ||
      process.env.NETLIFY_BLOBS_CONTEXT ||
      '';
    if (typeof raw === 'string' && raw.trim()) {
      const parsed = JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
      if (parsed && typeof parsed === 'object') {
        return parsed;
      }
    }
    if (typeof (globalThis as any).netlifyBlobsContext === 'object' && (globalThis as any).netlifyBlobsContext !== null) {
      return (globalThis as any).netlifyBlobsContext;
    }
  } catch {
    // ignore malformed context
  }
  return {};
}

export function initNetlifyBlobsFromEvent(event: unknown): boolean {
  if (!event || typeof event !== 'object') return false;
  const ev = event as { blobs?: unknown; headers?: Record<string, string | undefined> };
  if (typeof ev.blobs !== 'string' || !ev.blobs.trim()) return false;
  try {
    const normalizedHeaders: Record<string, string> = {};
    if (ev.headers && typeof ev.headers === 'object') {
      for (const [k, v] of Object.entries(ev.headers)) {
        if (typeof v === 'string') {
          normalizedHeaders[k.toLowerCase()] = v;
        }
      }
    }
    if (!normalizedHeaders['x-nf-site-id']) {
      const envSiteId = String(process.env.NETLIFY_SITE_ID || process.env.SITE_ID || '').trim();
      if (envSiteId) {
        normalizedHeaders['x-nf-site-id'] = envSiteId;
      }
    }
    connectLambda({
      blobs: ev.blobs,
      headers: normalizedHeaders,
    });
    // Preserve optional uncachedEdgeURL / siteID if embedded inside event.blobs JSON
    try {
      const rawDecoded = JSON.parse(Buffer.from(ev.blobs, 'base64').toString('utf8')) as Record<string, unknown>;
      const ctx = decodeEnvBlobsContext();
      let mutated = false;
      if (typeof rawDecoded.uncachedEdgeURL === 'string' && rawDecoded.uncachedEdgeURL && !ctx.uncachedEdgeURL) {
        ctx.uncachedEdgeURL = rawDecoded.uncachedEdgeURL;
        mutated = true;
      }
      if (typeof rawDecoded.siteID === 'string' && rawDecoded.siteID && !ctx.siteID) {
        ctx.siteID = rawDecoded.siteID;
        mutated = true;
      }
      if (mutated) {
        process.env.NETLIFY_BLOBS_CONTEXT = Buffer.from(JSON.stringify(ctx), 'utf8').toString('base64');
      }
    } catch {
      // ignore optional enrichment
    }
    lambdaBlobsReady = true;
    lastBlobError = '';
    return true;
  } catch (err: any) {
    lastBlobError = err?.message || 'Failed to initialize Netlify Blobs Lambda context';
    return false;
  }
}

export function isNetlifyBlobsEnvironmentReady(creds?: NetlifyBlobCredentials): boolean {
  if (lambdaBlobsReady) return true;
  if (typeof process.env.NETLIFY_BLOBS_CONTEXT === 'string' && process.env.NETLIFY_BLOBS_CONTEXT.trim()) {
    const ctx = decodeEnvBlobsContext();
    if (ctx.siteID && ctx.token) return true;
  }
  if (typeof (globalThis as any).netlifyBlobsContext === 'object' && (globalThis as any).netlifyBlobsContext !== null) {
    return true;
  }
  const siteID = String(creds?.siteID || process.env.NETLIFY_SITE_ID || process.env.SITE_ID || '').trim();
  const token = String(creds?.token || process.env.NETLIFY_AUTH_TOKEN || process.env.NETLIFY_API_TOKEN || '').trim();
  return Boolean(siteID && token);
}

function resolveReadConsistency(creds?: NetlifyBlobCredentials): 'strong' | 'eventual' {
  const ctx = decodeEnvBlobsContext();
  if (ctx.edgeURL && !ctx.uncachedEdgeURL) {
    // connectLambda v1 runtime provides edgeURL without uncachedEdgeURL; requesting 'strong' throws BlobsConsistencyError
    return 'eventual';
  }
  if (ctx.uncachedEdgeURL || (!ctx.edgeURL && (ctx.siteID || creds?.siteID || process.env.NETLIFY_SITE_ID || process.env.SITE_ID))) {
    return 'strong';
  }
  return 'eventual';
}

function getBlobsStore(creds?: NetlifyBlobCredentials) {
  const consistency = resolveReadConsistency(creds);
  if (lambdaBlobsReady || process.env.NETLIFY_BLOBS_CONTEXT || (globalThis as any).netlifyBlobsContext) {
    const ctx = decodeEnvBlobsContext();
    const siteID = String(ctx.siteID || creds?.siteID || process.env.NETLIFY_SITE_ID || process.env.SITE_ID || '').trim();
    const token = String(ctx.token || creds?.token || process.env.NETLIFY_AUTH_TOKEN || process.env.NETLIFY_API_TOKEN || '').trim();
    if (siteID && token) {
      return {
        store: getStore({
          name: NETLIFY_VAULT_STORE_NAME,
          consistency,
        }),
        consistency,
      };
    }
  }
  const siteID = String(creds?.siteID || process.env.NETLIFY_SITE_ID || process.env.SITE_ID || '').trim();
  const token = String(creds?.token || process.env.NETLIFY_AUTH_TOKEN || process.env.NETLIFY_API_TOKEN || '').trim();
  if (siteID && token) {
    return {
      store: getStore({
        name: NETLIFY_VAULT_STORE_NAME,
        consistency: 'strong',
        siteID,
        token,
      }),
      consistency: 'strong' as const,
    };
  }
  return null;
}

export async function putNetlifyBlob(
  key: string,
  data: Buffer | string,
  creds?: NetlifyBlobCredentials
): Promise<{ ok: boolean; error?: string }> {
  const resolved = getBlobsStore(creds);
  if (!resolved) {
    return { ok: false, error: 'Netlify Blobs runtime context not active' };
  }
  try {
    const body =
      typeof data === 'string'
        ? data
        : (data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer);
    await resolved.store.set(key, body);
    lastBlobWriteAt = new Date().toISOString();
    lastBlobError = '';
    return { ok: true };
  } catch (err: any) {
    const msg = err?.message || 'Netlify Blobs write failed';
    lastBlobError = msg;
    return { ok: false, error: msg };
  }
}

export async function getNetlifyBlobBuffer(
  key: string,
  creds?: NetlifyBlobCredentials
): Promise<{ buffer: Buffer | null; notFound: boolean; error?: string }> {
  const resolved = getBlobsStore(creds);
  if (!resolved) {
    return { buffer: null, notFound: true };
  }
  try {
    let ab: ArrayBuffer | null = null;
    try {
      ab = await resolved.store.get(key, { type: 'arrayBuffer', consistency: resolved.consistency });
    } catch (innerErr: any) {
      if (innerErr?.name === 'BlobsConsistencyError') {
        ab = await resolved.store.get(key, { type: 'arrayBuffer', consistency: 'eventual' });
      } else {
        throw innerErr;
      }
    }
    if (!ab) {
      return { buffer: null, notFound: true };
    }
    const buf = Buffer.from(ab);
    if (buf.length === 0) {
      return { buffer: null, notFound: true };
    }
    lastBlobReadAt = new Date().toISOString();
    lastBlobError = '';
    return { buffer: buf, notFound: false };
  } catch (err: any) {
    const msg = err?.message || 'Netlify Blobs read failed';
    lastBlobError = msg;
    return { buffer: null, notFound: false, error: msg };
  }
}

export async function getNetlifyBlobText(
  key: string,
  creds?: NetlifyBlobCredentials
): Promise<{ text: string | null; notFound: boolean; error?: string }> {
  const resolved = getBlobsStore(creds);
  if (!resolved) {
    return { text: null, notFound: true };
  }
  try {
    let val: string | null = null;
    try {
      val = await resolved.store.get(key, { type: 'text', consistency: resolved.consistency });
    } catch (innerErr: any) {
      if (innerErr?.name === 'BlobsConsistencyError') {
        val = await resolved.store.get(key, { type: 'text', consistency: 'eventual' });
      } else {
        throw innerErr;
      }
    }
    if (typeof val !== 'string' || !val.trim()) {
      return { text: null, notFound: true };
    }
    lastBlobReadAt = new Date().toISOString();
    lastBlobError = '';
    return { text: val, notFound: false };
  } catch (err: any) {
    const msg = err?.message || 'Netlify Blobs read failed';
    lastBlobError = msg;
    return { text: null, notFound: false, error: msg };
  }
}

export async function deleteNetlifyBlob(
  key: string,
  creds?: NetlifyBlobCredentials
): Promise<{ ok: boolean; error?: string }> {
  const resolved = getBlobsStore(creds);
  if (!resolved) {
    return { ok: false, error: 'Netlify Blobs runtime context not active' };
  }
  try {
    await resolved.store.delete(key);
    lastBlobError = '';
    return { ok: true };
  } catch (err: any) {
    const msg = err?.message || 'Netlify Blobs delete failed';
    lastBlobError = msg;
    return { ok: false, error: msg };
  }
}

export function getNetlifyBlobsStatus(creds?: NetlifyBlobCredentials) {
  return {
    available: isNetlifyBlobsEnvironmentReady(creds),
    storeName: NETLIFY_VAULT_STORE_NAME,
    lambdaContextActive: lambdaBlobsReady,
    lastBlobWriteAt,
    lastBlobReadAt,
    lastBlobError,
  };
}

export function resetNetlifyBlobsTestContext(): void {
  lambdaBlobsReady = false;
  lastBlobWriteAt = '';
  lastBlobReadAt = '';
  lastBlobError = '';
  delete process.env.NETLIFY_BLOBS_CONTEXT;
  if ('netlifyBlobsContext' in globalThis) {
    delete (globalThis as any).netlifyBlobsContext;
  }
}

/**
 * Helper for tests simulating a Netlify Functions v1 Lambda Blobs context payload.
 */
export function createSignedTestBlobsContextHeader(
  url: string,
  token = crypto.randomBytes(16).toString('hex'),
  extra?: { uncachedEdgeURL?: string; siteID?: string }
): string {
  return Buffer.from(JSON.stringify({ url, token, ...(extra || {}) }), 'utf8').toString('base64');
}
