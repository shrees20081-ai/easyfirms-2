import crypto from 'crypto';

const EPHEMERAL_SESSION_SECRET = crypto.randomBytes(32).toString('hex');
let runtimePersistedSessionSecret = '';

export function setRuntimeSessionSecret(secret: string): void {
  const clean = String(secret || '').trim();
  if (clean.length >= 32) {
    runtimePersistedSessionSecret = clean;
  }
}

export function getSessionSecret(): string {
  return process.env.SESSION_SECRET || runtimePersistedSessionSecret || EPHEMERAL_SESSION_SECRET;
}

function getEncryptionKey(): Buffer {
  const raw = process.env.CREDENTIAL_ENCRYPTION_KEY || process.env.SESSION_SECRET || 'easyfirms-dev-key-material-32bytes';
  return crypto.createHash('sha256').update(raw).digest();
}

function getDecryptionKeyCandidates(): Buffer[] {
  const materials = [
    process.env.CREDENTIAL_ENCRYPTION_KEY?.trim(),
    process.env.SESSION_SECRET?.trim(),
    'easyfirms-dev-key-material-32bytes',
  ].filter((v): v is string => Boolean(v));
  const seen = new Set<string>();
  const keys: Buffer[] = [];
  for (const m of materials) {
    if (seen.has(m)) continue;
    seen.add(m);
    keys.push(crypto.createHash('sha256').update(m).digest());
  }
  return keys;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hashHex] = stored.split(':');
  const derived = crypto.scryptSync(password, salt, 64);
  const storedBuf = Buffer.from(hashHex, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

export function hashToken(token: string): string {
  return crypto.createHmac('sha256', getSessionSecret()).update(token).digest('hex');
}

export function hashTokenDeterministic(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function getAcceptedTokenHashes(token: string): string[] {
  const hmacHash = hashToken(token);
  const detHash = hashTokenDeterministic(token);
  return hmacHash === detHash ? [detHash] : [detHash, hmacHash];
}

export interface SignedSessionClaims {
  sid: string;
  uid: string;
  fid: string;
  iat: number;
  exp: number;
  sa: 0 | 1;
}

function getSigningSecretCandidates(): string[] {
  const raw = [
    process.env.SESSION_SECRET?.trim(),
    runtimePersistedSessionSecret,
    process.env.CREDENTIAL_ENCRYPTION_KEY?.trim(),
    EPHEMERAL_SESSION_SECRET,
  ].filter((v): v is string => Boolean(v));
  return Array.from(new Set(raw));
}

export function issueSignedSessionToken(claims: SignedSessionClaims): string {
  const payloadB64 = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const sigB64 = crypto.createHmac('sha256', getSessionSecret()).update(payloadB64).digest('base64url');
  return `ef2.${payloadB64}.${sigB64}`;
}

export function verifySignedSessionToken(token: string): SignedSessionClaims | null {
  if (!token || !token.startsWith('ef2.')) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [, payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return null;

  let actualSigBuf: Buffer;
  try {
    actualSigBuf = Buffer.from(sigB64, 'base64url');
  } catch {
    return null;
  }
  if (actualSigBuf.length === 0) return null;

  let signatureValid = false;
  for (const secret of getSigningSecretCandidates()) {
    const expected = crypto.createHmac('sha256', secret).update(payloadB64).digest();
    if (expected.length === actualSigBuf.length && crypto.timingSafeEqual(expected, actualSigBuf)) {
      signatureValid = true;
      break;
    }
  }
  if (!signatureValid) return null;

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as Partial<SignedSessionClaims>;
    if (!parsed?.sid || !parsed?.uid || !parsed?.fid || typeof parsed.exp !== 'number') {
      return null;
    }
    if (parsed.exp <= Date.now()) return null;
    return {
      sid: String(parsed.sid),
      uid: String(parsed.uid),
      fid: String(parsed.fid),
      iat: Number(parsed.iat || 0),
      exp: Number(parsed.exp),
      sa: parsed.sa === 1 ? 1 : 0,
    };
  } catch {
    return null;
  }
}

export function encryptSensitive(plainText: string): string {
  if (!plainText) return '';
  const iv = crypto.randomBytes(12);
  const key = getEncryptionKey();
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

export function decryptSensitive(cipherText: string): string {
  if (!cipherText) return '';
  const parts = cipherText.split(':');
  if (parts.length !== 3) return '';
  let iv: Buffer;
  let tag: Buffer;
  let data: Buffer;
  try {
    iv = Buffer.from(parts[0], 'hex');
    tag = Buffer.from(parts[1], 'hex');
    data = Buffer.from(parts[2], 'hex');
  } catch {
    return '';
  }
  for (const candidateKey of getDecryptionKeyCandidates()) {
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', candidateKey, iv);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
    } catch {
      // Try next fallback key material in case CREDENTIAL_ENCRYPTION_KEY was added/rotated
    }
  }
  return '';
}

export function maskSecret(value?: string): string {
  if (!value) return 'Not set';
  if (value.length <= 4) return '••••';
  return `${value.slice(0, 2)}${'•'.repeat(Math.max(4, value.length - 4))}${value.slice(-2)}`;
}
