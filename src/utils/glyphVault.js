/**
 * glyphVault — WebCrypto sealing for GlyphIndex sovereign memory, with
 * duress/decoy vaults (CloakSeed panic mode).
 *
 * CloakSeed's leg of the ecosystem GlyphIndex contract
 * (spec: OSOVM/GLYPHINDEX_SPEC.md; canonical reference implementation:
 * Vantage/backend/glyph_index.py). Pure WebCrypto + CompressionStream —
 * runs in the browser and in Node/Bun without any node:crypto import, so
 * the vault can seal client-side before anything leaves the device.
 *
 * GIX-KDF-v1: PBKDF2-HMAC-SHA256 (salt "GIX1"+owner, 600,000 iterations,
 * 64 bytes) or a sovereign seed, expanded via HKDF-SHA256 (salt
 * "GLYPHINDEX/v1") into enc/mac/duress subkeys. The duress key shares no
 * material with the primary enc key: a coerced passphrase opens a
 * disjoint decoy vault.
 *
 * GIX1 envelope: "GIX1" | version(0x01) | flags | nonce(12) | ct||tag(16),
 * AES-256-GCM, AAD = "GIX1" + canonical_id + "|" + owner,
 * flags bit0 = payload zlib-deflated ("deflate" CompressionStream format).
 */

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const GIX_PBKDF2_ITERATIONS = 600_000;
export const GIX_DEFAULT_PURPOSE = 'glyph-memory';
const GIX_MAGIC = encoder.encode('GIX1');
const HKDF_SALT = encoder.encode('GLYPHINDEX/v1');
const FLAG_ZLIB = 0x01;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

const FOLD_RANGES = [
  [0x0020, 0xd7ff - 0x0020 + 1],
  [0xe000, 0xfdcf - 0xe000 + 1],
  [0xfdf0, 0xfffd - 0xfdf0 + 1],
];
const FOLD_TOTAL = FOLD_RANGES.reduce((sum, [, count]) => sum + count, 0);

export class GlyphVaultError extends Error {}

function concatBytes(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function contentHash(text) {
  return new Uint8Array(await subtle.digest('SHA-256', encoder.encode(text)));
}

export function glyphFold(digest) {
  let rem = 0n;
  for (const byte of digest) rem = ((rem << 8n) | BigInt(byte)) % BigInt(FOLD_TOTAL);
  let idx = Number(rem);
  for (const [start, count] of FOLD_RANGES) {
    if (idx < count) return String.fromCodePoint(start + idx);
    idx -= count;
  }
  throw new GlyphVaultError('unreachable fold index');
}

export function oduLink(digest) {
  return { base: digest[0], composed: (digest[0] << 8) | digest[1] };
}

async function hkdfBits(seed, info) {
  const key = await subtle.importKey('raw', seed, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info },
    key,
    256,
  );
  return new Uint8Array(bits);
}

/**
 * Derive a GIX-KDF-v1 keyring from a sovereign seed (Uint8Array >= 32 bytes).
 */
export async function keyringFromSeed(seed, owner, { purpose = GIX_DEFAULT_PURPOSE, duress = false } = {}) {
  if (!(seed instanceof Uint8Array) || seed.length < 32) {
    throw new GlyphVaultError('master seed must be at least 32 bytes');
  }
  const ctx = encoder.encode(`${owner}:${purpose}`);
  const encInfo = concatBytes(encoder.encode(duress ? 'gix:duress:' : 'gix:enc:'), ctx);
  const macInfo = concatBytes(encoder.encode('gix:mac:'), ctx);
  return {
    owner,
    purpose,
    encKey: await hkdfBits(seed, encInfo),
    macKey: await hkdfBits(seed, macInfo),
  };
}

/**
 * Passphrase fallback (and the CloakSeed panic path: derive with
 * `duress: true` to open the decoy vault instead of the primary one).
 */
export async function keyringFromPassphrase(passphrase, owner, options = {}) {
  const material = await subtle.importKey('raw', encoder.encode(passphrase), 'PBKDF2', false, ['deriveBits']);
  const salt = concatBytes(encoder.encode('GIX1'), encoder.encode(owner));
  const bits = await subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: GIX_PBKDF2_ITERATIONS },
    material,
    512,
  );
  return keyringFromSeed(new Uint8Array(bits), owner, options);
}

function aad(canonicalId, owner) {
  return concatBytes(GIX_MAGIC, encoder.encode(canonicalId), encoder.encode('|'), encoder.encode(owner));
}

async function pipeThrough(bytes, stream) {
  const response = new Response(new Blob([bytes]).stream().pipeThrough(stream));
  return new Uint8Array(await response.arrayBuffer());
}

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const body = Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(',');
    return `{${body}}`;
  }
  return JSON.stringify(value);
}

/** Keyless structural audit (same checks as Zangbeto / Zero / larql-glyph). */
export function gix1Audit(blob) {
  if (blob.length < GIX_MAGIC.length + 2 + NONCE_BYTES + TAG_BYTES) return false;
  for (let i = 0; i < GIX_MAGIC.length; i += 1) if (blob[i] !== GIX_MAGIC[i]) return false;
  return blob[4] === 1 && blob[5] <= FLAG_ZLIB;
}

/** Seal a plaintext chunk into a GIX1 blob. Returns { canonicalId, blob }. */
export async function sealChunk(chunk, ts, keyring, { compress = true } = {}) {
  const digest = await contentHash(chunk);
  const canonicalId = bytesToHex(digest);
  const { base, composed } = oduLink(digest);
  const payload = {
    canonical_id: canonicalId,
    glyph: glyphFold(digest),
    ts,
    chunk,
    odu: [base, composed],
  };
  let plain = encoder.encode(canonicalJson(payload));
  let flags = 0;
  if (compress && typeof CompressionStream !== 'undefined') {
    const deflated = await pipeThrough(plain, new CompressionStream('deflate'));
    if (deflated.length < plain.length) {
      plain = deflated;
      flags = FLAG_ZLIB;
    }
  }
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
  const key = await subtle.importKey('raw', keyring.encKey, 'AES-GCM', false, ['encrypt']);
  const sealed = new Uint8Array(
    await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad(canonicalId, keyring.owner), tagLength: TAG_BYTES * 8 },
      key,
      plain,
    ),
  );
  return { canonicalId, blob: concatBytes(GIX_MAGIC, new Uint8Array([1, flags]), nonce, sealed) };
}

/**
 * Authenticate and open a GIX1 blob. Verifies the GCM tag (owner-bound AAD),
 * the inner canonical_id, and that SHA-256(chunk) re-derives the address.
 */
export async function openBlob(blob, canonicalId, keyring) {
  if (!gix1Audit(blob)) throw new GlyphVaultError('not a GIX1 blob');
  const flags = blob[5];
  const nonce = blob.slice(6, 6 + NONCE_BYTES);
  const body = blob.slice(6 + NONCE_BYTES);
  const key = await subtle.importKey('raw', keyring.encKey, 'AES-GCM', false, ['decrypt']);
  let plain;
  try {
    plain = new Uint8Array(
      await subtle.decrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad(canonicalId, keyring.owner), tagLength: TAG_BYTES * 8 },
        key,
        body,
      ),
    );
  } catch {
    throw new GlyphVaultError('authentication failed (tampered blob or wrong key)');
  }
  if (flags & FLAG_ZLIB) plain = await pipeThrough(plain, new DecompressionStream('deflate'));
  const payload = JSON.parse(decoder.decode(plain));
  if (payload.canonical_id !== canonicalId) {
    throw new GlyphVaultError('canonical_id mismatch inside sealed payload');
  }
  if (bytesToHex(await contentHash(payload.chunk)) !== canonicalId) {
    throw new GlyphVaultError('content hash mismatch after decrypt');
  }
  return payload;
}

/**
 * Unlock a vault under coercion-aware semantics: try the primary keyring
 * first; if every blob rejects it, retry with the duress keyring so the
 * caller can transparently serve the decoy vault. Returns
 * { mode: 'primary' | 'duress', entries: [{ canonicalId, payload }] } and
 * only ever includes blobs the derived key actually opens.
 */
export async function unlockVault(passphrase, owner, blobs, { purpose = GIX_DEFAULT_PURPOSE } = {}) {
  for (const duress of [false, true]) {
    const keyring = await keyringFromPassphrase(passphrase, owner, { purpose, duress });
    const entries = [];
    for (const { canonicalId, blob } of blobs) {
      try {
        entries.push({ canonicalId, payload: await openBlob(blob, canonicalId, keyring) });
      } catch {
        // Wrong vault for this key — fall through.
      }
    }
    if (entries.length > 0) return { mode: duress ? 'duress' : 'primary', entries };
  }
  return { mode: 'none', entries: [] };
}
