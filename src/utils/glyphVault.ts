/**
 * GlyphVault — Cloakseed's client-side GlyphIndex sealing layer.
 *
 * Implements the ecosystem GlyphIndex contract (spec: OSOVM/GLYPHINDEX_SPEC.md;
 * canonical reference: Vantage/backend/glyph_index.py) entirely in WebCrypto,
 * so memories are sealed *before* they leave the user's device. Cloakseed's
 * signature capability — duress/plausible-deniability — extends to memory:
 * the duress passphrase derives a disjoint decoy-vault keyring, so a coerced
 * unlock reveals a decoy memory vault and nothing else.
 *
 *   GIX-KDF-v1  seed → HKDF-SHA256(salt "GLYPHINDEX/v1",
 *               info "gix:enc:"|"gix:mac:"|"gix:duress:" + owner + ":" + purpose)
 *   GIX-FOLD-v1 SHA-256(chunk) folded onto one valid BMP glyph
 *   GIX1        "GIX1" | v1 | flags | nonce(12) | AES-256-GCM ct||tag(16)
 *               AAD = "GIX1" + canonicalId(hex ascii) + "|" + owner
 */

const GIX_MAGIC = new Uint8Array([0x47, 0x49, 0x58, 0x31]) // "GIX1"
const GIX_VERSION = 1
const FLAG_ZLIB = 0x01
const HKDF_SALT = new TextEncoder().encode('GLYPHINDEX/v1')
const PBKDF2_ITERATIONS = 600_000

// GIX-FOLD-v1 ranges: valid printable BMP scalars only (no surrogates,
// controls, or noncharacters) — identical in every ecosystem repo.
const FOLD_RANGES: Array<[number, number]> = [
  [0x0020, 0xd7ff - 0x0020 + 1],
  [0xe000, 0xfdcf - 0xe000 + 1],
  [0xfdf0, 0xfffd - 0xfdf0 + 1],
]
const FOLD_TOTAL = FOLD_RANGES.reduce((acc, [, count]) => acc + count, 0)

export interface GlyphKeyring {
  owner: string
  purpose: string
  duress: boolean
  encKey: CryptoKey // AES-256-GCM
  macKey: CryptoKey // HMAC-SHA-256 (receipts)
}

export interface GlyphIdentity {
  canonicalId: string
  glyph: string
  oduBase: number
  oduComposed: number
}

export interface SealedGlyph extends GlyphIdentity {
  blob: Uint8Array
  ts: number
}

export interface GlyphReceipt {
  canonical_id: string
  blob_sha256: string
  owner: string
  hmac: string
}

const encoder = new TextEncoder()

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

export function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return out
}

export async function contentHash(text: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text)))
}

/** GIX-FOLD-v1: fold a 32-byte digest onto its display glyph. */
export function glyphFold(digest: Uint8Array): string {
  if (digest.length !== 32) throw new Error('glyphFold requires a 32-byte digest')
  const total = BigInt(FOLD_TOTAL)
  let rem = 0n
  for (const byte of digest) rem = ((rem << 8n) | BigInt(byte)) % total
  let idx = Number(rem)
  for (const [start, count] of FOLD_RANGES) {
    if (idx < count) return String.fromCodePoint(start + idx)
    idx -= count
  }
  throw new Error('unreachable: idx < FOLD_TOTAL by construction')
}

/** Digital Calabash linkage: [base Odù 0–255, composed Odù 0–65535]. */
export function oduLink(digest: Uint8Array): [number, number] {
  return [digest[0], (digest[0] << 8) | digest[1]]
}

export async function glyphIdentity(chunk: string): Promise<GlyphIdentity> {
  const digest = await contentHash(chunk)
  const [oduBase, oduComposed] = oduLink(digest)
  return { canonicalId: bytesToHex(digest), glyph: glyphFold(digest), oduBase, oduComposed }
}

async function hkdfSubkey(seedKey: CryptoKey, info: string, usage: 'enc' | 'mac'): Promise<CryptoKey> {
  const params = { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: encoder.encode(info) }
  if (usage === 'enc') {
    return crypto.subtle.deriveKey(params, seedKey, { name: 'AES-GCM', length: 256 }, false, [
      'encrypt',
      'decrypt',
    ])
  }
  return crypto.subtle.deriveKey(params, seedKey, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, [
    'sign',
    'verify',
  ])
}

/** GIX-KDF-v1 from a raw master seed (≥32 bytes; BIPỌ̀N39 seeds are 64). */
export async function keyringFromSeed(
  seed: Uint8Array,
  owner: string,
  purpose = 'glyph-memory',
  duress = false,
): Promise<GlyphKeyring> {
  if (seed.length < 32) throw new Error('master seed must be at least 32 bytes')
  const seedKey = await crypto.subtle.importKey('raw', seed as BufferSource, 'HKDF', false, [
    'deriveKey',
    'deriveBits',
  ])
  const ctx = `${owner}:${purpose}`
  const encLabel = duress ? 'gix:duress:' : 'gix:enc:'
  return {
    owner,
    purpose,
    duress,
    encKey: await hkdfSubkey(seedKey, encLabel + ctx, 'enc'),
    macKey: await hkdfSubkey(seedKey, 'gix:mac:' + ctx, 'mac'),
  }
}

/** Passphrase fallback: PBKDF2-HMAC-SHA256, 600k iters, salt "GIX1"+owner. */
export async function keyringFromPassphrase(
  passphrase: string,
  owner: string,
  purpose = 'glyph-memory',
  duress = false,
): Promise<GlyphKeyring> {
  const passKey = await crypto.subtle.importKey('raw', encoder.encode(passphrase), 'PBKDF2', false, [
    'deriveBits',
  ])
  const salt = encoder.encode('GIX1' + owner)
  const seedBits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    passKey,
    64 * 8,
  )
  return keyringFromSeed(new Uint8Array(seedBits), owner, purpose, duress)
}

function gixAad(canonicalId: string, owner: string): Uint8Array {
  return encoder.encode('GIX1' + canonicalId + '|' + owner)
}

async function deflate(data: Uint8Array): Promise<Uint8Array | null> {
  if (typeof CompressionStream === 'undefined') return null
  const stream = new Blob([data as BlobPart]).stream().pipeThrough(new CompressionStream('deflate'))
  return new Uint8Array(await new Response(stream).arrayBuffer())
}

async function inflate(data: Uint8Array): Promise<Uint8Array> {
  if (typeof DecompressionStream === 'undefined')
    throw new Error('GIX1 blob is deflated but DecompressionStream is unavailable')
  const stream = new Blob([data as BlobPart]).stream().pipeThrough(new DecompressionStream('deflate'))
  return new Uint8Array(await new Response(stream).arrayBuffer())
}

/** Seal one chunk into a GIX1 blob under the keyring. */
export async function sealChunk(chunk: string, keyring: GlyphKeyring, ts = Date.now() / 1000): Promise<SealedGlyph> {
  const identity = await glyphIdentity(chunk)
  const payload = {
    canonical_id: identity.canonicalId,
    chunk,
    glyph: identity.glyph,
    odu: [identity.oduBase, identity.oduComposed],
    ts,
  }
  // Canonical JSON: sorted keys, compact separators (matches the reference).
  const plainJson = JSON.stringify(payload, Object.keys(payload).sort())
  let plain = encoder.encode(plainJson)
  let flags = 0
  const deflated = await deflate(plain)
  if (deflated && deflated.length < plain.length) {
    plain = deflated
    flags = FLAG_ZLIB
  }
  const nonce = crypto.getRandomValues(new Uint8Array(12))
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: gixAad(identity.canonicalId, keyring.owner),
        tagLength: 128,
      },
      keyring.encKey,
      plain as BufferSource,
    ),
  )
  const blob = new Uint8Array(4 + 2 + 12 + ct.length)
  blob.set(GIX_MAGIC, 0)
  blob[4] = GIX_VERSION
  blob[5] = flags
  blob.set(nonce, 6)
  blob.set(ct, 18)
  return { ...identity, blob, ts }
}

/** Authenticate + open a GIX1 blob. Throws on tamper/wrong key/id swap. */
export async function openChunk(blob: Uint8Array, canonicalId: string, keyring: GlyphKeyring): Promise<string> {
  if (blob.length < 4 + 2 + 12 + 16) throw new Error('not a GIX1 blob')
  for (let i = 0; i < 4; i++) if (blob[i] !== GIX_MAGIC[i]) throw new Error('not a GIX1 blob')
  if (blob[4] !== GIX_VERSION) throw new Error(`unsupported GIX version ${blob[4]}`)
  const flags = blob[5]
  const nonce = blob.slice(6, 18)
  const ct = blob.slice(18)
  let plain: Uint8Array
  try {
    plain = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: gixAad(canonicalId, keyring.owner), tagLength: 128 },
        keyring.encKey,
        ct as BufferSource,
      ),
    )
  } catch {
    throw new Error('authentication failed (tampered blob or wrong key)')
  }
  if (flags & FLAG_ZLIB) plain = await inflate(plain)
  const payload = JSON.parse(new TextDecoder().decode(plain))
  if (payload.canonical_id !== canonicalId) throw new Error('canonical_id mismatch inside sealed payload')
  const digest = await contentHash(payload.chunk)
  if (bytesToHex(digest) !== canonicalId) throw new Error('content hash mismatch after decrypt')
  return payload.chunk
}

/** HMAC receipt over a sealed blob — verifiable by Zangbeto's auditor. */
export async function glyphReceipt(sealed: SealedGlyph, keyring: GlyphKeyring): Promise<GlyphReceipt> {
  const blobSha = new Uint8Array(await crypto.subtle.digest('SHA-256', sealed.blob as BufferSource))
  const msg = new Uint8Array(sealed.canonicalId.length + blobSha.length)
  msg.set(encoder.encode(sealed.canonicalId), 0)
  msg.set(blobSha, sealed.canonicalId.length)
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', keyring.macKey, msg as BufferSource))
  return {
    canonical_id: sealed.canonicalId,
    blob_sha256: bytesToHex(blobSha),
    owner: keyring.owner,
    hmac: bytesToHex(mac),
  }
}

export async function verifyGlyphReceipt(receipt: GlyphReceipt, keyring: GlyphKeyring): Promise<boolean> {
  const msg = new Uint8Array(receipt.canonical_id.length + 32)
  msg.set(encoder.encode(receipt.canonical_id), 0)
  msg.set(hexToBytes(receipt.blob_sha256), receipt.canonical_id.length)
  return crypto.subtle.verify('HMAC', keyring.macKey, hexToBytes(receipt.hmac) as BufferSource, msg as BufferSource)
}

/**
 * Duress-aware unlock: derive both keyrings from the entered passphrase and
 * return whichever one opens the probe blob. The UI cannot tell (and must
 * not display) which vault was opened — that is the whole point.
 */
export async function unlockVault(
  passphrase: string,
  owner: string,
  probe: { blob: Uint8Array; canonicalId: string },
  purpose = 'glyph-memory',
): Promise<{ keyring: GlyphKeyring; chunk: string } | null> {
  for (const duress of [false, true]) {
    const keyring = await keyringFromPassphrase(passphrase, owner, purpose, duress)
    try {
      const chunk = await openChunk(probe.blob, probe.canonicalId, keyring)
      return { keyring, chunk }
    } catch {
      /* try the other vault */
    }
  }
  return null
}
