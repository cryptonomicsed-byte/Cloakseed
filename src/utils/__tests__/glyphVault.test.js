import { describe, expect, it } from 'vitest';
import {
  bytesToHex,
  contentHash,
  gix1Audit,
  glyphFold,
  keyringFromPassphrase,
  keyringFromSeed,
  oduLink,
  openBlob,
  sealChunk,
  unlockVault,
} from '../glyphVault';

// Frozen GIX-KDF-v1 vectors (OSOVM/GLYPHINDEX_SPEC.md §6): seed 0x00..0x3f,
// owner 0xabc123 — asserted identically by Vantage (Python), mnemopi (TS),
// and bipon39 (Rust).
const FROZEN_SEED = new Uint8Array(Array.from({ length: 64 }, (_, i) => i));
const FROZEN_OWNER = '0xabc123';
const FROZEN_ENC = '39a5e39cb799872fa548f02b6b60a3876dd085016f389ebee2c3ad03b80512ed';
const FROZEN_MAC = '8004b049f4e1f8df5f8afa7b1005c471c2dace0640b2103bc6b78fd5d9808d24';
const FROZEN_DURESS = 'ad80c87d330d59d6efb8d9283c839e0db8b74f5693ff2ed85bfac8a9401caf3e';

// A GIX1 blob sealed by the canonical Python reference for chunk "hello"
// (ts 1234567890.5) under the frozen keyring — cross-implementation proof.
const CANONICAL_BLOB_B64 =
  'R0lYMQEB56vdQ/+mAC9ZVt/+vy0k6cK5OQXAT0S6VG4VfzTUTvnNBpZoK6NeY1Yi6/2kfPXIOOPLNSSJeB/OHYQxQ0XCIejKmIzqnA+k5vIam7znzO9rTcWHYXfgKZtbrVnOGTUMF5jGOwaYrldKBN50u4z/XgDRrkthiPbsegvvlElK1Sz1juFnRmAR/0yL6i6qOXBm8UT9RokpOSfSHmWcIWsKCSV382M=';
const CANONICAL_ID = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';

function canonicalBlob() {
  return Uint8Array.from(atob(CANONICAL_BLOB_B64), (c) => c.charCodeAt(0));
}

describe('GIX-KDF-v1 (WebCrypto)', () => {
  it('derives the frozen enc/mac/duress key vectors', async () => {
    const keyring = await keyringFromSeed(FROZEN_SEED, FROZEN_OWNER);
    expect(bytesToHex(keyring.encKey)).toBe(FROZEN_ENC);
    expect(bytesToHex(keyring.macKey)).toBe(FROZEN_MAC);
    const duress = await keyringFromSeed(FROZEN_SEED, FROZEN_OWNER, { duress: true });
    expect(bytesToHex(duress.encKey)).toBe(FROZEN_DURESS);
  });

  it('matches the frozen fold vector for hello', async () => {
    const digest = await contentHash('hello');
    expect(bytesToHex(digest)).toBe(CANONICAL_ID);
    expect(glyphFold(digest).codePointAt(0)).toBe(23636);
    expect(oduLink(digest)).toEqual({ base: 44, composed: 11506 });
  });
});

describe('GIX1 envelope (WebCrypto)', () => {
  it('opens the blob sealed by the canonical Python reference', async () => {
    const keyring = await keyringFromSeed(FROZEN_SEED, FROZEN_OWNER);
    const blob = canonicalBlob();
    expect(gix1Audit(blob)).toBe(true);
    const payload = await openBlob(blob, CANONICAL_ID, keyring);
    expect(payload.chunk).toBe('hello');
    expect(payload.ts).toBe(1234567890.5);
  });

  it('round-trips seal → open and rejects tampering and wrong identities', async () => {
    const keyring = await keyringFromSeed(FROZEN_SEED, FROZEN_OWNER);
    const { canonicalId, blob } = await sealChunk('Ọ̀rúnmìlà speaks in glyphs 😊', 42.5, keyring);
    const payload = await openBlob(blob, canonicalId, keyring);
    expect(payload.chunk).toBe('Ọ̀rúnmìlà speaks in glyphs 😊');

    const tampered = blob.slice();
    tampered[tampered.length - 1] ^= 0xff;
    await expect(openBlob(tampered, canonicalId, keyring)).rejects.toThrow('authentication failed');

    const wrongOwner = await keyringFromSeed(FROZEN_SEED, '0xother');
    await expect(openBlob(blob, canonicalId, wrongOwner)).rejects.toThrow('authentication failed');
  });
});

describe('duress / decoy vaults', () => {
  it('routes a coerced passphrase to the decoy vault, never the primary', async () => {
    const owner = 'cloak-user';
    const primary = await keyringFromPassphrase('real-passphrase', owner);
    const duress = await keyringFromPassphrase('real-passphrase', owner, { duress: true });
    expect(bytesToHex(primary.encKey)).not.toBe(bytesToHex(duress.encKey));

    const real = await sealChunk('the real seed lives in the safe', 1, primary);
    const decoy = await sealChunk('nothing here but grocery lists', 2, duress);
    const vault = [
      { canonicalId: real.canonicalId, blob: real.blob },
      { canonicalId: decoy.canonicalId, blob: decoy.blob },
    ];

    const normal = await unlockVault('real-passphrase', owner, vault);
    expect(normal.mode).toBe('primary');
    expect(normal.entries.map((e) => e.payload.chunk)).toEqual(['the real seed lives in the safe']);

    // Under coercion the same vault opens as the decoy set: the primary blob
    // never decrypts, so nothing sensitive can be surfaced.
    const decoyOnly = [{ canonicalId: decoy.canonicalId, blob: decoy.blob }];
    const coerced = await unlockVault('real-passphrase', owner, decoyOnly);
    expect(coerced.mode).toBe('duress');
    expect(coerced.entries.map((e) => e.payload.chunk)).toEqual(['nothing here but grocery lists']);

    const wrong = await unlockVault('not-the-passphrase', owner, vault);
    expect(wrong.mode).toBe('none');
    expect(wrong.entries).toEqual([]);
  });
});
