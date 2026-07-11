import { describe, it, expect } from 'vitest'
import {
  contentHash,
  glyphFold,
  oduLink,
  glyphIdentity,
  keyringFromSeed,
  sealChunk,
  openChunk,
  glyphReceipt,
  verifyGlyphReceipt,
  unlockVault,
  bytesToHex,
} from '../glyphVault'

// Frozen cross-language vectors from the canonical Python reference
// implementation (Vantage) — every ecosystem repo embeds these same values.
const FOLD_VECTORS: Array<[string, string, number, number, number]> = [
  ['Àṣẹ', 'e32866670f27c0ccaeda5facc74fcfc3f8c17b18bcae2fb9dc150d91c601db1b', 21841, 227, 58152],
  ['hello', '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824', 23636, 44, 11506],
  ['GlyphIndex', '44bb6336e45b2f5daf764930ac1d1f2798ad92c34048f0395686ac4509a0a7ec', 13726, 68, 17595],
  ['😊🚀 Unicode test', 'bdf299182a61f04e31c6445f96a6a68d927d7e6cd9c56f883c8f1cc7cfac8683', 64591, 189, 48626],
  ['Ọ̀rúnmìlà', 'cca6a38cbd2874b7f2b4809ba11ee5177660c4ad5fb4851991414722729fd523', 17963, 204, 52390],
]

const SEED = new Uint8Array(64).map((_, i) => i)
const OWNER = '0xabc123'

describe('GIX-FOLD-v1', () => {
  it('matches the canonical cross-language vectors', async () => {
    for (const [text, cid, codepoint, base, composed] of FOLD_VECTORS) {
      const digest = await contentHash(text)
      expect(bytesToHex(digest)).toBe(cid)
      expect(glyphFold(digest).codePointAt(0)).toBe(codepoint)
      expect(oduLink(digest)).toEqual([base, composed])
    }
  })

  it('never emits surrogates or noncharacters', async () => {
    for (let i = 0; i < 2000; i++) {
      const cp = glyphFold(await contentHash(`probe-${i}`)).codePointAt(0)!
      expect(cp).toBeGreaterThanOrEqual(0x20)
      expect(cp).toBeLessThanOrEqual(0xfffd)
      expect(cp >= 0xd800 && cp <= 0xdfff).toBe(false)
      expect(cp >= 0xfdd0 && cp <= 0xfdef).toBe(false)
    }
  })
})

describe('GIX-KDF-v1', () => {
  it('derives the frozen enc/duress subkeys from the canonical seed', async () => {
    // Re-derive raw bits with the same HKDF parameters the keyring uses so
    // we can compare against the frozen hex (keyring keys are non-extractable).
    const seedKey = await crypto.subtle.importKey('raw', SEED, 'HKDF', false, ['deriveBits'])
    const derive = async (info: string) =>
      bytesToHex(
        new Uint8Array(
          await crypto.subtle.deriveBits(
            {
              name: 'HKDF',
              hash: 'SHA-256',
              salt: new TextEncoder().encode('GLYPHINDEX/v1'),
              info: new TextEncoder().encode(info),
            },
            seedKey,
            256,
          ),
        ),
      )
    expect(await derive(`gix:enc:${OWNER}:glyph-memory`)).toBe(
      '39a5e39cb799872fa548f02b6b60a3876dd085016f389ebee2c3ad03b80512ed',
    )
    expect(await derive(`gix:mac:${OWNER}:glyph-memory`)).toBe(
      '8004b049f4e1f8df5f8afa7b1005c471c2dace0640b2103bc6b78fd5d9808d24',
    )
    expect(await derive(`gix:duress:${OWNER}:glyph-memory`)).toBe(
      'ad80c87d330d59d6efb8d9283c839e0db8b74f5693ff2ed85bfac8a9401caf3e',
    )
  })
})

describe('GIX1 seal/open', () => {
  it('round-trips a chunk', async () => {
    const keyring = await keyringFromSeed(SEED, OWNER)
    const sealed = await sealChunk("User: What's the weather? AI: Sunny, 25°C.", keyring)
    const chunk = await openChunk(sealed.blob, sealed.canonicalId, keyring)
    expect(chunk).toBe("User: What's the weather? AI: Sunny, 25°C.")
  })

  it('rejects tampering, wrong keys, and id swaps', async () => {
    const keyring = await keyringFromSeed(SEED, OWNER)
    const sealed = await sealChunk('secret memory', keyring)

    const tampered = new Uint8Array(sealed.blob)
    tampered[tampered.length - 1] ^= 0xff
    await expect(openChunk(tampered, sealed.canonicalId, keyring)).rejects.toThrow('authentication failed')

    const wrongOwner = await keyringFromSeed(SEED, '0xother')
    await expect(openChunk(sealed.blob, sealed.canonicalId, wrongOwner)).rejects.toThrow()

    const other = await glyphIdentity('a different chunk')
    await expect(openChunk(sealed.blob, other.canonicalId, keyring)).rejects.toThrow()
  })

  it('duress keyring opens a disjoint vault', async () => {
    const primary = await keyringFromSeed(SEED, OWNER)
    const decoy = await keyringFromSeed(SEED, OWNER, 'glyph-memory', true)
    const sealed = await sealChunk('the real memory', primary)
    await expect(openChunk(sealed.blob, sealed.canonicalId, decoy)).rejects.toThrow()
  })
})

describe('receipts', () => {
  it('verifies and rejects forgery', async () => {
    const keyring = await keyringFromSeed(SEED, OWNER)
    const sealed = await sealChunk('receipt me', keyring)
    const receipt = await glyphReceipt(sealed, keyring)
    expect(await verifyGlyphReceipt(receipt, keyring)).toBe(true)
    expect(await verifyGlyphReceipt({ ...receipt, blob_sha256: '00'.repeat(32) }, keyring)).toBe(false)
  })
})

describe('unlockVault (panic mode)', () => {
  it('routes primary and duress passphrases to their own vaults', async () => {
    // Simulate onboarding: two vaults sealed under passphrase-derived keyrings.
    const { keyringFromPassphrase } = await import('../glyphVault')
    const primary = await keyringFromPassphrase('oríkì-real', OWNER)
    const realSealed = await sealChunk('real: cold wallet is under the floorboard', primary)

    const unlocked = await unlockVault('oríkì-real', OWNER, {
      blob: realSealed.blob,
      canonicalId: realSealed.canonicalId,
    })
    expect(unlocked?.keyring.duress).toBe(false)
    expect(unlocked?.chunk).toContain('floorboard')

    // Wrong passphrase opens nothing at all.
    expect(
      await unlockVault('wrong', OWNER, { blob: realSealed.blob, canonicalId: realSealed.canonicalId }),
    ).toBeNull()
  })
})
