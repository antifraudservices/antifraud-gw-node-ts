import {isDeepStrictEqual} from 'node:util'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {verifyPinnedDetachedJws, type PinnedVerificationKey} from 'antifraud-data-utils-ts/clearing-house'
import type {ICryptography, MldsaPublicJwk} from 'antifraud-data-utils-ts/cryptography'
import {decodeProtectedHeader} from 'jose'
import type {InvoiceProofDependencies, OfflineFulfillmentStatusRequest, ProofScope} from './invoice-proof-verification.js'

type StatusWindow = Readonly<{scope: string; revision: number; issuedAt: number; validUntil: number}>
type InvoiceStatusKey = MldsaPublicJwk & {kid: string}
type IssuerStatus = Readonly<{issuerReference: string; key: InvoiceStatusKey; status: 'active'}>
type FulfillmentStatus = Readonly<{manifestVersion: string; requirements: readonly {
  contentId: string; receiverReference: string; key: InvoiceStatusKey
}[]}>
type Policy = Readonly<Omit<StatusWindow, 'issuedAt'> & {key: PinnedVerificationKey & {kid: string}}>

export type InvoiceOfflineStatusAuthorityOptions = Readonly<{
  lifetimeMs: number
  now?(): number
  /** Return the current approved snapshot scope, revision, absolute expiry and pinned status authority. */
  resolvePolicy(buyer: ProofScope): Promise<Policy | undefined>
  /** Use the current historical-capable invoice issuer trust registry. */
  resolveTrustedIssuerKey: NonNullable<InvoiceProofDependencies['resolveTrustedIssuerKey']>
  /** Independently resolve the current required acceptance identities and trusted keys for this exact version. */
  resolveFulfillment(buyer: ProofScope, manifestVersion: string): Promise<OfflineFulfillmentStatusRequest['requirements'] | undefined>
  /** Use the canonical codecs from the shared offline invoice profiles. */
  encodeIssuer(claims: StatusWindow & IssuerStatus): Uint8Array
  encodeFulfillment(claims: StatusWindow & FulfillmentStatus): Uint8Array
  /** Use the enrolled status authority's managed signer. The private key never enters this adapter. */
  signDetached(keyId: string, bytes: Uint8Array): Promise<string>
  cryptography?: ICryptography
}>

const referenceShape = /^[^\s\p{Cc}]{1,256}$/u
const detachedProof = /^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/u

function isReference(value: unknown): value is string {
  return typeof value === 'string' && referenceShape.test(value)
}

function publicProofKey(key: PinnedVerificationKey): InvoiceStatusKey | undefined {
  if (!isReference(key.kid) || key.kty !== 'AKP' || !('pub' in key) || typeof key.pub !== 'string'
    || !/^[A-Za-z0-9_-]{1,4000}$/u.test(key.pub) || 'd' in key || 'priv' in key
    || (key.alg !== 'ML-DSA-44' && key.alg !== 'ML-DSA-65' && key.alg !== 'ML-DSA-87')) return undefined
  return {kty: 'AKP', alg: key.alg, kid: key.kid, pub: key.pub}
}

function publicRequirements(requirements: OfflineFulfillmentStatusRequest['requirements']): FulfillmentStatus['requirements'] | undefined {
  if (!Array.isArray(requirements) || requirements.length > 62) return undefined
  const selected = new Map<string, FulfillmentStatus['requirements'][number]>()
  for (const entry of requirements) {
    const {contentId, receiverReference} = entry
    assertSha3_384EvidenceContentId(contentId)
    const key = publicProofKey(entry.key)
    if (!key || !receiverReference || selected.has(contentId)) return undefined
    selected.set(contentId, {contentId, receiverReference, key})
  }
  return [...selected.values()].sort((left, right) => left.contentId.localeCompare(right.contentId, 'en'))
}

/** Compose trusted lookups and an existing managed signer into the two offline export callbacks. */
export function createInvoiceOfflineStatusAuthority(options: InvoiceOfflineStatusAuthorityOptions) {
  const {lifetimeMs, cryptography} = options
  const now = options.now ?? Date.now
  if (!Number.isSafeInteger(lifetimeMs) || lifetimeMs < 1) throw new TypeError('Invalid offline invoice status lifetime.')

  async function issue<Claims extends object>(scope: ProofScope, resolveClaims: (buyer: ProofScope) => Promise<Claims | undefined>,
    encode: (claims: StatusWindow & Claims) => Uint8Array, limit: number) {
    try {
      const buyer = {tenantId: scope.tenantId, organizationReference: scope.organizationReference}
      if (!isReference(buyer.tenantId) || !isReference(buyer.organizationReference)) return undefined
      const policy = structuredClone(await options.resolvePolicy({...buyer}))
      const issuedAt = now()
      if (!policy || !isReference(policy.scope) || !isReference(policy.key?.kid)
        || 'd' in policy.key || 'priv' in policy.key || !Number.isSafeInteger(policy.revision) || policy.revision < 1
        || !Number.isSafeInteger(issuedAt) || issuedAt < 0 || !Number.isSafeInteger(policy.validUntil)) return undefined
      const validUntil = Math.min(policy.validUntil, issuedAt + lifetimeMs)
      if (validUntil <= issuedAt) return undefined

      const claims = await resolveClaims({...buyer})
      if (!claims) return undefined
      const encoded = encode({...structuredClone(claims), scope: policy.scope, revision: policy.revision, issuedAt, validUntil})
      if (!(encoded instanceof Uint8Array) || !encoded.byteLength || encoded.byteLength > limit) return undefined
      const bytes = new Uint8Array(encoded)
      const proof = await options.signDetached(policy.key.kid, new Uint8Array(bytes))
      if (typeof proof !== 'string' || proof.length > 16384 || !detachedProof.test(proof)
        || decodeProtectedHeader(proof).kid !== policy.key.kid) return undefined
      await verifyPinnedDetachedJws(bytes, proof, policy.key, cryptography)

      if (!isDeepStrictEqual(await resolveClaims({...buyer}), claims)
        || !isDeepStrictEqual(await options.resolvePolicy({...buyer}), policy)) return undefined
      const checkedAt = now()
      return Number.isSafeInteger(checkedAt) && checkedAt >= issuedAt && checkedAt < validUntil ? {bytes, proof} : undefined
    } catch {
      return undefined
    }
  }

  return {
    readOfflineStatus: ((scope, issuer) => {
      const issuerReference = issuer.reference
      const key = publicProofKey(issuer.key)
      if (!isReference(issuerReference) || !key) return Promise.resolve(undefined)
      return issue<IssuerStatus>(scope, async buyer => {
        const current = await options.resolveTrustedIssuerKey(issuerReference, buyer, key.kid)
        if (current?.reference !== issuerReference || !isDeepStrictEqual(publicProofKey(current.key), key)) return undefined
        return {issuerReference, key, status: 'active'}
      }, claims => options.encodeIssuer(claims), 16 * 1024)
    }) satisfies NonNullable<InvoiceProofDependencies['readOfflineStatus']>,

    readOfflineFulfillmentStatus: (async (scope, request) => {
      const {manifestVersion} = request
      let expected: FulfillmentStatus['requirements'] | undefined
      try {
        assertSha3_384EvidenceContentId(manifestVersion)
        expected = publicRequirements(request.requirements)
      } catch {
        return undefined
      }
      if (!expected) return undefined
      return issue<FulfillmentStatus>(scope, async buyer => {
        const enrolled = await options.resolveFulfillment(buyer, manifestVersion)
        if (!enrolled) return undefined
        const requirements = publicRequirements(enrolled)
        if (!requirements || !isDeepStrictEqual(requirements, expected)) return undefined
        return {manifestVersion, requirements}
      }, claims => options.encodeFulfillment(claims), 512 * 1024)
    }) satisfies NonNullable<InvoiceProofDependencies['readOfflineFulfillmentStatus']>,
  }
}
