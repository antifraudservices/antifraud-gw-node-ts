import {randomUUID} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import type {PinnedVerificationKey} from 'antifraud-data-utils-ts/clearing-house'
import {computeRfc7638JwkThumbprint} from 'antifraud-data-utils-ts/jwk-thumbprints'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {ProofScope} from './invoice-proof-verification.js'

type Decision = Readonly<{
  operation: 'activate' | 'revoke'
  keyId: string
  expectedRevision: string | null
  decisionReference: string
}>
export type InvoiceIssuerTrustChange = Decision & Readonly<{scope: ProofScope; issuerReference: string}>
export type InvoiceIssuerEnrollmentAuthority = Readonly<{
  /** Authorize the exact enrollment or withdrawal decision from the designated controller. */
  authorizeChange(command: InvoiceIssuerTrustChange): Promise<boolean>
  /** Resolve current issuer admission for this exact buyer tenant and organization. */
  resolveVerifiedIssuer(reference: string, scope: ProofScope): Promise<boolean>
  /** Fetch the current enrolled public key for this issuer, including historical keys that remain trusted. */
  readEnrolledKey(reference: string, keyId: string): Promise<PinnedVerificationKey | undefined>
}>

type KeyBinding = Readonly<{keyId: string; thumbprint: string; revoked: boolean}>
type IssuerTrust = Readonly<{
  issuerReference: string
  revision: string
  activeKeyId: string | null
  bindings: readonly KeyBinding[]
  lastDecision: Decision
}>

const referenceShape = /^[^\s\p{Cc}]{1,256}$/u
const allowedAlgorithms = new Set(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'])
const maximumTrustRecordBytes = 256 * 1024

function isReference(value: unknown): value is string {
  return typeof value === 'string' && referenceShape.test(value)
}

function validScope(scope: ProofScope, issuerReference: string): boolean {
  return isReference(scope?.tenantId) && isReference(scope?.organizationReference) && isReference(issuerReference)
}

function publicSigningKey(key: PinnedVerificationKey | undefined, keyId: string) {
  if (!key || key.kty !== 'AKP' || !key.alg || !allowedAlgorithms.has(key.alg) || key.kid !== keyId
    || 'priv' in key || 'd' in key || !('pub' in key) || typeof key.pub !== 'string'
    || !/^[A-Za-z0-9_-]{1,4000}$/u.test(key.pub)) return undefined
  return {kty: key.kty, alg: key.alg, pub: key.pub, kid: keyId}
}

/** Trusted enrollment writes protected policy. The document runtime receives the two read resolvers. */
export function createFirestoreInvoiceIssuerTrust(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
  authority: InvoiceIssuerEnrollmentAuthority,
) {
  const index = createFirestoreProtectedDocumentIndex<ProofScope, IssuerTrust>(firestore, prefix, keys, {
    collection: 'invoice_issuer_trust', domain: 'antifraud.invoice-issuer-trust.v1',
    scope: scope => [scope.tenantId, scope.organizationReference],
    entryId: row => row.issuerReference, pageSize: 1,
    invalidCursor: () => new Error('Invalid invoice issuer trust cursor.'),
  })

  async function resolve(reference: string, scope: ProofScope, keyId?: string) {
    if (!validScope(scope, reference) || (keyId !== undefined && !isReference(keyId))) return undefined
    const owner = {tenantId: scope.tenantId, organizationReference: scope.organizationReference}
    const record = await index.get(owner, reference)
    const expected = keyId ?? record?.activeKeyId
    const bound = record?.bindings.find(binding => binding.keyId === expected)
    if (!bound || bound.revoked) return undefined
    const key = publicSigningKey(await authority.readEnrolledKey(reference, bound.keyId), bound.keyId)
    if (!key || computeRfc7638JwkThumbprint(key) !== bound.thumbprint
      || !await authority.resolveVerifiedIssuer(reference, {...owner})
      || (await index.get(owner, reference))?.revision !== record?.revision) return undefined
    return {reference, key}
  }

  return {
    resolveTrustedIssuer: (reference: string, scope: ProofScope) => resolve(reference, scope),
    resolveTrustedIssuerKey: (reference: string, scope: ProofScope, keyId: string) =>
      isReference(keyId) ? resolve(reference, scope, keyId) : Promise.resolve(undefined),

    /** Trusted controller service can recover the current version before preparing a decision. */
    async readRevision(scope: ProofScope, issuerReference: string) {
      if (!validScope(scope, issuerReference)) return undefined
      return (await index.get(scope, issuerReference))?.revision
    },

    async change(command: InvoiceIssuerTrustChange): Promise<string | undefined> {
      const {scope, issuerReference, operation, keyId, decisionReference, expectedRevision} = command
      if (!validScope(scope, issuerReference) || !isReference(keyId) || !isReference(decisionReference)
        || (operation !== 'activate' && operation !== 'revoke')
        || (expectedRevision !== null && !isReference(expectedRevision))) {
        throw new TypeError('Invalid invoice issuer trust change.')
      }
      const owner = {tenantId: scope.tenantId, organizationReference: scope.organizationReference}
      const decision = {operation, keyId, decisionReference, expectedRevision}
      if (!await authority.authorizeChange({...decision, scope: {...owner}, issuerReference})) return undefined
      const current = await index.get(owner, issuerReference)
      if (current && isDeepStrictEqual(current.lastDecision, decision)) return current.revision
      if ((current?.revision ?? null) !== expectedRevision) return undefined

      let bindings = current?.bindings ?? []
      let activeKeyId = current?.activeKeyId ?? null
      const binding = bindings.find(entry => entry.keyId === keyId)
      if (operation === 'activate') {
        if (binding) return undefined
        const key = publicSigningKey(await authority.readEnrolledKey(issuerReference, keyId), keyId)
        if (!key || !await authority.resolveVerifiedIssuer(issuerReference, {...owner})) return undefined
        const thumbprint = computeRfc7638JwkThumbprint(key)
        if (bindings.some(entry => entry.thumbprint === thumbprint)) return undefined
        bindings = [...bindings, {keyId, thumbprint, revoked: false}]
        activeKeyId = keyId
      } else {
        if (!binding || binding.revoked) return undefined
        bindings = bindings.map(entry => entry.keyId === keyId ? {...entry, revoked: true} : entry)
        if (activeKeyId === keyId) activeKeyId = null
      }

      const next = {issuerReference, revision: randomUUID(), activeKeyId, bindings, lastDecision: decision}
      // Reserve space for a withdrawal decision even when a new key cannot be admitted.
      if (operation === 'activate' && Buffer.byteLength(JSON.stringify(next)) > maximumTrustRecordBytes) {
        throw new Error('Invoice issuer trust record exceeds protected storage capacity.')
      }
      const written = await index.replaceIf(owner, next, row => (row?.revision ?? null) === expectedRevision)
      if (written) return written.revision
      const winner = await index.get(owner, issuerReference)
      return winner && isDeepStrictEqual(winner.lastDecision, decision) ? winner.revision : undefined
    },
  }
}
