import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import type {PinnedVerificationKey} from 'antifraud-data-utils-ts/clearing-house'
import {computeRfc7638JwkThumbprint} from 'antifraud-data-utils-ts/jwk-thumbprints'
import type {AgreementParticipant} from './agreement-proof-manager.js'
import type {FulfillmentAcceptanceRepository} from './fulfillment-storage.js'
import type {FulfillmentProofSubject, InvoiceFulfillmentAuthority} from './invoice-fulfillment-verification.js'
import type {ProofScope} from './invoice-proof-verification.js'
import type {WorkforceActor} from './index.js'

const identifier = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u
const binding = /^[^\s\p{Cc}]{1,256}$/u
const detached = /^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/u
const maximumOriginalBytes = 8 * 1024 * 1024
const allowedAlgorithms = new Set(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'])
export const fulfillmentSignCapability = 'fulfillment:accept'

type Original = Readonly<{artifactId: string; origin: 'uploaded' | 'linked'}>
export type FulfillmentSigningRequest = Readonly<{
  participant: AgreementParticipant
  subject: FulfillmentProofSubject
  original: Original
  originalOwner?: ProofScope
  mediaType?: 'application/pdf' | 'application/xml'
  expiresAt: number
}>

export type FulfillmentSigningDependencies = Pick<InvoiceFulfillmentAuthority, 'verify'> & Readonly<{
  /** Resolve the current invitation, source and enrolled participant from authoritative receipt intake. */
  resolveRequest(scope: ProofScope, requestId: string, participant: AgreementParticipant): Promise<FulfillmentSigningRequest | undefined>
  readOriginal(scope: ProofScope, original: Original): Promise<Uint8Array | undefined>
  resolveSignerKey(requestId: string, participant: AgreementParticipant): Promise<PinnedVerificationKey | undefined>
  encode(subject: FulfillmentProofSubject): Uint8Array
  repository: FulfillmentAcceptanceRepository
  now?: () => number
}>

export class FulfillmentSigningError extends Error {
  constructor(readonly code: 'invalid' | 'forbidden' | 'unavailable' | 'conflict') {
    super({
      invalid: 'Invalid fulfillment acceptance proof.',
      forbidden: 'Fulfillment signing is not authorized.',
      unavailable: 'The fulfillment signing request is unavailable.',
      conflict: 'A different acceptance is already registered for this original.',
    }[code])
  }
}

type SigningContext = Required<FulfillmentSigningRequest> & Readonly<{
  scope: ProofScope; key: PinnedVerificationKey; signingPayload: Uint8Array
}>

type Reauthenticate = () => Promise<WorkforceActor | undefined>

export class FulfillmentSigningManager {
  constructor(private readonly deps: FulfillmentSigningDependencies) {}

  async prepare(actor: WorkforceActor, requestId: string, reauthenticate: Reauthenticate) {
    const initial = await this.#metadata(actor, requestId)
    const originalBytes = await this.#read(initial)
    await this.#current(initial, requestId, reauthenticate)
    return {
      contentId: initial.subject.contentId, documentReference: initial.subject.documentReference,
      role: initial.subject.role, supplierReference: initial.subject.supplierReference,
      receiverReference: initial.subject.receiverReference,
      mediaType: initial.mediaType, originalBytes, signingPayload: initial.signingPayload, keyId: initial.key.kid!,
    }
  }

  submit(actor: WorkforceActor, requestId: string, proof: string, reauthenticate: Reauthenticate) {
    return this.#register(actor, requestId, proof, reauthenticate, true)
  }

  confirmSubmission(actor: WorkforceActor, requestId: string, proof: string, reauthenticate: Reauthenticate) {
    return this.#register(actor, requestId, proof, reauthenticate, false)
  }

  async #register(actor: WorkforceActor, requestId: string, proof: string, reauthenticate: Reauthenticate, commit: boolean) {
    if (typeof proof !== 'string' || proof.length > 16384 || !detached.test(proof)) throw new FulfillmentSigningError('invalid')
    const initial = await this.#metadata(actor, requestId)
    const original = await this.#read(initial)
    try {
      const {role, contentId, documentReference, supplierReference, receiverReference} = initial.subject
      await this.deps.verify({
        supplierReference, document: {role, contentId, documentReference, mediaType: initial.mediaType},
        original, proof, trustedReceiver: {reference: receiverReference, key: structuredClone(initial.key)},
      })
    } catch {
      throw new FulfillmentSigningError('invalid')
    }
    // Recheck the provider copy and current assignment after signature verification.
    await this.#read(initial)
    const current = await this.#current(initial, requestId, reauthenticate)
    const {scope, subject} = current
    if (commit && !await this.deps.repository.bind(scope, subject, proof)) throw new FulfillmentSigningError('conflict')
    if (await this.deps.repository.get(scope, subject) !== proof) throw new FulfillmentSigningError('unavailable')
    await this.#current(current, requestId, reauthenticate)
    return {status: 'registered' as const, contentId: subject.contentId, documentReference: subject.documentReference}
  }

  async #metadata(actor: WorkforceActor, requestId: string): Promise<SigningContext> {
    const participant = requireFulfillmentParticipant(actor)
    if (typeof requestId !== 'string' || !identifier.test(requestId)) throw new FulfillmentSigningError('invalid')
    const {tenantId, organizationReference} = participant
    const scope = Object.freeze({tenantId, organizationReference})
    const resolved = await this.deps.resolveRequest(scope, requestId, participant)
    if (!resolved) throw new FulfillmentSigningError('unavailable')
    const {participant: addressed, subject, original, expiresAt, originalOwner = scope} = structuredClone(resolved)
    const mediaType = resolved.mediaType ?? 'application/pdf'
    if (!sameFulfillmentParticipant(addressed, participant) || subject.receiverReference !== organizationReference
      || subject.contentId !== original.artifactId || !Number.isSafeInteger(expiresAt) || expiresAt <= this.#now()
      || (mediaType !== 'application/pdf' && mediaType !== 'application/xml')
      || ![originalOwner.tenantId, originalOwner.organizationReference].every(id => typeof id === 'string' && binding.test(id))
      || (original.origin !== 'uploaded' && original.origin !== 'linked')) throw new FulfillmentSigningError('unavailable')
    try {
      const resolvedKey = await this.deps.resolveSignerKey(requestId, participant)
      if (!resolvedKey?.kid || !binding.test(resolvedKey.kid) || resolvedKey.kty !== 'AKP'
        || !allowedAlgorithms.has(resolvedKey.alg ?? '') || 'priv' in resolvedKey || 'd' in resolvedKey) {
        throw new Error('The receiving key is unavailable.')
      }
      const key = structuredClone(resolvedKey)
      const signingPayload = new Uint8Array(this.deps.encode(structuredClone(subject)))
      if (!signingPayload.length || signingPayload.length > 4096) throw new Error('Invalid signing payload.')
      return {participant, scope, subject, original, originalOwner, expiresAt, mediaType, key, signingPayload}
    } catch {
      throw new FulfillmentSigningError('unavailable')
    }
  }

  async #read(context: {originalOwner: ProofScope; original: Original}): Promise<Uint8Array> {
    try {
      const bytes = await this.deps.readOriginal(context.originalOwner, context.original)
      if (bytes instanceof Uint8Array && bytes.length && bytes.length <= maximumOriginalBytes
        && buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest()) === context.original.artifactId) {
        return new Uint8Array(bytes)
      }
    } catch {
      // An absent copy and a substituted copy have the same external result.
    }
    throw new FulfillmentSigningError('unavailable')
  }

  async #current(
    initial: SigningContext,
    requestId: string,
    refresh: Reauthenticate,
  ) {
    const actor = await refresh()
    if (!actor || !sameFulfillmentParticipant(actor, initial.participant)) throw new FulfillmentSigningError('unavailable')
    const current = await this.#metadata(actor, requestId)
    if (current.expiresAt !== initial.expiresAt || current.expiresAt <= this.#now()
      || current.original.origin !== initial.original.origin || current.mediaType !== initial.mediaType
      || current.originalOwner.tenantId !== initial.originalOwner.tenantId
      || current.originalOwner.organizationReference !== initial.originalOwner.organizationReference
      || current.key.kid !== initial.key.kid
      || computeRfc7638JwkThumbprint(current.key) !== computeRfc7638JwkThumbprint(initial.key)
      || !Buffer.from(current.signingPayload).equals(initial.signingPayload)) throw new FulfillmentSigningError('unavailable')
    return current
  }

  #now() {
    return this.deps.now?.() ?? Date.now()
  }

}

export function requireFulfillmentParticipant(actor: WorkforceActor, capability = fulfillmentSignCapability): AgreementParticipant {
  const {tenantId, organizationReference, employeeReference, assignmentReference} = actor
  if (!actor.active || !actor.groupReferences.length || !actor.capabilities.includes(capability)
    || !assignmentReference || ![tenantId, organizationReference, employeeReference, assignmentReference].every(id => binding.test(id))) {
    throw new FulfillmentSigningError('forbidden')
  }
  return Object.freeze({tenantId, organizationReference, employeeReference, assignmentReference})
}

export function sameFulfillmentParticipant(left: WorkforceActor | AgreementParticipant, right: AgreementParticipant): boolean {
  return left.tenantId === right.tenantId && left.organizationReference === right.organizationReference
    && left.employeeReference === right.employeeReference && left.assignmentReference === right.assignmentReference
}
