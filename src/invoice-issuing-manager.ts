import {createHash} from 'node:crypto'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import type {PinnedVerificationKey} from 'antifraud-data-utils-ts/clearing-house'
import {computeRfc7638JwkThumbprint} from 'antifraud-data-utils-ts/jwk-thumbprints'
import type {AgreementParticipant} from './agreement-proof-manager.js'
import type {InvoiceProofRepository} from './firestore-invoice-proof-repository.js'
import {sameFulfillmentParticipant} from './fulfillment-signing-manager.js'
import {participantKey} from './fulfillment-request-manager.js'
import type {WorkforceActor} from './index.js'
import {registerInvoiceProof, type InvoiceEvidence, type InvoiceProofAuthority, type ProofScope, type VerifiedManifest} from './invoice-proof-verification.js'

export const invoiceIssueProofCapability = 'invoice:issue-proof'
export const invoiceIssuanceRequestPageSize = 25
const cursorShape = /^[0-9a-f]{64}$/u
const requestIdentifier = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u
const binding = /^[^\s\p{Cc}]{1,256}$/u
const detached = /^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/u
const allowedAlgorithms = new Set(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'])
const maximumOriginalBytes = 32 * 1024 * 1024

export type InvoiceIssuingRequest = Omit<InvoiceEvidence, 'proof'> & Readonly<{
  participant: AgreementParticipant
  recipient: ProofScope
  expiresAt: number
}>

export type AddressedInvoiceIssuanceRequest = Readonly<{requestId: string; invoiceReference: string}>

export interface InvoiceIssuanceRequestRepository {
  record(participant: AgreementParticipant, entry: AddressedInvoiceIssuanceRequest): Promise<AddressedInvoiceIssuanceRequest>
  get(participant: AgreementParticipant, id: string): Promise<AddressedInvoiceIssuanceRequest | undefined>
  list(participant: AgreementParticipant, after?: string): Promise<Readonly<{
    entries: readonly AddressedInvoiceIssuanceRequest[]; nextCursor?: string
  }>>
}

type RequestSource =
  | Readonly<{requests: {
      /** Resolve the current supplier approval, exact canonical invoice and enrolled buyer scope. */
      resolveInvoice(participant: AgreementParticipant, invoiceReference: string): Promise<InvoiceIssuingRequest | undefined>
      repository: InvoiceIssuanceRequestRepository
    }; resolveRequest?: never}>
  | Readonly<{requests?: never;
      /** Existing deployments may supply their own addressed issuance workflow. */
      resolveRequest(scope: ProofScope, id: string, participant: AgreementParticipant): Promise<InvoiceIssuingRequest | undefined>
    }>

export type InvoiceIssuingDependencies = InvoiceProofAuthority & RequestSource & Readonly<{
  /** Only return the organization's enrolled signing key for this active employee and assignment. */
  resolveSignerKey(id: string, participant: AgreementParticipant): Promise<PinnedVerificationKey | undefined>
  /** Decode with the shared canonical invoice manifest codec. */
  decodeManifest(bytes: Uint8Array): VerifiedManifest['manifest']
  repository: InvoiceProofRepository
  now?: () => number
}>

type Reauthenticate = () => Promise<WorkforceActor | undefined>
type IssuingMetadata = InvoiceIssuingRequest & Readonly<{manifest: VerifiedManifest['manifest']; version: string}>
type IssuingContext = IssuingMetadata & Readonly<{key: PinnedVerificationKey}>

export class InvoiceIssuingError extends Error {
  constructor(readonly code: 'invalid' | 'forbidden' | 'unavailable' | 'conflict') {
    super({
      invalid: 'Invalid invoice issuance proof request.',
      forbidden: 'Invoice issuance is not authorized.',
      unavailable: 'The invoice issuance request is unavailable.',
      conflict: 'A different proof is already registered for this invoice.',
    }[code])
  }
}

export class InvoiceIssuingManager {
  constructor(private readonly deps: InvoiceIssuingDependencies, private readonly synchronizeStandingAccess?:
    (source: ProofScope, issuer: string, version: string, originals: InvoiceEvidence['originals'],
      requireCurrentIssuance: () => Promise<void>) => Promise<unknown>) {}

  get hasAddressedRequests(): boolean {
    return !!this.deps.requests
  }

  async stage(actor: WorkforceActor, invoiceReference: string, refresh: Reauthenticate) {
    const participant = requireParticipant(actor)
    if (typeof invoiceReference !== 'string' || !requestIdentifier.test(invoiceReference)) throw new InvoiceIssuingError('invalid')
    const repository = this.deps.requests?.repository
    if (!repository) throw new InvoiceIssuingError('unavailable')
    const initial = await this.#approved(participant, invoiceReference)
    await this.#readOriginals(initial.context)
    const current = await this.#approved(await currentParticipant(participant, refresh), invoiceReference)
    if (current.requestId !== initial.requestId || !sameKey(current.context.key, initial.context.key)) {
      throw new InvoiceIssuingError('unavailable')
    }
    const recorded = await repository.record(participant, {requestId: current.requestId, invoiceReference})
    if (recorded.requestId !== current.requestId || recorded.invoiceReference !== invoiceReference) {
      throw new InvoiceIssuingError('conflict')
    }
    const readback = await repository.get(participant, current.requestId)
    if (readback?.requestId !== current.requestId || readback.invoiceReference !== invoiceReference) {
      throw new InvoiceIssuingError('unavailable')
    }
    await this.#requireCurrent(initial.context, current.requestId, refresh)
    return requestSummary(current.requestId, current.context)
  }

  async confirmStage(actor: WorkforceActor, invoiceReference: string, refresh: Reauthenticate) {
    const participant = requireParticipant(actor)
    if (!requestIdentifier.test(invoiceReference)) throw new InvoiceIssuingError('invalid')
    const {requestId, context} = await this.#approved(participant, invoiceReference)
    const entry = await this.deps.requests?.repository.get(participant, requestId)
    if (entry?.requestId !== requestId || entry.invoiceReference !== invoiceReference) {
      throw new InvoiceIssuingError('unavailable')
    }
    await this.#readOriginals(context)
    await this.#requireCurrent(context, requestId, refresh)
    return requestSummary(requestId, context)
  }

  async list(actor: WorkforceActor, after: string | undefined, refresh: Reauthenticate) {
    const participant = requireParticipant(actor)
    if (after !== undefined && !cursorShape.test(after)) throw new InvoiceIssuingError('invalid')
    const page = await this.deps.requests?.repository.list(participant, after)
    if (!page || page.entries.length > invoiceIssuanceRequestPageSize) throw new InvoiceIssuingError('unavailable')
    const entries = []
    for (const entry of page.entries) {
      try {
        const approved = await this.#approved(participant, entry.invoiceReference)
        if (approved.requestId === entry.requestId) entries.push(requestSummary(entry.requestId, approved.context))
      } catch (error) {
        if (!(error instanceof InvoiceIssuingError && error.code === 'unavailable')) throw error
      }
    }
    await currentParticipant(participant, refresh)
    return {entries, ...(page.nextCursor ? {nextCursor: page.nextCursor} : {})}
  }

  async prepare(actor: WorkforceActor, id: string, refresh: Reauthenticate) {
    const request = await this.#resolve(actor, id)
    const originals = await this.#readOriginals(request)
    await this.#requireCurrent(request, id, refresh)
    return {...reviewManifest(request), originals}
  }

  async prepareManifest(actor: WorkforceActor, id: string, refresh: Reauthenticate) {
    const request = await this.#resolve(actor, id)
    await this.#requireCurrent(request, id, refresh)
    return reviewManifest(request)
  }

  async readReviewOriginal(actor: WorkforceActor, id: string, selection: Readonly<{
    manifestVersion: string; artifactId: string
  }>, refresh: Reauthenticate) {
    const request = await this.#resolve(actor, id)
    const reference = request.originals.find(original => original.artifactId === selection.artifactId)
    if (request.version !== selection.manifestVersion || !reference) throw new InvoiceIssuingError('unavailable')
    const document = await this.#readOriginal(request, reference, maximumOriginalBytes)
    await this.#requireCurrent(request, id, refresh)
    return document
  }

  async submit(actor: WorkforceActor, id: string, manifestVersion: string, proof: string, refresh: Reauthenticate) {
    if (typeof proof !== 'string' || proof.length > 16384 || !detached.test(proof)) throw new InvoiceIssuingError('invalid')
    const request = await this.#resolve(actor, id)
    if (request.version !== manifestVersion) throw new InvoiceIssuingError('unavailable')
    const {recipient, issuerReference, manifestBytes, originals} = request
    const requireCurrentIssuance = () => this.#requireCurrent(request, id, refresh)
    const originalBytes = new Map((await this.#readOriginals(request)).map(document => [document.contentId, document.bytes]))
    // Recipient trust and the operator's enrolled organization key must designate the same signing key.
    const result = await registerInvoiceProof({
      verify: input => this.deps.verify(input),
      readOriginal: async (_scope, original) => originalBytes.get(original.artifactId),
      resolveTrustedIssuer: (reference, scope) => this.#matchTrust(reference, scope, request.key),
      repository: this.deps.repository,
    }, recipient, {issuerReference, manifestBytes, proof, originals}, async () => {
      await this.#readOriginals(request)
      await requireCurrentIssuance()
    })
    if (result.status !== 'registered') {
      throw new InvoiceIssuingError(result.status === 'verification-failed' ? 'invalid' : result.status)
    }
    const lookupIds = this.#proofRepresentations(request)
    try {
      if (await this.#hasExactProof(request, lookupIds, proof)) {
        await requireCurrentIssuance()
        if (this.synchronizeStandingAccess) {
          const representations = new Set(lookupIds.map(entry => entry.contentId))
          await this.synchronizeStandingAccess(recipient, issuerReference, result.manifestVersion,
            originals.filter(original => representations.has(original.artifactId)), requireCurrentIssuance)
          await requireCurrentIssuance()
        }
        return result
      }
    } catch {
      // A committed proof survives a withheld receipt and can be recovered by an authorized retry.
    }
    throw new InvoiceIssuingError('unavailable')
  }

  async confirmSubmission(actor: WorkforceActor, id: string, manifestVersion: string, proof: string, refresh: Reauthenticate) {
    if (typeof proof !== 'string' || proof.length > 16384 || !detached.test(proof)) throw new InvoiceIssuingError('invalid')
    const request = await this.#resolve(actor, id)
    if (request.version !== manifestVersion) throw new InvoiceIssuingError('unavailable')
    await this.#readOriginals(request)
    if (!await this.#hasExactProof(request, this.#proofRepresentations(request), proof)) {
      throw new InvoiceIssuingError('unavailable')
    }
    await this.#requireCurrent(request, id, refresh)
    return {status: 'registered' as const, manifestVersion}
  }

  #proofRepresentations(request: IssuingContext) {
    return request.manifest.documents.filter(entry => entry.role === 'invoice-pdf' || entry.role === 'invoice-ubl')
  }

  async #hasExactProof(request: IssuingContext, representations: VerifiedManifest['manifest']['documents'], proof: string) {
    const evidence = await Promise.all(representations.map(entry => this.deps.repository.get(request.recipient, entry.contentId)))
    return evidence.length === 2 && evidence.every(entry => entry?.issuerReference === request.issuerReference
      && entry.proof === proof && Buffer.from(entry.manifestBytes).equals(request.manifestBytes)
      && sameOriginals(entry.originals, request.originals))
  }

  async #resolve(actor: WorkforceActor, id: string): Promise<IssuingContext> {
    const participant = requireParticipant(actor)
    if (typeof id !== 'string' || !requestIdentifier.test(id)) throw new InvoiceIssuingError('invalid')
    try {
      if (this.deps.requests) {
        const entry = await this.deps.requests.repository.get(participant, id)
        if (entry?.requestId !== id) throw new InvoiceIssuingError('unavailable')
        const approved = await this.#approved(participant, entry.invoiceReference)
        if (approved.requestId !== id) throw new InvoiceIssuingError('unavailable')
        return approved.context
      }
      const {tenantId, organizationReference} = participant
      const request = await this.deps.resolveRequest({tenantId, organizationReference}, id, participant)
      return await this.#withKey(this.#metadata(request, participant), id)
    } catch {
      throw new InvoiceIssuingError('unavailable')
    }
  }

  async #approved(participant: AgreementParticipant, invoiceReference: string) {
    try {
      const request = await this.deps.requests?.resolveInvoice(participant, invoiceReference)
      const metadata = this.#metadata(request, participant)
      const requestId = 'request:' + createHash('sha256').update(JSON.stringify([
        'invoice-issuance-request-v1', invoiceReference, participantKey(participant),
        metadata.recipient.tenantId, metadata.recipient.organizationReference, metadata.version, metadata.expiresAt,
        metadata.originals.map(({artifactId, origin}) => [artifactId, origin]).sort(),
      ])).digest('hex')
      return {requestId, context: await this.#withKey(metadata, requestId)}
    } catch {
      throw new InvoiceIssuingError('unavailable')
    }
  }

  #metadata(resolved: InvoiceIssuingRequest | undefined, participant: AgreementParticipant): IssuingMetadata {
    const request = structuredClone(resolved)
    const {organizationReference} = participant
    if (!request || !sameFulfillmentParticipant(request.participant, participant)
      || request.issuerReference !== organizationReference
      || !validBinding(request.recipient.tenantId) || !validBinding(request.recipient.organizationReference)
      || request.recipient.organizationReference === organizationReference
      || !Number.isSafeInteger(request.expiresAt) || request.expiresAt <= this.#now()
      || !(request.manifestBytes instanceof Uint8Array) || !request.manifestBytes.length || request.manifestBytes.length > 65536
      || !Array.isArray(request.originals) || request.originals.length < 2 || request.originals.length > 64) {
      throw new InvoiceIssuingError('unavailable')
    }
    const manifest = this.deps.decodeManifest(new Uint8Array(request.manifestBytes))
    const expected = new Set(request.originals.map(({artifactId, origin}) => {
      assertSha3_384EvidenceContentId(artifactId)
      if (origin !== 'uploaded' && origin !== 'linked') throw new InvoiceIssuingError('unavailable')
      return artifactId
    }))
    if (manifest.issuerReference !== organizationReference || expected.size !== request.originals.length
      || manifest.documents.length !== expected.size || !manifest.documents.every(doc => expected.delete(doc.contentId))) {
      throw new InvoiceIssuingError('unavailable')
    }
    return {...request, participant, manifest, version: contentId(request.manifestBytes)}
  }

  async #withKey(request: IssuingMetadata, id: string): Promise<IssuingContext> {
    const key = structuredClone(await this.deps.resolveSignerKey(id, request.participant))
    if (!key || !validBinding(key.kid) || key.kty !== 'AKP' || !allowedAlgorithms.has(key.alg ?? '')
      || 'priv' in key || 'd' in key || !await this.#matchTrust(request.issuerReference, request.recipient, key)) {
      throw new InvoiceIssuingError('unavailable')
    }
    return {...request, key}
  }

  async #matchTrust(reference: string, scope: ProofScope, key: PinnedVerificationKey) {
    const trust = await this.deps.resolveTrustedIssuer(reference, scope)
    return trust?.reference === reference && sameKey(trust.key, key) ? trust : undefined
  }

  async #readOriginals(request: IssuingContext) {
    let remaining = maximumOriginalBytes
    const documents = []
    for (const reference of request.originals) {
      const document = await this.#readOriginal(request, reference, remaining)
      remaining -= document.bytes.byteLength
      documents.push(document)
    }
    return documents
  }

  async #readOriginal(request: IssuingContext, reference: InvoiceEvidence['originals'][number], limit: number) {
    try {
      const bytes = await this.deps.readOriginal(request.recipient, reference)
      if (!(bytes instanceof Uint8Array) || !bytes.length || bytes.byteLength > limit
        || contentId(bytes) !== reference.artifactId) throw new InvoiceIssuingError('unavailable')
      const document = request.manifest.documents.find(entry => entry.contentId === reference.artifactId)!
      return {...document, bytes: new Uint8Array(bytes)}
    } catch {
      throw new InvoiceIssuingError('unavailable')
    }
  }

  async #requireCurrent(initial: IssuingContext, id: string, refresh: Reauthenticate) {
    const actor = await refresh()
    if (!actor || !sameFulfillmentParticipant(actor, initial.participant)) throw new InvoiceIssuingError('unavailable')
    const current = await this.#resolve(actor, id)
    if (current.version !== initial.version || current.expiresAt !== initial.expiresAt || current.expiresAt <= this.#now()
      || current.recipient.tenantId !== initial.recipient.tenantId
      || current.recipient.organizationReference !== initial.recipient.organizationReference
      || !sameKey(current.key, initial.key) || !sameOriginals(current.originals, initial.originals)) {
      throw new InvoiceIssuingError('unavailable')
    }
  }

  #now() {
    return this.deps.now?.() ?? Date.now()
  }
}

function reviewManifest(request: IssuingContext) {
  return {
    manifestVersion: request.version, issuerReference: request.issuerReference,
    invoiceReference: request.manifest.invoiceReference, keyId: request.key.kid!, payload: request.manifestBytes,
  }
}

function requestSummary(requestId: string, request: IssuingMetadata) {
  return {requestId, invoiceReference: request.manifest.invoiceReference, manifestVersion: request.version, expiresAt: request.expiresAt}
}

function requireParticipant(actor: WorkforceActor): AgreementParticipant {
  const {tenantId, organizationReference, employeeReference, assignmentReference} = actor
  if (!actor.active || !actor.groupReferences.length || !actor.capabilities.includes(invoiceIssueProofCapability)
    || !assignmentReference || ![tenantId, organizationReference, employeeReference, assignmentReference].every(validBinding)) {
    throw new InvoiceIssuingError('forbidden')
  }
  return Object.freeze({tenantId, organizationReference, employeeReference, assignmentReference})
}

async function currentParticipant(participant: AgreementParticipant, refresh: Reauthenticate) {
  const actor = await refresh()
  if (!actor || !sameFulfillmentParticipant(actor, participant)) throw new InvoiceIssuingError('unavailable')
  return requireParticipant(actor)
}

function contentId(bytes: Uint8Array): string {
  return buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
}

function validBinding(value: unknown): value is string {
  return typeof value === 'string' && binding.test(value)
}

function sameKey(left: PinnedVerificationKey, right: PinnedVerificationKey): boolean {
  return 'alg' in left && 'alg' in right && left.kid === right.kid && left.alg === right.alg && left.kty === right.kty
    && computeRfc7638JwkThumbprint(left) === computeRfc7638JwkThumbprint(right)
}

function sameOriginals(left: InvoiceEvidence['originals'], right: InvoiceEvidence['originals']): boolean {
  const origins = new Map(right.map(reference => [reference.artifactId, reference.origin]))
  return left.length === right.length && left.every(({artifactId, origin}) => origins.get(artifactId) === origin && origins.delete(artifactId))
}
