import {createHash} from 'node:crypto'
import {decodeProtectedHeader} from 'jose'
import {assertSha3_384EvidenceContentId, buildDidCommInlineBinaryAttachment, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import type {PinnedVerificationKey} from 'antifraud-data-utils-ts/clearing-house'
import {computeRfc7638JwkThumbprint} from 'antifraud-data-utils-ts/jwk-thumbprints'
import {
  checkInvoiceFulfillment, type InvoiceFulfillmentAuthority, type InvoiceFulfillmentReference,
} from './invoice-fulfillment-verification.js'
import type {InvoiceProofRepository} from './firestore-invoice-proof-repository.js'
import {InvoiceIndexError, invoicePdfLimit, type InvoiceDocumentIndex} from './invoice-document-index.js'
import type {WorkforceActor} from './index.js'
import {checkoutReceiptLimit, readSandboxCheckoutReference, type AddressedInvoiceIntakeSource} from './addressed-invoice-intake.js'
import {assertSameActor} from './credential-presentation-verification.js'

export type ProofScope = Readonly<{tenantId: string; organizationReference: string}>
type OriginalReference = Readonly<{artifactId: string; origin: 'uploaded' | 'linked'}>
type TrustedInvoiceIssuer = Readonly<{reference: string; key: PinnedVerificationKey}>
type ResolveInvoiceIssuer = (reference: string, scope: ProofScope) => Promise<TrustedInvoiceIssuer | undefined>
export type InvoiceEvidence = Readonly<{
  issuerReference: string
  manifestBytes: Uint8Array
  proof: string
  originals: readonly OriginalReference[]
}>
type VerifyEvidenceInput = Readonly<{
  manifestBytes: Uint8Array
  proof: string
  trustedIssuer: TrustedInvoiceIssuer
  originals: readonly Readonly<{contentId: string; bytes: Uint8Array}>[]
}>
export type VerifiedManifest = Readonly<{
  versionId: string
  manifest: Readonly<{
    issuerReference: string
    invoiceReference: string
    documents: readonly InvoiceFulfillmentReference[]
  }>
}>

export type InvoiceProofAuthority = Readonly<{
  /** Resolve the current issuing key. The proof is not a source of trust. */
  resolveTrustedIssuer: ResolveInvoiceIssuer
  /** Read the immutable original or the current exact version from a governed provider. */
  readOriginal(scope: ProofScope, original: OriginalReference): Promise<Uint8Array | undefined>
  /** Delegate canonical manifest and detached signature validation to the shared verifier. */
  verify(input: VerifyEvidenceInput): Promise<VerifiedManifest>
}>

type OfflineProofEnvelope = Readonly<{bytes: Uint8Array; proof: string}>
export type OfflineFulfillmentStatusRequest = Readonly<{
  manifestVersion: string
  requirements: readonly Readonly<{contentId: string; receiverReference: string; key: PinnedVerificationKey}>[]
}>

export type UblSupplierIdentity = Readonly<{supplierId: string; supplierIdScheme?: string}>

export type AccountingSupplierIdentity = Readonly<{
  /** Read the supplier identifier from the exact, already verified UBL original. */
  readUblSupplier(original: Uint8Array): UblSupplierIdentity
  /** Resolve the current identifier approved for this signing organization in this buyer's index. */
  resolveApprovedSupplier(scope: ProofScope, issuerReference: string): Promise<UblSupplierIdentity | undefined>
}>

export type InvoiceProofDependencies = InvoiceProofAuthority & Readonly<{
  /** Resolve an exact currently trusted verification key for an already registered proof. No active-key fallback. */
  resolveTrustedIssuerKey?(reference: string, scope: ProofScope, keyId: string): Promise<TrustedInvoiceIssuer | undefined>
  /** Resolve evidence registered for the exact owner and invoice version. */
  resolveEvidence(scope: ProofScope, artifactId: string): Promise<InvoiceEvidence | undefined>
  fulfillmentAcceptance?: InvoiceFulfillmentAuthority
  accountingSupplierIdentity?: AccountingSupplierIdentity
  /** A governed status authority supplies a current, signed offline snapshot for this exact scope and key. */
  readOfflineStatus?(scope: ProofScope, issuer: TrustedInvoiceIssuer): Promise<OfflineProofEnvelope | undefined>
  /** Sign the exact receiving requirements and independently verify their current authority. */
  readOfflineFulfillmentStatus?(scope: ProofScope, evidence: OfflineFulfillmentStatusRequest): Promise<OfflineProofEnvelope | undefined>
}>

type VerificationFailure = 'unavailable' | 'verification-failed'
type VerifiedEvidence =
  | Readonly<{status: VerificationFailure}>
  | Readonly<{
      status: 'verified'; verified: VerifiedManifest; evidence: InvoiceEvidence
      originals: VerifyEvidenceInput['originals']; issuer: TrustedInvoiceIssuer; resolveIssuer: ResolveInvoiceIssuer
    }>

export const invoiceOfflineCapability = 'document:export-offline'
export const invoiceOfflineMediaType = 'application/vnd.antifraud.offline-invoice+json'

export type InvoiceProofReceipt = Readonly<{artifactId: string}> & (
  | Readonly<{status: 'no-proof' | 'unavailable' | 'verification-failed'}>
  | Readonly<{
      status: 'verified'
      issuerReference: string
      invoiceReference: string
      manifestVersion: string
      verifiedOriginals: number
      fulfillmentOriginals: number
      acceptedFulfillmentOriginals?: number
      representation?: 'invoice-pdf' | 'invoice-ubl'
      invoiceOriginals?: Readonly<{pdfArtifactId: string; ublArtifactId: string}>
      checkoutReceiptArtifactId?: string
      offlineExportAvailable?: true
    }>
)

const invoiceCommunicationChunkSize = 32 * 1024
const invoiceCommunicationMediaTypes = {
  'invoice-pdf': 'application/pdf',
  'invoice-ubl': 'application/xml',
  'checkout-receipt': 'application/json',
} as const
type ChunkRepresentation = keyof typeof invoiceCommunicationMediaTypes
type ChunkRequest = Readonly<{representation: ChunkRepresentation; offset: number}>

const maximumEvidenceBytes = 32 * 1024 * 1024

/** Execution view of a Communication batch already authenticated and admitted by the transport. */
type AdmittedInvoiceVerificationBatch = Readonly<{
  messageId: string
  threadId: string
  entries: readonly Readonly<{
    communication: Readonly<{id: string}>
    attachments: readonly unknown[]
    operations: readonly Readonly<{
      type: string
      id: string
      meta: Readonly<{request: Readonly<{method: string; operation: string}>; manifestVersion?: unknown; representation?: unknown; offset?: unknown}>
    }>[]
  }>[]
}>

export class InvoiceProofVerification {
  constructor(private readonly deps: InvoiceProofDependencies & {
    index: Pick<InvoiceDocumentIndex, 'exactEntry'>
    findCheckoutReceipt?: AddressedInvoiceIntakeSource['repository']['findCheckoutReceipt']
  }) {}

  /** Produce an internal result for the admitted sender's authenticated reply transport. */
  async executeCommunicationBatch(actor: WorkforceActor, batch: AdmittedInvoiceVerificationBatch,
    resolveCurrentActor: () => Promise<WorkforceActor | undefined>) {
    const jobs = batch.entries.flatMap(({communication, operations, attachments}) => {
      if (attachments.length || !operations.length) throw new InvoiceIndexError('invalid')
      return operations.map(({type, id, meta}) => {
        const {manifestVersion, request, representation, offset} = meta
        if (type !== 'DigitalDocument' || request.method !== 'GET' || typeof manifestVersion !== 'string') {
          throw new InvoiceIndexError('invalid')
        }
        let chunk: ChunkRequest | undefined
        if (request.operation === 'read-invoice-chunk') {
          if ((representation !== 'invoice-pdf' && representation !== 'invoice-ubl' && representation !== 'checkout-receipt')
            || typeof offset !== 'number' || !Number.isSafeInteger(offset) || offset < 0
            || offset >= invoicePdfLimit || offset % invoiceCommunicationChunkSize !== 0
            || (representation === 'checkout-receipt' && offset !== 0)) throw new InvoiceIndexError('invalid')
          chunk = {representation, offset}
        } else if (request.operation !== 'verify-invoice' || representation !== undefined || offset !== undefined) {
          throw new InvoiceIndexError('invalid')
        }
        try {
          assertSha3_384EvidenceContentId(id)
          assertSha3_384EvidenceContentId(manifestVersion)
        } catch {
          throw new InvoiceIndexError('invalid')
        }
        return {communicationId: communication.id, artifactId: id, manifestVersion, chunk}
      })
    })
    if (!jobs.length || jobs.length > 25 || (jobs.length !== 1 && jobs.some(job => job.chunk))) {
      throw new InvoiceIndexError('invalid')
    }

    async function refreshActor(): Promise<WorkforceActor> {
      const current = await resolveCurrentActor()
      if (!actor.assignmentReference || !current?.active || !current.groupReferences.length
        || !current.capabilities.includes('confidential-artifact:read')) throw new InvoiceIndexError('unavailable')
      try {assertSameActor(current, actor)} catch {throw new InvoiceIndexError('unavailable')}
      return current
    }

    const results = []
    let chunkOutput
    for (const job of jobs) {
      const receipt = await this.check(await refreshActor(), job.artifactId, refreshActor, true)
      if (receipt.status !== 'verified' || receipt.manifestVersion !== job.manifestVersion || !receipt.invoiceOriginals) {
        throw new InvoiceIndexError('unavailable')
      }
      if (job.chunk) {
        const part = await this.#readCommunicationChunk(await refreshActor(), job.artifactId, job.chunk, receipt)
        const fresh = await this.check(await refreshActor(), job.artifactId, refreshActor, true)
        if (fresh.status !== 'verified' || fresh.manifestVersion !== receipt.manifestVersion
          || fresh.issuerReference !== receipt.issuerReference || fresh.invoiceReference !== receipt.invoiceReference
          || fresh.invoiceOriginals?.pdfArtifactId !== receipt.invoiceOriginals.pdfArtifactId
          || fresh.invoiceOriginals?.ublArtifactId !== receipt.invoiceOriginals.ublArtifactId
          || (job.chunk.representation === 'checkout-receipt' && fresh.checkoutReceiptArtifactId !== part.meta.artifactId)) {
          throw new InvoiceIndexError('unavailable')
        }
        chunkOutput = {body: {data: [{type: 'Communication', id: job.communicationId,
          meta: part.meta, relationships: {attachments: {data: [{type: 'Attachment', id: part.attachment.id}]}}}]},
        attachments: [part.attachment]}
      }
      results.push({communicationId: job.communicationId, receipt: {...receipt, invoiceOriginals: receipt.invoiceOriginals}})
    }
    for (const {receipt} of results) {
      const current = await refreshActor()
      await this.deps.index.exactEntry(current, receipt.invoiceOriginals.pdfArtifactId)
      await this.deps.index.exactEntry(current, receipt.invoiceOriginals.ublArtifactId)
    }
    await refreshActor()
    return {inReplyTo: batch.messageId, threadId: batch.threadId, results, ...chunkOutput}
  }

  async #readCommunicationChunk(actor: WorkforceActor, selectedId: string, {representation, offset}: ChunkRequest,
    proof: Extract<InvoiceProofReceipt, {status: 'verified'}>) {
    const receipt = representation === 'checkout-receipt'
    const artifactId = receipt ? proof.checkoutReceiptArtifactId
      : representation === 'invoice-pdf' ? proof.invoiceOriginals?.pdfArtifactId : proof.invoiceOriginals?.ublArtifactId
    if (!artifactId || (!receipt && artifactId !== selectedId)) throw new InvoiceIndexError('unavailable')
    const mediaType = invoiceCommunicationMediaTypes[representation]
    const indexed = receipt ? undefined : await this.deps.index.exactEntry(actor, artifactId)
    if (indexed && indexed.mediaType !== mediaType) throw new InvoiceIndexError('unavailable')
    const scope = {tenantId: actor.tenantId, organizationReference: actor.organizationReference}
    const bytes = await this.deps.readOriginal(scope, {artifactId, origin: indexed?.origin ?? 'uploaded'})
    if (!bytes || bytes.byteLength <= offset || bytes.byteLength > (receipt ? checkoutReceiptLimit : invoicePdfLimit)
      || buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest()) !== artifactId) {
      throw new InvoiceIndexError('unavailable')
    }
    return {meta: {artifactId, representation, offset, totalBytes: bytes.byteLength},
      attachment: buildDidCommInlineBinaryAttachment({id: 'invoice-original-chunk', mediaType,
        bytes: bytes.subarray(offset, offset + invoiceCommunicationChunkSize)})}
  }

  async check(actor: WorkforceActor, artifactId: string,
    refreshActor: () => Promise<WorkforceActor> = async () => actor,
    includeOriginals = false): Promise<InvoiceProofReceipt> {
    const invoice = await this.deps.index.exactEntry(actor, artifactId)
    const scope = {tenantId: actor.tenantId, organizationReference: actor.organizationReference}
    const receipt = await this.#checkOriginal(scope, artifactId, invoice.origin, {mediaType: invoice.mediaType, includeOriginals})
    let current = await refreshActor()
    if (current.tenantId !== scope.tenantId || current.organizationReference !== scope.organizationReference) {
      throw new InvoiceIndexError('unavailable')
    }
    await this.deps.index.exactEntry(current, artifactId)
    let checkoutReceiptArtifactId: string | undefined
    if (receipt.status === 'verified' && receipt.invoiceOriginals) {
      const {pdfArtifactId, ublArtifactId} = receipt.invoiceOriginals
      const [pdf, ubl] = await Promise.all([
        this.deps.index.exactEntry(current, pdfArtifactId),
        this.deps.index.exactEntry(current, ublArtifactId),
      ])
      if (pdf.mediaType !== 'application/pdf' || ubl.mediaType !== 'application/xml') throw new InvoiceIndexError('unavailable')
      checkoutReceiptArtifactId = await this.#findVerifiedCheckoutReceipt(scope, receipt.invoiceOriginals, receipt.invoiceReference)
      if (checkoutReceiptArtifactId) {
        const fresh = await this.#checkOriginal(scope, artifactId, invoice.origin, {mediaType: invoice.mediaType})
        if (fresh.status !== 'verified' || fresh.manifestVersion !== receipt.manifestVersion
          || fresh.invoiceReference !== receipt.invoiceReference || fresh.issuerReference !== receipt.issuerReference) {
          throw new InvoiceIndexError('unavailable')
        }
      }
      current = await refreshActor()
      if (current.tenantId !== scope.tenantId || current.organizationReference !== scope.organizationReference) {
        throw new InvoiceIndexError('unavailable')
      }
      await Promise.all([
        this.deps.index.exactEntry(current, pdfArtifactId),
        this.deps.index.exactEntry(current, ublArtifactId),
      ])
    }
    if (receipt.status !== 'verified') return receipt
    return {...receipt, ...(checkoutReceiptArtifactId ? {checkoutReceiptArtifactId} : {}),
      ...(this.deps.readOfflineStatus && current.capabilities.includes(invoiceOfflineCapability)
        ? {offlineExportAvailable: true as const} : {})}
  }

  async #findVerifiedCheckoutReceipt(scope: ProofScope, originals: {pdfArtifactId: string; ublArtifactId: string}, invoiceReference: string) {
    try {
      const artifactId = await this.deps.findCheckoutReceipt?.(scope, originals)
      if (!artifactId) return
      const receipt = await this.deps.readOriginal(scope, {artifactId, origin: 'uploaded'})
      if (receipt && readSandboxCheckoutReference(receipt) === invoiceReference
        && buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(receipt).digest()) === artifactId) return artifactId
    } catch {
      // An unreadable checkout receipt does not change the invoice's independently verified proof.
    }
  }

  /** The disclosure manager has already authorized this exact indexed origin. */
  checkForGrant(scope: ProofScope, artifactId: string, origin: OriginalReference['origin']): Promise<InvoiceProofReceipt> {
    return this.#checkOriginal(scope, artifactId, origin, {includeRepresentation: true, accountingDisclosure: true})
  }

  /** The settlement manager has already authorized the adjudication and selected the indexed PDF. */
  checkForSettlement(scope: ProofScope, artifactId: string, origin: OriginalReference['origin']): Promise<InvoiceProofReceipt> {
    return this.#checkOriginal(scope, artifactId, origin, {mediaType: 'application/pdf', includeRepresentation: true})
  }

  async #checkOriginal(
    scope: ProofScope, artifactId: string, origin: OriginalReference['origin'],
    {mediaType, includeRepresentation, includeOriginals, accountingDisclosure}: {
      mediaType?: string; includeRepresentation?: boolean; includeOriginals?: boolean; accountingDisclosure?: boolean
    },
  ): Promise<InvoiceProofReceipt> {
    const result = await this.#resolve(scope, artifactId, origin, mediaType)
    if (result.status !== 'verified') return {status: result.status, artifactId}
    const {manifest, versionId} = result.verified
    const representation = manifest.documents.find(document => document.contentId === artifactId)?.role
    if (representation !== 'invoice-pdf' && representation !== 'invoice-ubl') return {status: 'verification-failed', artifactId}
    let acceptedFulfillmentOriginals: number | undefined
    if (this.deps.fulfillmentAcceptance) {
      try {
        const acceptance = await checkInvoiceFulfillment(this.deps.fulfillmentAcceptance, scope, manifest, result.issuer.key, result.originals)
        if (acceptance.status !== 'verified') return {status: acceptance.status, artifactId}
        acceptedFulfillmentOriginals = acceptance.count
      } catch {
        return {status: 'unavailable', artifactId}
      }
    }
    const supplierPolicy = accountingDisclosure ? this.deps.accountingSupplierIdentity : undefined
    if (supplierPolicy || this.deps.fulfillmentAcceptance) {
      try {
        if (supplierPolicy) {
          const failure = await checkAccountingSupplier(supplierPolicy, scope, result)
          if (failure) return {status: failure, artifactId}
        }
        if (!await issuerStillTrusted(result.resolveIssuer, scope, result.issuer)) return {status: 'unavailable', artifactId}
      } catch {
        return {status: 'unavailable', artifactId}
      }
    }
    const pdf = includeOriginals ? manifest.documents.find(document => document.role === 'invoice-pdf') : undefined
    const ubl = includeOriginals ? manifest.documents.find(document => document.role === 'invoice-ubl') : undefined
    if (includeOriginals && (!pdf || !ubl || pdf.contentId === ubl.contentId
      || pdf.mediaType !== 'application/pdf' || ubl.mediaType !== 'application/xml')) {
      return {status: 'verification-failed', artifactId}
    }
    return {
      status: 'verified', artifactId, issuerReference: manifest.issuerReference, invoiceReference: manifest.invoiceReference,
      manifestVersion: versionId, verifiedOriginals: manifest.documents.length,
      ...(includeRepresentation ? {representation} : {}),
      ...(pdf && ubl ? {invoiceOriginals: {pdfArtifactId: pdf.contentId, ublArtifactId: ubl.contentId}} : {}),
      fulfillmentOriginals: manifest.documents.filter(document => !isInvoiceRepresentation(document)).length,
      ...(acceptedFulfillmentOriginals === undefined ? {} : {acceptedFulfillmentOriginals}),
    }
  }

  async exportOffline(actor: WorkforceActor, artifactId: string) {
    if (!actor.capabilities.includes(invoiceOfflineCapability)) throw new InvoiceIndexError('forbidden')
    const invoice = await this.deps.index.exactEntry(actor, artifactId)
    if (!this.deps.readOfflineStatus) throw new InvoiceIndexError('unavailable')
    const scope = {tenantId: actor.tenantId, organizationReference: actor.organizationReference}
    const result = await this.#resolve(scope, artifactId, invoice.origin, invoice.mediaType)
    if (result.status !== 'verified') throw new InvoiceIndexError('unavailable')
    try {
      const snapshot = await this.deps.readOfflineStatus(scope, structuredClone(result.issuer))
      const base = {
        manifest: Buffer.from(result.evidence.manifestBytes).toString('base64'),
        proof: result.evidence.proof,
        snapshot: encodeOfflineSnapshot(snapshot, 16384),
        originals: result.originals.map(({contentId, bytes}) => ({contentId, bytes: Buffer.from(bytes).toString('base64')})),
      }
      const fulfillment = this.deps.readOfflineFulfillmentStatus
        ? await this.#exportFulfillment(scope, result, this.deps.readOfflineFulfillmentStatus) : undefined
      if (!await issuerStillTrusted(result.resolveIssuer, scope, result.issuer)) throw new InvoiceIndexError('unavailable')
      return fulfillment ? {...base, profile: 'offline-invoice-package-v2', fulfillment}
        : {...base, profile: 'offline-invoice-package-v1'}
    } catch {
      throw new InvoiceIndexError('unavailable')
    }
  }

  async #exportFulfillment(
    scope: ProofScope,
    result: Extract<VerifiedEvidence, {status: 'verified'}>,
    readStatus: NonNullable<InvoiceProofDependencies['readOfflineFulfillmentStatus']>,
  ) {
    const authority = this.deps.fulfillmentAcceptance
    if (!authority) throw new InvoiceIndexError('unavailable')
    let bundle: {
      snapshot: ReturnType<typeof encodeOfflineSnapshot>
      proofs: {contentId: string; proof: string}[]
    } | undefined
    const checked = await checkInvoiceFulfillment(authority, scope, result.verified.manifest, result.issuer.key,
      result.originals, async accepted => {
        const requirements = accepted.map(({selection, trust}) => ({
          contentId: selection.contentId, receiverReference: selection.receiverReference, key: trust.key,
        }))
        const status = await readStatus(scope, {manifestVersion: result.verified.versionId, requirements})
        bundle = {
          snapshot: encodeOfflineSnapshot(status, 512 * 1024),
          proofs: accepted.map(({selection, proof}) => ({contentId: selection.contentId, proof})),
        }
      })
    if (checked.status !== 'verified' || !bundle) throw new InvoiceIndexError('unavailable')
    return bundle
  }

  async #resolve(
    scope: ProofScope, artifactId: string, origin: OriginalReference['origin'], mediaType?: string,
  ): Promise<VerifiedEvidence | {status: 'no-proof'}> {
    try {
      const evidence = await this.deps.resolveEvidence(scope, artifactId)
      if (!evidence) return {status: 'no-proof'}
      if (!evidence.originals.some(original => original.artifactId === artifactId && original.origin === origin)) {
        return {status: 'verification-failed'}
      }
      let resolveIssuer: ResolveInvoiceIssuer = (reference, owner) => this.deps.resolveTrustedIssuer(reference, owner)
      if (this.deps.resolveTrustedIssuerKey) {
        const keyId = readDetachedKeyId(evidence.proof)
        if (keyId === undefined) return {status: 'verification-failed'}
        resolveIssuer = async (reference, owner) => {
          const trusted = await this.deps.resolveTrustedIssuerKey!(reference, owner, keyId)
          return trusted?.key.kid === keyId ? trusted : undefined
        }
      }
      const result = await verifyEvidence(this.deps, scope, evidence, resolveIssuer)
      if (result.status !== 'verified') return result
      if (!result.verified.manifest.documents.some(document => document.contentId === artifactId
        && isInvoiceRepresentation(document) && (!mediaType || document.mediaType === mediaType))) {
        return {status: 'verification-failed'}
      }
      return result
    } catch {
      return {status: 'unavailable'}
    }
  }
}

/** A server-owned intake invokes this only after resolving the authorized recipient scope. */
export async function registerInvoiceProof(
  deps: InvoiceProofAuthority & {repository: Pick<InvoiceProofRepository, 'bind'>},
  scope: ProofScope,
  evidence: InvoiceEvidence,
  beforeBind?: () => Promise<void>,
): Promise<
  | Readonly<{status: 'registered'; manifestVersion: string}>
  | Readonly<{status: VerificationFailure | 'conflict'}>
> {
  const fixedScope = {...scope}
  try {
    const result = await verifyEvidence(deps, fixedScope, evidence)
    if (result.status !== 'verified') return {status: result.status}
    const documents = result.verified.manifest.documents
    const pdf = documents.find(document => document.role === 'invoice-pdf' && document.mediaType === 'application/pdf')
    const ubl = documents.find(document => document.role === 'invoice-ubl' && document.mediaType === 'application/xml')
    if (!pdf || !ubl || documents.filter(isInvoiceRepresentation).length !== 2) {
      return {status: 'verification-failed'}
    }
    if (beforeBind) {
      await beforeBind()
      if (!await issuerStillTrusted(result.resolveIssuer, fixedScope, result.issuer)) return {status: 'unavailable'}
    }
    return await deps.repository.bind(fixedScope, [pdf.contentId, ubl.contentId], result.evidence)
      ? {status: 'registered', manifestVersion: result.verified.versionId}
      : {status: 'conflict'}
  } catch {
    return {status: 'unavailable'}
  }
}

function encodeOfflineSnapshot(snapshot: OfflineProofEnvelope | undefined, maxBytes: number) {
  if (!snapshot || !(snapshot.bytes instanceof Uint8Array) || !snapshot.bytes.length || snapshot.bytes.length > maxBytes
    || typeof snapshot.proof !== 'string' || !snapshot.proof.length || snapshot.proof.length > 16384) {
    throw new InvoiceIndexError('unavailable')
  }
  return {bytes: Buffer.from(snapshot.bytes).toString('base64'), proof: snapshot.proof}
}

function isInvoiceRepresentation(document: {role: string}): boolean {
  return document.role === 'invoice-ubl' || document.role === 'invoice-pdf'
}

async function verifyEvidence(
  deps: InvoiceProofAuthority,
  scope: ProofScope,
  evidence: InvoiceEvidence,
  resolveIssuer: ResolveInvoiceIssuer = (reference, owner) => deps.resolveTrustedIssuer(reference, owner),
): Promise<VerifiedEvidence> {
  const {issuerReference, manifestBytes, proof, originals: references} = evidence
  if (!Array.isArray(references) || references.length < 2 || references.length > 64
    || new Set(references.map(original => original.artifactId)).size !== references.length
    || !(manifestBytes instanceof Uint8Array) || !manifestBytes.byteLength || manifestBytes.byteLength > 65536
    || typeof proof !== 'string' || !proof || proof.length > 16384) {
    return {status: 'verification-failed'}
  }

  const originalReferences = references.map(({artifactId, origin}) => Object.freeze({artifactId, origin}))
  const payload = new Uint8Array(manifestBytes)
  const expectedVersion = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(payload).digest())
  const resolved = await resolveIssuer(issuerReference, scope)
  if (!resolved || resolved.reference !== issuerReference) return {status: 'unavailable'}
  const issuer = structuredClone(resolved)
  const originals = []
  let size = 0
  for (const original of originalReferences) {
    const bytes = await deps.readOriginal(scope, original)
    if (!(bytes instanceof Uint8Array) || !bytes.byteLength) return {status: 'unavailable'}
    size += bytes.byteLength
    if (size > maximumEvidenceBytes) return {status: 'unavailable'}
    originals.push({contentId: original.artifactId, bytes: new Uint8Array(bytes)})
  }

  let verified: VerifiedManifest
  try {
    verified = await deps.verify({manifestBytes: new Uint8Array(payload), proof, trustedIssuer: issuer, originals})
  } catch {
    return {status: 'verification-failed'}
  }
  const {manifest, versionId} = verified
  const expectedIds = new Set(originalReferences.map(original => original.artifactId))
  if (versionId !== expectedVersion || manifest.issuerReference !== issuerReference
    || manifest.documents.length !== expectedIds.size
    || !manifest.documents.every(document => expectedIds.delete(document.contentId))) {
    return {status: 'verification-failed'}
  }
  if (!await issuerStillTrusted(resolveIssuer, scope, issuer)) return {status: 'unavailable'}
  return {status: 'verified', verified, evidence: {issuerReference, manifestBytes: payload, proof, originals: originalReferences}, originals, issuer, resolveIssuer}
}

async function checkAccountingSupplier(
  policy: AccountingSupplierIdentity,
  scope: ProofScope,
  result: Extract<VerifiedEvidence, {status: 'verified'}>,
): Promise<VerificationFailure | undefined> {
  const representations = result.verified.manifest.documents.filter(document => document.role === 'invoice-ubl')
  if (representations.length !== 1) return 'verification-failed'
  const original = result.originals.find(item => item.contentId === representations[0].contentId)
  if (!original) return 'verification-failed'
  let declared: UblSupplierIdentity
  try {
    declared = policy.readUblSupplier(new Uint8Array(original.bytes))
    if (!declared.supplierId.trim() || declared.supplierIdScheme?.trim() === '') return 'verification-failed'
  } catch {
    return 'verification-failed'
  }
  const approved = await policy.resolveApprovedSupplier({...scope}, result.issuer.reference)
  if (!approved) return 'unavailable'
  if (declared.supplierId !== approved.supplierId || declared.supplierIdScheme !== approved.supplierIdScheme) {
    return 'verification-failed'
  }
}

async function issuerStillTrusted(resolveIssuer: ResolveInvoiceIssuer, scope: ProofScope, issuer: TrustedInvoiceIssuer): Promise<boolean> {
  const current = await resolveIssuer(issuer.reference, scope)
  return !!current && current.reference === issuer.reference && current.key.kid === issuer.key.kid
    && computeRfc7638JwkThumbprint(current.key) === computeRfc7638JwkThumbprint(issuer.key)
}

function readDetachedKeyId(proof: string): string | undefined {
  if (typeof proof !== 'string' || proof.length > 16384 || !/^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/u.test(proof)) return undefined
  try {
    const {kid} = decodeProtectedHeader(proof)
    return typeof kid === 'string' && /^[^\s\p{Cc}]{1,256}$/u.test(kid) ? kid : undefined
  } catch {
    return undefined
  }
}
