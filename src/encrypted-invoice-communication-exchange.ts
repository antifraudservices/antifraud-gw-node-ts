import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {canonicalRequestDigest} from 'antifraud-data-utils-ts/clearing-house'
import {assertSameActor} from './credential-presentation-verification.js'
import {maximumInvoiceCommunicationEnvelopeBytes, maximumSectionUploadCommunicationEnvelopeBytes, maximumManualInvoiceUploadEnvelopeBytes,
  type InvoiceCommunicationJobs, type InvoiceCommunicationJobScope} from './invoice-communication-jobs.js'
import type {WorkforceActor} from './index.js'
import {InvoiceIndexError, type InvoiceDocumentIndex, type IndexedInvoicePage} from './invoice-document-index.js'
import {communicationChunkSize, encodeCommunicationChunk} from './invoice-communication-attachment.js'
import {educationExportCapability, type EducationBookletExportManager} from './education-booklet-export.js'
import {educationBookletAnnexOperation, educationBookletListOperation, executeEducationBookletAnnex, executeEducationBookletList,
  executeEducationBookletPackage, prepareBookletPackageOperation, readBookletPackageOperation, type RegisteredBookletPackages} from './education-booklet-communication.js'
import {invoiceOfflineCapability, type InvoiceProofVerification} from './invoice-proof-verification.js'
import {executeInvoiceAnnex, invoiceAnnexOperation, type RegisteredInvoiceAnnex} from './invoice-annex-communication.js'
import {executeInvoiceOfflinePackage, prepareOfflinePackageOperation, readOfflinePackageOperation, type RegisteredOfflinePackages} from './invoice-offline-package-communication.js'
import type {DocumentDisclosureManager} from './document-disclosure-manager.js'
import {canPerformInvoiceOperation, sameDocumentRecipient, type DocumentDisclosureRecipient} from './document-disclosure-principal.js'
import {
  executeInvoiceSettlementBatch, executeInvoiceSettlementReceipt, invoiceSettlementReadOperation,
  invoiceSettlementRecordOperation, type SettlementRecording,
} from './invoice-settlement-communication.js'
import {invoiceSettlementReadCapability, invoiceSettlementRecordCapability} from './invoice-settlement.js'
import {executeSectionUpload, isSingleSectionUpload, sectionUploadOperation, executeSectionLink, executeSectionOriginalRead, executeSectionReadBatch, sectionCatalogOperation, sectionListOperation,
  sectionLinkPreviewOperation, sectionLinkRegistrationOperation, sectionOriginalOperation, sectionReadCapability,
  sectionWriteCapability} from './document-section-communication.js'

import {executeManualInvoiceUpload, manualInvoiceUploadCapability, manualInvoiceUploadOperation,
  parseManualInvoiceUpload, type ManualInvoiceUpload} from './manual-invoice-upload-communication.js'

import {executeInvoiceLink, invoiceLinkCapability, invoiceLinkPreviewOperation, invoiceLinkRegistrationOperation,
  type RegisteredInvoiceLinks} from './invoice-link-communication.js'
import {maximumLinkedDocumentBytes} from './linked-document-manager.js'

import {executeInvoiceGrant, invoiceGrantCapability, invoiceGrantOperations, type RegisteredInvoiceGrants} from './invoice-grant-communication.js'

import {invoiceIssueProofCapability, type InvoiceIssuingManager} from './invoice-issuing-manager.js'
import {executeInvoiceIssuance, invoiceIssuanceOperations} from './invoice-issuance-communication.js'
import {agreementOperationCapability, agreementSigningOperations, executeAgreementSigning} from './agreement-signing-communication.js'
import {agreementInviteCapability, agreementOfflineExportCapability, agreementSignCapability, type AgreementProofManager} from './agreement-proof-manager.js'
import {executeAgreementOffline, prepareAgreementOfflineOperation, readAgreementOfflineOperation, type RegisteredAgreementExports} from './agreement-offline-communication.js'
import {executeFulfillment, fulfillmentOperationCapability, fulfillmentOperations} from './fulfillment-communication.js'
import {employmentEvidenceCapability, executeEmploymentEvidence, prepareEmploymentEvidenceOperation, readEmploymentEvidenceOperation, type RegisteredEmploymentEvidence} from './employment-evidence-communication.js'
import {fulfillmentRequestCapability} from './fulfillment-request-manager.js'
import {fulfillmentSignCapability} from './fulfillment-signing-manager.js'

export const invoiceCommunicationPath = '/v1/didcomm/communications'
export const invoiceCommunicationResultPath = invoiceCommunicationPath + '/_result'

type VerificationWorker = Pick<InvoiceProofVerification, 'executeCommunicationBatch'>
type Batch = Parameters<VerificationWorker['executeCommunicationBatch']>[1] & Readonly<{expiresAt: number}>
type DisclosedWorker = Pick<DocumentDisclosureManager, 'executeInvoiceCommunicationBatch'>
const invoiceIndexListOperation = 'list-indexed-invoices'
const invoiceIndexOriginalOperation = 'read-indexed-invoice-original'

type InvoicePageReply = Readonly<{inReplyTo: string; threadId: string;
  results: readonly Readonly<{communicationId: string; page: IndexedInvoicePage}>[]}>
type Reply = InvoicePageReply | Awaited<ReturnType<typeof readIndexedInvoiceOriginalChunk>> | Awaited<ReturnType<VerificationWorker['executeCommunicationBatch']
  | DisclosedWorker['executeInvoiceCommunicationBatch'] | typeof executeInvoiceSettlementBatch | typeof executeInvoiceSettlementReceipt
  | typeof executeSectionReadBatch | typeof executeSectionOriginalRead | typeof executeSectionLink | typeof executeSectionUpload | typeof executeManualInvoiceUpload | typeof executeInvoiceLink | typeof executeInvoiceGrant | typeof executeInvoiceAnnex | typeof executeInvoiceOfflinePackage | typeof executeInvoiceIssuance | typeof executeEducationBookletList | typeof executeEducationBookletAnnex | typeof executeEducationBookletPackage | typeof executeAgreementSigning | typeof executeAgreementOffline | typeof executeFulfillment | typeof executeEmploymentEvidence>>
export type RegisteredInvoiceCommunicationEnrollment = Readonly<{
  /** Changes with registered keys or enrollment authority. */
  enrollmentVersion: string
  open(encrypted: string, now: number, maximumEnvelopeBytes: number): Promise<Batch>
  seal(reply: Reply): Promise<string>
}>
type SourceEnrollment = RegisteredInvoiceCommunicationEnrollment & Readonly<{actor: WorkforceActor; clientId: string}>
type DisclosedEnrollment = RegisteredInvoiceCommunicationEnrollment & Readonly<{recipient: DocumentDisclosureRecipient; clientId: string}>
type CurrentEnrollment = SourceEnrollment | DisclosedEnrollment

type ReadEnvelope = (maximumEnvelopeBytes: number) => Promise<string>

export class EncryptedInvoiceCommunicationExchange {
  readonly #now: () => number

  constructor(private readonly ports: Readonly<{
    jobs: Pick<InvoiceCommunicationJobs, 'admit' | 'claim' | 'complete' | 'readReply'>
    verification: VerificationWorker
    invoiceIndex?: Pick<InvoiceDocumentIndex, 'list' | 'read'>
    invoiceUploads?: ManualInvoiceUpload
    invoiceLinks?: RegisteredInvoiceLinks
    invoiceGrants?: RegisteredInvoiceGrants
    invoiceIssuance?: InvoiceIssuingManager
    agreementSigning?: AgreementProofManager
    agreementOfflinePackages?: {manager: AgreementProofManager; store: RegisteredAgreementExports}
    employmentEvidence?: RegisteredEmploymentEvidence
    fulfillment?: Parameters<typeof executeFulfillment>[1]
    invoiceAnnex?: RegisteredInvoiceAnnex
    educationBooklets?: Pick<EducationBookletExportManager, 'list'>
    educationBookletAnnex?: Pick<EducationBookletExportManager, 'exportAnnex'>
    educationBookletPackages?: RegisteredBookletPackages
    invoiceOfflinePackages?: RegisteredOfflinePackages
    settlements?: Parameters<typeof executeInvoiceSettlementBatch>[3]
    settlementRecording?: SettlementRecording
    sections?: Parameters<typeof executeSectionReadBatch>[2] & Parameters<typeof executeSectionOriginalRead>[2]
      & Parameters<typeof executeSectionLink>[2]
    sectionUploads?: Parameters<typeof executeSectionUpload>[2]
    authenticate(credential: string): Promise<SourceEnrollment | undefined>
    disclosures?: Readonly<{
      manager: DisclosedWorker
      verifier: Pick<InvoiceProofVerification, 'checkForGrant'>
      authenticate(credential: string): Promise<DisclosedEnrollment | undefined>
    }>
    now?: () => number
  }>) {
    this.#now = ports.now ?? (() => Math.floor(Date.now() / 1000))
  }

  get servesInvoiceOfflinePackages(): boolean {
    return this.ports.invoiceOfflinePackages !== undefined
  }

  get servesEducationBookletList(): boolean {
    return this.ports.educationBooklets !== undefined
  }

  get servesEducationBookletAnnex(): boolean {
    return this.ports.educationBookletAnnex !== undefined
  }

  get servesEducationBookletPackages(): boolean {
    return this.ports.educationBookletPackages !== undefined
  }

  get servesInvoiceAnnex(): boolean {
    return this.ports.invoiceAnnex !== undefined
  }

  get servesInvoiceIssuance(): boolean {
    return this.ports.invoiceIssuance !== undefined
  }

  get servesAgreementSigning(): boolean {
    return this.ports.agreementSigning !== undefined
  }

  get servesAgreementOfflinePackages(): boolean {
    return this.ports.agreementOfflinePackages !== undefined
  }

  get servesFulfillment(): boolean {
    return this.ports.fulfillment !== undefined
  }

  get servesInvoiceGrants(): boolean {
    return this.ports.invoiceGrants !== undefined
  }

  get servesInvoiceLinks(): boolean {
    return this.ports.invoiceLinks !== undefined
  }

  get servesInvoiceUploads(): boolean {
    return this.ports.invoiceUploads !== undefined
  }

  get servesInvoiceIndexReads(): boolean {
    return this.ports.invoiceIndex !== undefined
  }

  get servesDisclosedInvoices(): boolean {
    return this.ports.disclosures !== undefined
  }

  get servesInvoiceSettlements(): boolean {
    return this.ports.settlements !== undefined
  }

  get servesInvoiceSettlementRecording(): boolean {
    return this.ports.settlementRecording !== undefined
  }

  get servesDocumentSectionReads(): boolean {
    return this.ports.sections !== undefined
  }

  async submit(credential: string, read: ReadEnvelope): Promise<void> {
    const {scope, batch, request, refresh, execute} = await this.#open(credential, read)
    await refresh()
    const admission = await this.ports.jobs.admit(scope, request, this.#now())
    if (admission === 'expired') throw new InvoiceIndexError('unavailable')
    if (admission === 'conflict') throw new InvoiceIndexError('conflict')

    const lease = await this.ports.jobs.claim(scope, batch.messageId, this.#now(), 30)
    if (!lease) return
    if (lease.ciphertext !== request.ciphertext) throw new InvoiceIndexError('unavailable')
    const result = await execute('submit')
    const resultDigest = canonicalRequestDigest(result)
    const enrollment = await refresh()
    const ciphertext = await enrollment.seal(result)
    await refresh()
    if (!await this.ports.jobs.complete(scope, batch.messageId, lease.token, {ciphertext, resultDigest}, this.#now())) {
      throw new InvoiceIndexError('unavailable')
    }
  }

  async retrieve(credential: string, read: ReadEnvelope): Promise<string> {
    const {scope, batch, request, refresh, execute} = await this.#open(credential, read)
    const reply = await this.ports.jobs.readReply(scope, request, this.#now())
    if (!reply) throw new InvoiceIndexError('unavailable')
    // A stored encrypted reply does not extend the original's current access or issuer trust.
    const current = await execute('retrieve')
    await refresh()
    if (batch.expiresAt <= this.#now() || canonicalRequestDigest(current) !== reply.resultDigest) {
      throw new InvoiceIndexError('unavailable')
    }
    return reply.ciphertext
  }

  async #current(credential: string, plane?: 'source' | 'disclosed'): Promise<CurrentEnrollment> {
    const source = plane === 'disclosed' ? undefined : await this.ports.authenticate(credential)
    if (source?.actor.active && source.actor.assignmentReference && source.actor.groupReferences.length
      && canUseRegisteredInvoiceSource(source.actor, this.servesInvoiceSettlements, this.servesInvoiceSettlementRecording,
        this.servesDocumentSectionReads, this.ports.sectionUploads !== undefined, this.servesInvoiceUploads, this.servesInvoiceLinks, this.servesInvoiceGrants, this.servesInvoiceIssuance,
        this.servesEducationBookletList || this.servesEducationBookletAnnex || this.servesEducationBookletPackages,
        this.servesAgreementSigning, this.servesAgreementOfflinePackages, this.servesFulfillment, this.ports.employmentEvidence !== undefined)
      && source.clientId && source.enrollmentVersion) return source
    const disclosed = plane === 'source' ? undefined : await this.ports.disclosures?.authenticate(credential)
    if (disclosed?.clientId && disclosed.enrollmentVersion && canPerformInvoiceOperation(disclosed.recipient, 'verify')) return disclosed
    throw new InvoiceIndexError('unavailable')
  }

  async #open(credential: string, read: ReadEnvelope) {
    const enrolled = await this.#current(credential)
    const {clientId, enrollmentVersion} = enrolled
    const principal = 'actor' in enrolled ? enrolled.actor : enrolled.recipient
    const {tenantId, organizationReference, assignmentReference} = principal
    if (!assignmentReference) throw new InvoiceIndexError('unavailable')
    const scope: InvoiceCommunicationJobScope = {tenantId, organizationReference, assignmentReference, clientId,
      employeeReference: 'serviceReference' in principal ? principal.serviceReference : principal.employeeReference,
      ...('recipient' in enrolled ? {recipientContext: canonicalRequestDigest(enrolled.recipient)} : {})}
    const canUploadSection = this.ports.sectionUploads !== undefined && 'actor' in enrolled
      && enrolled.actor.capabilities.includes(sectionWriteCapability)
    const invoiceUploads = this.ports.invoiceUploads
    const canUploadInvoice = invoiceUploads && 'actor' in enrolled && enrolled.actor.capabilities.includes(manualInvoiceUploadCapability)
    const limit = canUploadInvoice ? maximumManualInvoiceUploadEnvelopeBytes
      : canUploadSection ? maximumSectionUploadCommunicationEnvelopeBytes : maximumInvoiceCommunicationEnvelopeBytes
    const ciphertext = await read(limit)
    if (ciphertext.length > limit) throw new InvoiceIndexError('invalid')
    const batch = await enrolled.open(ciphertext, this.#now(), limit).catch(() => {throw new InvoiceIndexError('invalid')})
    const operations = new Set(batch.entries.flatMap(entry => entry.operations.map(job => job.meta.request.operation)))
    const employmentEvidence = this.ports.employmentEvidence
    const exportEmployment = operations.has(prepareEmploymentEvidenceOperation) || operations.has(readEmploymentEvidenceOperation)
    if (exportEmployment && (!employmentEvidence || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const fulfillment = this.ports.fulfillment
    const useFulfillment = [...operations].some(operation => fulfillmentOperations.has(operation))
    if (useFulfillment && (!fulfillment || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const agreementOfflinePackages = this.ports.agreementOfflinePackages
    const exportAgreement = operations.has(prepareAgreementOfflineOperation) || operations.has(readAgreementOfflineOperation)
    if (exportAgreement && (!agreementOfflinePackages || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const offline = this.ports.invoiceOfflinePackages
    const offlinePackage = operations.has(prepareOfflinePackageOperation) || operations.has(readOfflinePackageOperation)
    if (offlinePackage && (!offline || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const invoiceAnnex = this.ports.invoiceAnnex
    const readAnnex = operations.has(invoiceAnnexOperation)
    if (readAnnex && (!invoiceAnnex || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const educationBooklets = this.ports.educationBooklets
    const listEducationBooklets = operations.has(educationBookletListOperation)
    if (listEducationBooklets && (!educationBooklets || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const educationBookletAnnex = this.ports.educationBookletAnnex
    const readBookletAnnex = operations.has(educationBookletAnnexOperation)
    if (readBookletAnnex && (!educationBookletAnnex || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const educationBookletPackages = this.ports.educationBookletPackages
    const bookletPackage = operations.has(prepareBookletPackageOperation) || operations.has(readBookletPackageOperation)
    if (bookletPackage && (!educationBookletPackages || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const invoiceIndex = this.ports.invoiceIndex
    const listInvoices = operations.has(invoiceIndexListOperation)
    const readInvoiceOriginal = operations.has(invoiceIndexOriginalOperation)
    if ((listInvoices || readInvoiceOriginal) && (!invoiceIndex || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const pageRequest = listInvoices ? readInvoicePageRequest(batch) : undefined
    const originalRequest = readInvoiceOriginal ? readInvoiceOriginalRequest(batch) : undefined
    const uploadSection = operations.has(sectionUploadOperation)
    const uploadInvoice = operations.has(manualInvoiceUploadOperation)
    if ((uploadSection && !canUploadSection) || (uploadInvoice && !canUploadInvoice)) throw new InvoiceIndexError('unavailable')
    const operationLimit = uploadInvoice ? maximumManualInvoiceUploadEnvelopeBytes
      : uploadSection ? maximumSectionUploadCommunicationEnvelopeBytes : maximumInvoiceCommunicationEnvelopeBytes
    if (ciphertext.length > operationLimit || (uploadSection && !isSingleSectionUpload(batch))) throw new InvoiceIndexError('invalid')
    const invoiceFile = uploadInvoice ? parseManualInvoiceUpload(batch) : undefined
    const request = {messageId: batch.messageId, ciphertext, expiresAt: batch.expiresAt, enrollmentVersion,
      ...(uploadSection ? {sectionUpload: true} : {}), ...(uploadInvoice ? {invoiceUpload: true} : {}),
      ...(operations.has(readOfflinePackageOperation) || operations.has(readBookletPackageOperation)
        || operations.has(readAgreementOfflineOperation) || operations.has(readEmploymentEvidenceOperation) ? {offlineChunk: true} : {})}
    const recordReceipt = operations.has(invoiceSettlementRecordOperation)
    const readSettlement = operations.has(invoiceSettlementReadOperation)
    const readSectionOriginal = operations.has(sectionOriginalOperation)
    const readSections = readSectionOriginal || operations.has(sectionCatalogOperation) || operations.has(sectionListOperation)
    const invoiceLinks = this.ports.invoiceLinks
    const linkInvoice = operations.has(invoiceLinkPreviewOperation) || operations.has(invoiceLinkRegistrationOperation)
    if (linkInvoice && (!invoiceLinks || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const issuance = this.ports.invoiceIssuance
    const issueInvoice = [...operations].some(operation => invoiceIssuanceOperations.has(operation))
    if (issueInvoice && (!issuance || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const agreementSigning = this.ports.agreementSigning
    const signAgreement = [...operations].some(operation => agreementSigningOperations.has(operation))
    if (signAgreement && (!agreementSigning || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const invoiceGrants = this.ports.invoiceGrants
    const manageGrant = [...operations].some(operation => invoiceGrantOperations.has(operation))
    if (manageGrant && (!invoiceGrants || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')
    const linkSections = operations.has(sectionLinkPreviewOperation) || operations.has(sectionLinkRegistrationOperation)
    const sourceCapability = exportEmployment ? employmentEvidenceCapability : exportAgreement ? agreementOfflineExportCapability : listEducationBooklets || readBookletAnnex || bookletPackage ? educationExportCapability : issueInvoice ? invoiceIssueProofCapability : readAnnex || offlinePackage ? invoiceOfflineCapability : manageGrant ? invoiceGrantCapability : linkInvoice ? invoiceLinkCapability : uploadInvoice ? manualInvoiceUploadCapability : recordReceipt ? invoiceSettlementRecordCapability
      : readSettlement ? invoiceSettlementReadCapability : (linkSections || uploadSection) ? sectionWriteCapability
      : readSections ? sectionReadCapability : signAgreement ? agreementOperationCapability(operations, 'actor' in enrolled ? enrolled.actor : undefined)
        : useFulfillment ? fulfillmentOperationCapability(operations) : 'confidential-artifact:read'
    const {settlements, settlementRecording, sections, sectionUploads} = this.ports
    if ((recordReceipt && (!settlementRecording || !('actor' in enrolled)))
      || (readSettlement && (!settlements || !('actor' in enrolled)))) throw new InvoiceIndexError('unavailable')
    if ((readSections || linkSections) && (!sections || !('actor' in enrolled))) throw new InvoiceIndexError('unavailable')

    const refresh = async () => {
      const current = await this.#current(credential, 'actor' in enrolled ? 'source' : 'disclosed')
      if (current.clientId !== clientId || current.enrollmentVersion !== enrollmentVersion) throw new InvoiceIndexError('unavailable')
      if ('actor' in current && 'actor' in enrolled && current.actor.capabilities.includes(sourceCapability)) {
        try {assertSameActor(current.actor, enrolled.actor)} catch {throw new InvoiceIndexError('unavailable')}
        return current
      }
      if ('recipient' in current && 'recipient' in enrolled && sameDocumentRecipient(current.recipient, enrolled.recipient)
        && canonicalRequestDigest(current.recipient) === scope.recipientContext) return current
      throw new InvoiceIndexError('unavailable')
    }

    const execute = async (phase: 'submit' | 'retrieve') => {
      const current = await refresh()
      if ('actor' in current) {
        const refreshActor = async () => {
          const fresh = await refresh()
          if ('actor' in fresh) return fresh.actor
        }
        const requireCurrentActor = async () => {
          const actor = await refreshActor()
          if (!actor) throw new InvoiceIndexError('unavailable')
          return actor
        }
        if (exportEmployment && employmentEvidence) return executeEmploymentEvidence(batch, {...scope, enrollmentVersion},
          requireCurrentActor, employmentEvidence, phase, this.#now)
        if (listEducationBooklets && educationBooklets) return executeEducationBookletList(batch, educationBooklets, requireCurrentActor)
        if (readBookletAnnex && educationBookletAnnex) return executeEducationBookletAnnex(batch, educationBookletAnnex, requireCurrentActor)
        if (bookletPackage && educationBookletPackages) return executeEducationBookletPackage(batch, {...scope, enrollmentVersion},
          requireCurrentActor, educationBookletPackages, phase, this.#now)
        if (issueInvoice && issuance) return executeInvoiceIssuance(batch, issuance, requireCurrentActor, phase)
        if (signAgreement && agreementSigning) return executeAgreementSigning(batch, agreementSigning, requireCurrentActor, phase)
        if (useFulfillment && fulfillment) return executeFulfillment(batch, fulfillment, requireCurrentActor, phase)
        if (exportAgreement && agreementOfflinePackages) {
          return executeAgreementOffline(batch, {...scope, enrollmentVersion}, requireCurrentActor,
            agreementOfflinePackages.manager, agreementOfflinePackages.store, phase, this.#now)
        }
        if (offlinePackage && offline) return executeInvoiceOfflinePackage(batch, {...scope, enrollmentVersion},
          requireCurrentActor, offline, phase, this.#now)
        if (readAnnex && invoiceAnnex) return executeInvoiceAnnex(batch, requireCurrentActor, invoiceAnnex)
        if (pageRequest && invoiceIndex) {
          const page = await invoiceIndex.list(current.actor, pageRequest.cursor, requireCurrentActor)
          return {inReplyTo: batch.messageId, threadId: batch.threadId,
            results: [{communicationId: pageRequest.communicationId, page}]}
        }
        if (originalRequest && invoiceIndex) {
          return readIndexedInvoiceOriginalChunk(batch, originalRequest, current.actor, requireCurrentActor, invoiceIndex)
        }
        if (manageGrant && invoiceGrants) return executeInvoiceGrant(batch, scope, requireCurrentActor, invoiceGrants, phase)
        if (linkInvoice && invoiceLinks) return executeInvoiceLink(batch, requireCurrentActor, invoiceLinks, phase)
        if (invoiceFile && invoiceUploads) {
          return executeManualInvoiceUpload(batch, invoiceFile, requireCurrentActor, invoiceUploads, phase)
        }
        if (uploadSection && sectionUploads) return executeSectionUpload(batch, refreshActor, sectionUploads, phase)
        if (recordReceipt && settlementRecording) {
          return executeInvoiceSettlementReceipt(batch, current.actor, refreshActor, settlementRecording, phase)
        }
        if (linkSections && sections && !readSettlement) return executeSectionLink(batch, refreshActor, sections, phase)
        if (readSections && sections && !readSettlement) return readSectionOriginal
          ? executeSectionOriginalRead(batch, refreshActor, sections) : executeSectionReadBatch(batch, refreshActor, sections)
        return readSettlement && settlements
          ? executeInvoiceSettlementBatch(batch, current.actor, refreshActor, settlements)
          : this.ports.verification.executeCommunicationBatch(current.actor, batch, refreshActor)
      }
      const disclosure = this.ports.disclosures
      if (!disclosure) throw new InvoiceIndexError('unavailable')
      return disclosure.manager.executeInvoiceCommunicationBatch(current.recipient, batch, async () => {
        const fresh = await refresh()
        if ('recipient' in fresh) return fresh.recipient
      }, disclosure.verifier)
    }
    return {scope, batch, request, refresh, execute}
  }
}

function readInvoiceOriginalRequest(batch: Batch) {
  const [entry] = batch.entries
  const job = entry?.operations[0]
  if (batch.entries.length !== 1 || !entry || entry.attachments.length || entry.operations.length !== 1
    || job?.type !== 'InvoiceIndex' || job.meta.request.method !== 'GET'
    || Object.keys(job.meta).some(key => key !== 'request' && key !== 'offset')) {
    throw new InvoiceIndexError('invalid')
  }
  const {offset} = job.meta
  if (typeof offset !== 'number' || !Number.isSafeInteger(offset) || offset < 0
    || offset >= maximumLinkedDocumentBytes || offset % communicationChunkSize !== 0) throw new InvoiceIndexError('invalid')
  try {assertSha3_384EvidenceContentId(job.id)} catch {throw new InvoiceIndexError('invalid')}
  return {artifactId: job.id, communicationId: entry.communication.id, offset}
}

async function readIndexedInvoiceOriginalChunk(batch: Batch, request: ReturnType<typeof readInvoiceOriginalRequest>,
  actor: WorkforceActor, refresh: () => Promise<WorkforceActor>, index: Pick<InvoiceDocumentIndex, 'read'>) {
  const {artifactId, communicationId, offset} = request
  const {bytes, mediaType} = await index.read(actor, artifactId, refresh)
  if (bytes.byteLength <= offset || bytes.byteLength > maximumLinkedDocumentBytes) throw new InvoiceIndexError('unavailable')
  return {inReplyTo: batch.messageId, threadId: batch.threadId,
    results: [{communicationId, original: {artifactId, mediaType}}],
    ...encodeCommunicationChunk(communicationId, artifactId, bytes,
      {representation: 'indexed-invoice-original', offset, mediaType, attachmentId: 'indexed-invoice-original-chunk'}),
  }
}

function readInvoicePageRequest(batch: Batch) {
  const [entry] = batch.entries
  const job = entry?.operations[0]
  if (batch.entries.length !== 1 || !entry || entry.attachments.length || entry.operations.length !== 1
    || job?.type !== 'InvoiceIndex' || job.id !== 'invoices' || job.meta.request.method !== 'GET'
    || Object.keys(job.meta).some(key => key !== 'request' && key !== 'cursor')) {
    throw new InvoiceIndexError('invalid')
  }
  const {cursor} = job.meta
  if (cursor !== undefined && (typeof cursor !== 'string' || !/^[A-Za-z0-9_-]{1,100}$/u.test(cursor))) {
    throw new InvoiceIndexError('invalid')
  }
  return {communicationId: entry.communication.id, cursor}
}

export function canUseRegisteredInvoiceSource(actor: WorkforceActor, readSettlement: boolean, recordReceipt: boolean, readSections = false, uploadSections = false, uploadInvoices = false, linkInvoices = false, manageGrants = false, issueInvoices = false, useEducationBooklets = false, signAgreements = false, exportAgreements = false, fulfillOrders = false, exportEmployment = false) {
  return actor.capabilities.includes('confidential-artifact:read')
    || (exportEmployment && actor.capabilities.includes(employmentEvidenceCapability))
    || (fulfillOrders && (actor.capabilities.includes(fulfillmentSignCapability) || actor.capabilities.includes(fulfillmentRequestCapability)))
    || (exportAgreements && actor.capabilities.includes(agreementOfflineExportCapability))
    || (signAgreements && (actor.capabilities.includes(agreementSignCapability) || actor.capabilities.includes(agreementInviteCapability)))
    || (useEducationBooklets && actor.capabilities.includes(educationExportCapability))
    || (uploadInvoices && actor.capabilities.includes(manualInvoiceUploadCapability))
    || (linkInvoices && actor.capabilities.includes(invoiceLinkCapability))
    || (issueInvoices && actor.capabilities.includes(invoiceIssueProofCapability))
    || (manageGrants && actor.capabilities.includes(invoiceGrantCapability))
    || (readSettlement && actor.capabilities.includes(invoiceSettlementReadCapability))
    || (recordReceipt && actor.capabilities.includes(invoiceSettlementRecordCapability))
    || (uploadSections && actor.capabilities.includes(sectionWriteCapability))
    || (readSections && (actor.capabilities.includes(sectionReadCapability)
      || (actor.capabilities.includes(sectionWriteCapability) && actor.capabilities.includes('linked-document:register'))))
}
