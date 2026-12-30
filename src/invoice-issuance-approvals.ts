import {isDeepStrictEqual} from 'node:util'
import {assertSha3_384EvidenceContentId, encodeInvoiceDocumentManifest} from 'antifraud-data-utils-ts'
import type {AgreementParticipant} from './agreement-proof-manager.js'
import {participantKey} from './fulfillment-request-manager.js'
import {filingReference, matches} from './governed-section-original.js'
import {InvoiceIssuingError, type InvoiceIssuingDependencies, type InvoiceIssuingRequest, type InvoiceIssuanceRequestRepository} from './invoice-issuing-manager.js'
import type {ProtectedDocumentIndexPolicy} from './protected-document-index-codec.js'

type ApprovedInvoice = InvoiceIssuingRequest & Readonly<{invoiceReference: string}>
type Approval = Readonly<{decisionReference: string; request: ApprovedInvoice}>
type StoredApproval = Readonly<Omit<ApprovedInvoice, 'manifestBytes'> & {
  decisionReference: string
  manifest: string
  withdrawalReference?: string
}>
export type InvoiceIssuanceApprovalAuthority = Pick<InvoiceIssuingDependencies, 'decodeManifest' | 'now'> & Readonly<{
  authorizeApproval(decisionReference: string, invoice: ApprovedInvoice): Promise<boolean>
  authorizeWithdrawal(decisionReference: string, invoice: ApprovedInvoice): Promise<boolean>
}>

const invoiceReferenceShape = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u

export const invoiceIssuanceApprovalPolicy: ProtectedDocumentIndexPolicy<AgreementParticipant, StoredApproval> = {
  collection: 'invoice_issuance_approvals', domain: 'antifraud.invoice-issuance-approval.v1',
  scope: participantKey, entryId: row => row.invoiceReference, pageSize: 1,
  invalidCursor: () => new InvoiceIssuingError('invalid'),
}

type ApprovalIndex = Readonly<{
  get(participant: AgreementParticipant, invoiceReference: string): Promise<StoredApproval | undefined>
  record(participant: AgreementParticipant, approval: StoredApproval): Promise<StoredApproval>
  replaceIf(participant: AgreementParticipant, approval: StoredApproval,
    matches: (current: StoredApproval | undefined) => boolean): Promise<StoredApproval | undefined>
}>

/** Trusted issuer intake records approvals. Signing requests read only the matching active approval. */
export function createInvoiceIssuanceApprovals(index: ApprovalIndex, repository: InvoiceIssuanceRequestRepository,
  authority: InvoiceIssuanceApprovalAuthority,
) {
  const now = authority.now ?? Date.now

  async function resolveInvoice(participant: AgreementParticipant, invoiceReference: string) {
    if (!validParticipant(participant) || !matches(invoiceReferenceShape, invoiceReference)) return undefined
    const row = await index.get(participant, invoiceReference)
    if (!row || row.withdrawalReference || row.expiresAt <= now()) return undefined
    if (!await authority.authorizeApproval(row.decisionReference, openApproval(row))) return undefined
    const current = await index.get(participant, invoiceReference)
    if (isDeepStrictEqual(current, row) && row.expiresAt > now()) return openApproval(row)
  }

  return {
    requests: {
      repository,
      resolveInvoice,
    },
    async approve(input: Approval): Promise<boolean> {
      const row = prepareApproval(input, authority.decodeManifest)
      if (row.expiresAt <= now() || !await authority.authorizeApproval(row.decisionReference, openApproval(row))) return false
      return isDeepStrictEqual(await index.record(row.participant, row), row)
        && !!await resolveInvoice(row.participant, row.invoiceReference)
    },
    async withdraw(input: Readonly<{decisionReference: string; participant: AgreementParticipant; invoiceReference: string}>): Promise<boolean> {
      const {decisionReference, participant, invoiceReference} = structuredClone(input)
      if (!matches(filingReference, decisionReference) || !validParticipant(participant)
        || !matches(invoiceReferenceShape, invoiceReference)) throw new InvoiceIssuingError('invalid')
      const snapshot = await index.get(participant, invoiceReference)
      if (!snapshot || !await authority.authorizeWithdrawal(decisionReference, openApproval(snapshot))) return false
      if (snapshot.withdrawalReference) return true
      const retired = {...snapshot, withdrawalReference: decisionReference}
      const updated = await index.replaceIf(participant, retired, current => isDeepStrictEqual(current, snapshot))
      return !!updated || !!(await index.get(participant, invoiceReference))?.withdrawalReference
    },
  }
}

function validParticipant(participant: AgreementParticipant): boolean {
  return !!participant && participantKey(participant).every(value => matches(filingReference, value))
}

function openApproval(row: StoredApproval): ApprovedInvoice {
  const {participant, recipient, issuerReference, invoiceReference, expiresAt, originals, manifest} = row
  return structuredClone({participant, recipient, issuerReference, invoiceReference, expiresAt, originals,
    manifestBytes: new Uint8Array(Buffer.from(manifest, 'base64'))})
}

function prepareApproval({decisionReference, request}: Approval, decode: InvoiceIssuanceApprovalAuthority['decodeManifest']): StoredApproval {
  const {participant, recipient, issuerReference, invoiceReference, expiresAt, originals, manifestBytes} = structuredClone(request)
  if (!matches(filingReference, decisionReference) || !validParticipant(participant)
    || !recipient || ![recipient.tenantId, recipient.organizationReference].every(value => matches(filingReference, value))
    || issuerReference !== participant.organizationReference || recipient.organizationReference === issuerReference
    || !matches(invoiceReferenceShape, invoiceReference) || !Number.isSafeInteger(expiresAt)
    || !(manifestBytes instanceof Uint8Array) || !manifestBytes.byteLength || manifestBytes.byteLength > 65536
    || !Array.isArray(originals) || originals.length < 2 || originals.length > 64) throw new InvoiceIssuingError('invalid')
  let manifest: ReturnType<typeof decode>
  try { manifest = decode(new Uint8Array(manifestBytes)) } catch { throw new InvoiceIssuingError('invalid') }
  if (!manifest || !Array.isArray(manifest.documents)) throw new InvoiceIssuingError('invalid')
  const exact = new Set(manifest.documents.map(document => document.contentId))
  try { for (const id of exact) assertSha3_384EvidenceContentId(id) } catch { throw new InvoiceIssuingError('invalid') }
  if (manifest.invoiceReference !== invoiceReference || manifest.issuerReference !== issuerReference
    || manifest.documents.length !== originals.length || exact.size !== originals.length
    || originals.some(original => (original?.origin !== 'uploaded' && original?.origin !== 'linked')
      || !exact.delete(original.artifactId))) throw new InvoiceIssuingError('invalid')
  const {tenantId, organizationReference, employeeReference, assignmentReference} = participant
  return {
    decisionReference, invoiceReference, issuerReference, expiresAt, manifest: Buffer.from(manifestBytes).toString('base64'),
    participant: {tenantId, organizationReference, employeeReference, assignmentReference},
    recipient: {tenantId: recipient.tenantId, organizationReference: recipient.organizationReference},
    originals: originals.map(({artifactId, origin}) => ({artifactId, origin})).sort((a, b) => a.artifactId.localeCompare(b.artifactId)),
  }
}

export type LicenceInvoicePayment = Readonly<{
  issuerReference: string
  recipientReference: string
  recipientIndexReference: string
  invoiceIdentifier: string
  offerId: string
  checkoutSessionId: string
  binding: Readonly<{
    invoiceReference: string
    pdfContentId: string
    ublContentId: string
    checkoutReceiptContentId: string
  }>
  payment: Readonly<{
    environment: string
    invoiceReference: string
    receiptReference: string
    paymentStatus: string
    amountTotalMinor: number
    currency: string
    verifiedAt: string
  }>
}>

export type LicenceInvoiceEnrollment = Readonly<{
  participant: AgreementParticipant
  recipient: ApprovedInvoice['recipient']
  purchaseRecipientReference: string
  indexRecipientReference: string
}>

type LicenceInvoiceApprovalDependencies = Readonly<{
  resolvePaymentDecision(payment: LicenceInvoicePayment): Promise<Pick<Approval, 'decisionReference'> & {
    expiresAt: number
  } | undefined>
  approve(approval: Approval): Promise<boolean>
}>

/** Trusted issuer-side composer. Only an independent exact-payment decision can stage the enrolled invoice. */
export function createProfessionalLicenceInvoicePreparer({resolvePaymentDecision, approve}: LicenceInvoiceApprovalDependencies) {
  return async (input: LicenceInvoicePayment, enrollment: LicenceInvoiceEnrollment): Promise<boolean> => {
    const {participant, recipient, purchaseRecipientReference, indexRecipientReference} = structuredClone(enrollment)
    const exact = structuredClone(input)
    const {issuerReference, recipientReference, recipientIndexReference, invoiceIdentifier,
      offerId, checkoutSessionId, binding, payment} = exact
    if (!validParticipant(participant) || issuerReference !== participant.organizationReference
      || !matches(filingReference, purchaseRecipientReference) || recipientReference !== purchaseRecipientReference
      || !matches(filingReference, indexRecipientReference) || recipientIndexReference !== indexRecipientReference
      || !recipient || !matches(filingReference, recipient.organizationReference) || recipient.organizationReference === issuerReference
      || !matches(filingReference, recipient.tenantId) || recipientIndexReference === issuerReference
      || !matches(invoiceReferenceShape, invoiceIdentifier) || binding?.invoiceReference !== invoiceIdentifier
      || !matches(filingReference, offerId) || !matches(/^cs_test_[A-Za-z0-9_]{1,200}$/u, checkoutSessionId)
      || !validLicencePayment(payment, invoiceIdentifier)) return false
    const {pdfContentId, ublContentId, checkoutReceiptContentId} = binding
    const ids = new Set([pdfContentId, ublContentId, checkoutReceiptContentId])
    if (ids.size !== 3) return false
    try { for (const id of ids) assertSha3_384EvidenceContentId(id) } catch { return false }

    const invoiceReference = invoiceIdentifier
    const documents = [
      {contentId: pdfContentId, role: 'invoice-pdf', documentReference: invoiceReference, mediaType: 'application/pdf'},
      {contentId: ublContentId, role: 'invoice-ubl', documentReference: invoiceReference, mediaType: 'application/xml'},
    ] as const
    let manifestBytes: Uint8Array
    try {
      manifestBytes = encodeInvoiceDocumentManifest({issuerReference, invoiceReference, documents})
    } catch (error) {
      if (error instanceof TypeError) return false
      throw error
    }
    const decision = await resolvePaymentDecision(exact)
    if (!decision) return false
    return approve({decisionReference: decision.decisionReference, request: {
      participant, recipient, issuerReference, invoiceReference, manifestBytes,
      originals: documents.map(({contentId: artifactId}) => ({artifactId, origin: 'uploaded'})),
      expiresAt: decision.expiresAt,
    }})
  }
}

function validLicencePayment(payment: LicenceInvoicePayment['payment'], invoiceReference: string): boolean {
  return !!payment && payment.environment === 'sandbox' && payment.invoiceReference === invoiceReference
    && payment.receiptReference === invoiceReference + '-payment-receipt'
    && Number.isSafeInteger(payment.amountTotalMinor) && payment.amountTotalMinor >= 0
    && (payment.amountTotalMinor === 0
      ? payment.paymentStatus === 'no-payment-required' && payment.currency === 'EUR'
      : payment.paymentStatus === 'paid' && ['CAD', 'EUR', 'USD'].includes(payment.currency))
    && Number.isFinite(Date.parse(payment.verifiedAt))
}
