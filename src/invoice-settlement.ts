import {isDeepStrictEqual} from 'node:util'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import type {WorkforceActor} from './index.js'
import type {ProtectedDocumentIndexPolicy} from './protected-document-index-codec.js'
import {filingReference, matches} from './governed-section-original.js'
import type {InvoiceProofVerification, ProofScope} from './invoice-proof-verification.js'
import type {InvoiceDocumentIndexRepository} from './invoice-document-index.js'

export type InvoiceSettlementBinding = Readonly<{
  owner: ProofScope
  invoiceReference: string
  invoiceVersion: string
  adjudicationReference: string
  clinicReference: string
  insurerReference: string
  currency: string
  invoiceTotalMinor: number
  ownerResponsibilityMinor: number
  insurerResponsibilityMinor: number
  mode: 'direct-payment' | 'owner-reimbursement'
}>

export type SettledInvoiceReceipt = Readonly<{
  receiptReference: string
  invoiceReference: string
  invoiceVersion: string
  adjudicationReference: string
  currency: string
  payerReference: string
  payeeReference: string
  amountMinor: number
  status: 'settled'
}>

export type InvoiceSettlementAuthority = Readonly<{
  /** Resolve current actor authority and the final adjudication for the indexed clinic PDF. */
  resolveAuthorizedInvoice(actor: WorkforceActor, invoiceReference: string, operation: 'read' | 'record', invoiceVersion?: string):
    Promise<(InvoiceSettlementBinding & {pdfArtifactId: string}) | undefined>
  /** Authoritative provider readback, scoped to this invoice and allocation. */
  readVerifiedReceipt(invoice: InvoiceSettlementBinding, receiptReference: string): Promise<SettledInvoiceReceipt | undefined>
}>

export type InvoiceSettlementEvidence = Readonly<{
  invoiceIndexRepository: Pick<InvoiceDocumentIndexRepository, 'get'>
  verification: Pick<InvoiceProofVerification, 'checkForSettlement'>
}>

type RefreshActor = () => Promise<WorkforceActor | undefined>
export const invoiceSettlementReadCapability = 'invoice:settlement:read'
export const invoiceSettlementRecordCapability = 'invoice:settlement:record'

export class InvoiceSettlementConflictError extends Error {}

export type SettlementRecord = Readonly<{id: string; binding: InvoiceSettlementBinding; receipts: readonly SettledInvoiceReceipt[]}>
export type ReceiptBindingRecord = Readonly<{id: string; receipt?: SettledInvoiceReceipt}>
type ReceiptChanges = Readonly<{settlement?: SettlementRecord; binding?: ReceiptBindingRecord}>

export type InvoiceSettlementStorage = Readonly<{
  index: {
    get(owner: ProofScope, id: string): Promise<SettlementRecord | undefined>
    list(owner: ProofScope, after?: string): Promise<{entries: readonly SettlementRecord[]; nextCursor?: string}>
  }
  receiptBindings: {
    get(owner: ProofScope, id: string): Promise<ReceiptBindingRecord | undefined>
    record(owner: ProofScope, entry: ReceiptBindingRecord): Promise<ReceiptBindingRecord>
  }
  commitReceipt(owner: ProofScope, invoiceId: string, receiptId: string,
    apply: (settlement: SettlementRecord | undefined, binding: ReceiptBindingRecord | undefined) =>
      Promise<ReceiptChanges | undefined>): Promise<boolean>
}>

export const invoiceSettlementPolicy: ProtectedDocumentIndexPolicy<ProofScope, SettlementRecord> = {
  collection: 'invoice_settlements', domain: 'antifraud.invoice-settlement.v1',
  scope: owner => [owner.tenantId, owner.organizationReference], entryId: row => row.id,
  pageSize: 32, invalidCursor: () => new Error('Invalid invoice settlement cursor.'),
}

export const invoiceReceiptBindingPolicy: ProtectedDocumentIndexPolicy<ProofScope, ReceiptBindingRecord> = {
  collection: 'invoice_settlement_receipt_bindings', domain: 'antifraud.invoice-settlement-receipt-bindings.v1',
  scope: owner => [owner.tenantId, owner.organizationReference], entryId: row => row.id,
  pageSize: 1, invalidCursor: () => new Error('Invalid invoice settlement receipt binding cursor.'),
}
const receiptBindingsInitialized = 'initialized'

/** Account for settled transfers without initiating payment or modifying invoice originals. */
export function createInvoiceSettlements({index, receiptBindings, commitReceipt}: InvoiceSettlementStorage,
  authority: InvoiceSettlementAuthority, evidence: InvoiceSettlementEvidence) {
  function receiptBinding(receipt: SettledInvoiceReceipt): ReceiptBindingRecord {
    return {id: 'receipt:' + receipt.receiptReference, receipt}
  }

  function requireSameReceiptBinding(existing: ReceiptBindingRecord | undefined, expected: ReceiptBindingRecord) {
    if (existing && !isDeepStrictEqual(existing, expected)) {
      throw new InvoiceSettlementConflictError('The verified receipt is already bound to a different settlement or transfer.')
    }
  }

  async function initializeReceiptBindings(owner: ProofScope) {
    if (await receiptBindings.get(owner, receiptBindingsInitialized)) return
    // Existing settlements remain readable. Index their recorded transfers before accepting the first new write.
    let cursor: string | undefined
    do {
      const page = await index.list(owner, cursor)
      for (const row of page.entries) {
        for (const receipt of row.receipts) {
          const expected = receiptBinding(receipt)
          requireSameReceiptBinding(await receiptBindings.record(owner, expected), expected)
        }
      }
      cursor = page.nextCursor
    } while (cursor)
    await receiptBindings.record(owner, {id: receiptBindingsInitialized})
  }

  async function authorize(actor: WorkforceActor, reference: string, operation: 'read' | 'record', refresh?: RefreshActor,
    invoiceVersion?: string,
  ) {
    const current = refresh ? await refresh() : actor
    const capability = operation === 'read' ? invoiceSettlementReadCapability : invoiceSettlementRecordCapability
    if (!current?.active || !current.capabilities.includes(capability) || !matches(filingReference, reference)) return undefined
    const candidate = await authority.resolveAuthorizedInvoice(structuredClone(current), reference, operation, invoiceVersion)
    if (!candidate || (invoiceVersion !== undefined && candidate.invoiceVersion !== invoiceVersion)) return undefined
    const binding = normalizeBinding(candidate, reference)
    const {pdfArtifactId} = candidate
    assertSha3_384EvidenceContentId(pdfArtifactId)
    const indexed = await evidence.invoiceIndexRepository.get(binding.owner, pdfArtifactId)
    if (indexed?.artifactId !== pdfArtifactId || indexed.mediaType !== 'application/pdf') return undefined
    const proof = await evidence.verification.checkForSettlement(binding.owner, pdfArtifactId, indexed.origin)
    if (!proof || proof.invoiceReference !== binding.invoiceReference || proof.issuerReference !== binding.clinicReference
      || proof.manifestVersion !== binding.invoiceVersion || proof.payable.currency !== binding.currency
      || proof.payable.amountMinor !== binding.invoiceTotalMinor) return undefined
    return binding
  }

  function empty(binding: InvoiceSettlementBinding): SettlementRecord {
    return {id: JSON.stringify([binding.invoiceReference, binding.invoiceVersion]), binding, receipts: []}
  }

  function currentRecord(row: SettlementRecord | undefined, initial: SettlementRecord) {
    if (!row) return initial
    if (!isDeepStrictEqual(row.binding, initial.binding)) throw new InvoiceSettlementConflictError('The invoice settlement binding changed.')
    return row
  }

  return {
    async read(actor: WorkforceActor, reference: string, refresh?: RefreshActor, invoiceVersion?: string) {
      const binding = await authorize(actor, reference, 'read', refresh, invoiceVersion)
      if (!binding) return undefined
      const initial = empty(binding)
      const row = currentRecord(await index.get(binding.owner, initial.id), initial)
      if (isDeepStrictEqual(await authorize(actor, reference, 'read', refresh, invoiceVersion), binding)) return summarize(row)
    },
    async readRecorded(actor: WorkforceActor, reference: string, receiptReference: string,
      refresh?: RefreshActor, invoiceVersion?: string) {
      const binding = await authorize(actor, reference, 'record', refresh, invoiceVersion)
      if (!binding || !matches(filingReference, receiptReference)) return undefined
      const initial = empty(binding)
      const row = currentRecord(await index.get(binding.owner, initial.id), initial)
      const stored = row.receipts.find(entry => entry.receiptReference === receiptReference)
      if (!stored) return undefined
      const verified = await authority.readVerifiedReceipt(structuredClone(binding), receiptReference)
      if (!verified || !isDeepStrictEqual(normalizeReceipt(binding, verified, receiptReference), stored)) return undefined
      if (isDeepStrictEqual(await authorize(actor, reference, 'record', refresh, invoiceVersion), binding)) return summarize(row)
    },
    async record(actor: WorkforceActor, reference: string, receiptReference: string, refresh?: RefreshActor, invoiceVersion?: string) {
      const binding = await authorize(actor, reference, 'record', refresh, invoiceVersion)
      if (!binding || !matches(filingReference, receiptReference)) return undefined
      const verified = await authority.readVerifiedReceipt(structuredClone(binding), receiptReference)
      const receipt = verified && normalizeReceipt(binding, verified, receiptReference)
      if (!receipt) return undefined
      const initial = empty(binding)
      const expectedReceiptBinding = receiptBinding(receipt)
      if (!isDeepStrictEqual(await authorize(actor, reference, 'record', refresh, invoiceVersion), binding)) return undefined
      await initializeReceiptBindings(binding.owner)
      const recorded = await commitReceipt(binding.owner, initial.id, expectedReceiptBinding.id, async (stored, existingBinding) => {
        if (!isDeepStrictEqual(await authorize(actor, reference, 'record', refresh, invoiceVersion), binding)) return undefined
        const row = currentRecord(stored, initial)
        const existing = row.receipts.find(entry => entry.receiptReference === receiptReference)
        if (existing && !isDeepStrictEqual(existing, receipt)) {
          throw new InvoiceSettlementConflictError('The verified receipt changed.')
        }
        requireSameReceiptBinding(existingBinding, expectedReceiptBinding)
        if (!existing) checkAllocation(row, receipt)
        return {
          settlement: existing ? undefined : {...row, receipts: [...row.receipts, receipt]},
          binding: existingBinding ? undefined : expectedReceiptBinding,
        }
      })
      if (!recorded) return undefined
      const readback = await index.get(binding.owner, initial.id)
      if (!readback?.receipts.some(entry => isDeepStrictEqual(entry, receipt))
        || !isDeepStrictEqual(await receiptBindings.get(binding.owner, expectedReceiptBinding.id), expectedReceiptBinding)) {
        throw new Error('The committed invoice receipt could not be recovered.')
      }
      if (!isDeepStrictEqual(await authorize(actor, reference, 'record', refresh, invoiceVersion), binding)) return undefined
      return summarize(currentRecord(readback, initial))
    },
  }
}

export type InvoiceSettlements = ReturnType<typeof createInvoiceSettlements>

function normalizeBinding(binding: InvoiceSettlementBinding, reference: string): InvoiceSettlementBinding {
  const {owner, invoiceReference, invoiceVersion, adjudicationReference, clinicReference, insurerReference,
    currency, invoiceTotalMinor, ownerResponsibilityMinor, insurerResponsibilityMinor, mode} = binding
  assertSha3_384EvidenceContentId(invoiceVersion)
  if (invoiceReference !== reference || !owner ||
    ![owner.tenantId, owner.organizationReference, adjudicationReference, clinicReference, insurerReference]
      .every(value => matches(filingReference, value)) ||
    new Set([owner.organizationReference, clinicReference, insurerReference]).size !== 3 ||
    typeof currency !== 'string' || !/^[A-Z]{3}$/u.test(currency) ||
    ![invoiceTotalMinor, ownerResponsibilityMinor, insurerResponsibilityMinor].every(value => Number.isSafeInteger(value) && value >= 0) ||
    invoiceTotalMinor !== ownerResponsibilityMinor + insurerResponsibilityMinor ||
    (mode !== 'direct-payment' && mode !== 'owner-reimbursement')) throw new TypeError('Invalid authorized invoice settlement.')
  return {
    owner: {tenantId: owner.tenantId, organizationReference: owner.organizationReference},
    invoiceReference, invoiceVersion, adjudicationReference, clinicReference, insurerReference, currency,
    invoiceTotalMinor, ownerResponsibilityMinor, insurerResponsibilityMinor, mode,
  }
}

function normalizeReceipt(binding: InvoiceSettlementBinding, receipt: SettledInvoiceReceipt, reference: string) {
  const {receiptReference, invoiceReference, invoiceVersion, adjudicationReference, currency,
    payerReference, payeeReference, amountMinor, status} = receipt
  if (receiptReference !== reference || invoiceReference !== binding.invoiceReference || invoiceVersion !== binding.invoiceVersion ||
    adjudicationReference !== binding.adjudicationReference || status !== 'settled' || currency !== binding.currency ||
    !Number.isSafeInteger(amountMinor) || amountMinor <= 0) return undefined
  const owner = binding.owner.organizationReference
  const fromOwner = payerReference === owner && payeeReference === binding.clinicReference
  const fromInsurer = payerReference === binding.insurerReference &&
    payeeReference === (binding.mode === 'direct-payment' ? binding.clinicReference : owner)
  if (!fromOwner && !fromInsurer) return undefined
  return {receiptReference, invoiceReference, invoiceVersion, adjudicationReference, currency,
    payerReference, payeeReference, amountMinor, status}
}

function paymentsByPayer({binding, receipts}: SettlementRecord) {
  let paidByOwner = 0
  let paidByInsurer = 0
  for (const receipt of receipts) {
    if (receipt.payerReference === binding.owner.organizationReference) paidByOwner += receipt.amountMinor
    if (receipt.payerReference === binding.insurerReference) paidByInsurer += receipt.amountMinor
  }
  return {paidByOwner, paidByInsurer}
}

function checkAllocation(settlement: SettlementRecord, receipt: SettledInvoiceReceipt) {
  const {binding, receipts} = settlement
  if (receipts.length >= 64) throw new InvoiceSettlementConflictError('The invoice settlement receipt limit was reached.')
  const {paidByOwner, paidByInsurer} = paymentsByPayer(settlement)
  const fromOwner = receipt.payerReference === binding.owner.organizationReference
  const reimbursement = binding.mode === 'owner-reimbursement'
  if (!fromOwner && reimbursement && paidByOwner !== binding.invoiceTotalMinor) {
    throw new InvoiceSettlementConflictError('Owner payment to the clinic is required before reimbursement.')
  }
  const remaining = fromOwner
    ? (reimbursement ? binding.invoiceTotalMinor : binding.ownerResponsibilityMinor) - paidByOwner
    : binding.insurerResponsibilityMinor - paidByInsurer
  if (receipt.amountMinor > remaining) throw new InvoiceSettlementConflictError('The receipt exceeds the authorized payment allocation.')
}

function summarize(settlement: SettlementRecord) {
  const {binding, receipts} = settlement
  const {paidByOwner, paidByInsurer} = paymentsByPayer(settlement)
  const reimbursement = binding.mode === 'owner-reimbursement'
  const ownerPayableToClinicMinor = (reimbursement ? binding.invoiceTotalMinor : binding.ownerResponsibilityMinor) - paidByOwner
  const insurerPayableToClinicMinor = reimbursement ? 0 : binding.insurerResponsibilityMinor - paidByInsurer
  return {
    invoiceReference: binding.invoiceReference, invoiceVersion: binding.invoiceVersion,
    adjudicationReference: binding.adjudicationReference, currency: binding.currency, mode: binding.mode,
    invoiceTotalMinor: binding.invoiceTotalMinor,
    ownerResponsibilityMinor: binding.ownerResponsibilityMinor,
    insurerResponsibilityMinor: binding.insurerResponsibilityMinor,
    ownerPayableToClinicMinor,
    insurerPayableToClinicMinor,
    invoiceBalanceMinor: ownerPayableToClinicMinor + insurerPayableToClinicMinor,
    ownerReimbursementBalanceMinor: reimbursement ? binding.insurerResponsibilityMinor - paidByInsurer : 0,
    receipts: structuredClone(receipts),
  }
}
