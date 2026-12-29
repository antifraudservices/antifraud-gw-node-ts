import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {filingReference, matches} from './governed-section-original.js'
import {InvoiceIndexError} from './invoice-document-index.js'
import type {AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import {InvoiceSettlementConflictError, type createFirestoreInvoiceSettlements} from './firestore-invoice-settlement.js'
import type {WorkforceActor} from './index.js'

export const invoiceSettlementReadOperation = 'read-invoice-settlement'

export async function executeInvoiceSettlementBatch(
  batch: AdmittedInvoiceCommunicationBatch, actor: WorkforceActor,
  refresh: () => Promise<WorkforceActor | undefined>,
  authority: Pick<ReturnType<typeof createFirestoreInvoiceSettlements>, 'read'>,
) {
  const jobs = batch.entries.flatMap(({communication, operations, attachments}) => {
    if (attachments.length || !operations.length) throw new InvoiceIndexError('invalid')
    return operations.map(({type, id, meta}) => {
      const {request, manifestVersion} = meta
      if (type !== 'Invoice' || !matches(filingReference, id) || request.method !== 'GET'
        || request.operation !== invoiceSettlementReadOperation || typeof manifestVersion !== 'string'
        || Object.keys(meta).some(field => field !== 'request' && field !== 'manifestVersion')) {
        throw new InvoiceIndexError('invalid')
      }
      try {assertSha3_384EvidenceContentId(manifestVersion)} catch {throw new InvoiceIndexError('invalid')}
      return {communicationId: communication.id, invoiceReference: id, manifestVersion}
    })
  })
  if (!jobs.length || jobs.length > 25) throw new InvoiceIndexError('invalid')
  const results = []
  for (const {communicationId, invoiceReference, manifestVersion} of jobs) {
    const balance = await authority.read(actor, invoiceReference, refresh, manifestVersion).catch(error => {
      if (error instanceof InvoiceSettlementConflictError) throw new InvoiceIndexError('unavailable')
      throw error
    })
    if (!balance || balance.invoiceReference !== invoiceReference || balance.invoiceVersion !== manifestVersion) {
      throw new InvoiceIndexError('unavailable')
    }
    const {
      currency, mode, invoiceTotalMinor, ownerResponsibilityMinor, insurerResponsibilityMinor,
      ownerPayableToClinicMinor, insurerPayableToClinicMinor, invoiceBalanceMinor, ownerReimbursementBalanceMinor,
    } = balance
    results.push({communicationId, settlement: {
      invoiceReference, invoiceVersion: manifestVersion, currency, mode, invoiceTotalMinor, ownerResponsibilityMinor,
      insurerResponsibilityMinor, ownerPayableToClinicMinor, insurerPayableToClinicMinor, invoiceBalanceMinor,
      ownerReimbursementBalanceMinor,
    }})
  }
  return {inReplyTo: batch.messageId, threadId: batch.threadId, results}
}
