import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {filingReference, matches} from './governed-section-original.js'
import {InvoiceIndexError} from './invoice-document-index.js'
import type {AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import {InvoiceSettlementConflictError, type createFirestoreInvoiceSettlements} from './firestore-invoice-settlement.js'
import type {WorkforceActor} from './index.js'

export const invoiceSettlementReadOperation = 'read-invoice-settlement'
export const invoiceSettlementRecordOperation = 'record-invoice-settlement-receipt'

type SettlementAuthority = ReturnType<typeof createFirestoreInvoiceSettlements>
type SettlementCommand = AdmittedInvoiceCommunicationBatch['entries'][number]['operations'][number]
type RefreshActor = () => Promise<WorkforceActor | undefined>
export type SettlementRecording = Pick<SettlementAuthority, 'record' | 'readRecorded'>

function invoiceSelection({type, id, meta}: SettlementCommand) {
  const {manifestVersion} = meta
  if (type !== 'Invoice' || !matches(filingReference, id) || typeof manifestVersion !== 'string') {
    throw new InvoiceIndexError('invalid')
  }
  try {assertSha3_384EvidenceContentId(manifestVersion)} catch {throw new InvoiceIndexError('invalid')}
  return {invoiceReference: id, manifestVersion}
}

export async function executeInvoiceSettlementBatch(
  batch: AdmittedInvoiceCommunicationBatch, actor: WorkforceActor, refresh: RefreshActor,
  authority: Pick<SettlementAuthority, 'read'>,
) {
  const jobs = batch.entries.flatMap(({communication, operations, attachments}) => {
    if (attachments.length || !operations.length) throw new InvoiceIndexError('invalid')
    return operations.map(command => {
      const {request} = command.meta
      if (request.method !== 'GET' || request.operation !== invoiceSettlementReadOperation
        || Object.keys(command.meta).some(field => field !== 'request' && field !== 'manifestVersion')) {
        throw new InvoiceIndexError('invalid')
      }
      return {communicationId: communication.id, ...invoiceSelection(command)}
    })
  })
  if (!jobs.length || jobs.length > 25) throw new InvoiceIndexError('invalid')
  const results = []
  for (const {communicationId, invoiceReference, manifestVersion} of jobs) {
    const balance = await authority.read(actor, invoiceReference, refresh, manifestVersion).catch(error => {
      if (error instanceof InvoiceSettlementConflictError) throw new InvoiceIndexError('unavailable')
      throw error
    })
    results.push({communicationId, settlement: settlementTotals(balance, invoiceReference, manifestVersion)})
  }
  return {inReplyTo: batch.messageId, threadId: batch.threadId, results}
}

export async function executeInvoiceSettlementReceipt(
  batch: AdmittedInvoiceCommunicationBatch, actor: WorkforceActor, refresh: RefreshActor,
  authority: SettlementRecording, phase: 'submit' | 'retrieve',
) {
  const [entry] = batch.entries
  if (batch.entries.length !== 1 || entry.attachments.length || entry.operations.length !== 1) {
    throw new InvoiceIndexError('invalid')
  }
  const [command] = entry.operations
  const {request, receiptReference} = command.meta
  if (request.method !== 'POST' || request.operation !== invoiceSettlementRecordOperation
    || typeof receiptReference !== 'string' || !matches(filingReference, receiptReference)
    || Object.keys(command.meta).some(field => !['request', 'manifestVersion', 'receiptReference'].includes(field))) {
    throw new InvoiceIndexError('invalid')
  }
  const {invoiceReference, manifestVersion} = invoiceSelection(command)
  const execute = phase === 'submit' ? authority.record : authority.readRecorded
  const balance = await execute(actor, invoiceReference, receiptReference, refresh, manifestVersion).catch(error => {
    if (error instanceof InvoiceSettlementConflictError) {
      throw new InvoiceIndexError(phase === 'submit' ? 'conflict' : 'unavailable')
    }
    throw error
  })
  return {inReplyTo: batch.messageId, threadId: batch.threadId, results: [{
    communicationId: entry.communication.id,
    settlement: settlementTotals(balance, invoiceReference, manifestVersion), receiptRecorded: true as const,
  }]}
}

function settlementTotals(balance: Awaited<ReturnType<SettlementAuthority['read']>>, invoiceReference: string, manifestVersion: string) {
  if (!balance || balance.invoiceReference !== invoiceReference || balance.invoiceVersion !== manifestVersion) {
    throw new InvoiceIndexError('unavailable')
  }
  const {
    currency, mode, invoiceTotalMinor, ownerResponsibilityMinor, insurerResponsibilityMinor,
    ownerPayableToClinicMinor, insurerPayableToClinicMinor, invoiceBalanceMinor, ownerReimbursementBalanceMinor,
  } = balance
  return {
    invoiceReference, invoiceVersion: manifestVersion, currency, mode, invoiceTotalMinor, ownerResponsibilityMinor,
    insurerResponsibilityMinor, ownerPayableToClinicMinor, insurerPayableToClinicMinor, invoiceBalanceMinor,
    ownerReimbursementBalanceMinor,
  }
}
