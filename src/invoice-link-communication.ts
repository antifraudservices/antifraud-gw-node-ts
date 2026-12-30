import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import type {WorkforceActor} from './index.js'
import type {AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import {InvoiceIndexError, validateInvoiceOriginal, type InvoiceDocumentIndex} from './invoice-document-index.js'
import type {LinkedDocumentManager} from './linked-document-manager.js'

export const invoiceLinkPreviewOperation = 'preview-indexed-invoice-link'
export const invoiceLinkRegistrationOperation = 'register-indexed-invoice-link'
export const invoiceLinkCapability = 'linked-document:register'

export type RegisteredInvoiceLinks = Readonly<{
  index: Pick<InvoiceDocumentIndex, 'recordLinked' | 'confirmLinked'>
  linkedDocuments: Pick<LinkedDocumentManager, 'previewRegistration' | 'register' | 'confirmRegistration'>
}>

export async function executeInvoiceLink(
  batch: AdmittedInvoiceCommunicationBatch, refresh: () => Promise<WorkforceActor>,
  {index, linkedDocuments}: RegisteredInvoiceLinks, phase: 'submit' | 'retrieve',
) {
  const [entry] = batch.entries
  const job = entry?.operations[0]
  if (batch.entries.length !== 1 || !entry || entry.attachments.length || entry.operations.length !== 1
    || job?.type !== 'InvoiceIndex' || job.id !== 'invoices') throw new InvoiceIndexError('invalid')
  const {providerReference, documentReference, artifactId, request} = job.meta
  const previewing = request.operation === invoiceLinkPreviewOperation && request.method === 'GET'
  const registering = request.operation === invoiceLinkRegistrationOperation && request.method === 'POST'
  if ((!previewing && !registering) || typeof providerReference !== 'string' || typeof documentReference !== 'string'
    || (previewing ? artifactId !== undefined : typeof artifactId !== 'string')
    || Object.keys(job.meta).some(key => !['request', 'providerReference', 'documentReference', 'artifactId'].includes(key))) {
    throw new InvoiceIndexError('invalid')
  }
  const selection = {providerReference, documentReference}
  const communicationId = entry.communication.id
  const correlation = {inReplyTo: batch.messageId, threadId: batch.threadId}
  if (typeof artifactId !== 'string') {
    const candidate = await linkedDocuments.previewRegistration(await refresh(), selection, original => {validateInvoiceOriginal(original)})
    await refresh()
    return {...correlation, results: [{communicationId, preview: {artifactId: candidate.artifactId, mediaType: candidate.mediaType}}]}
  }
  try {assertSha3_384EvidenceContentId(artifactId)} catch {throw new InvoiceIndexError('invalid')}
  const current = await refresh()
  let indexed
  if (phase === 'submit') {
    await linkedDocuments.register(current, {...selection, artifactId}, async original => {
      validateInvoiceOriginal(original)
      await refresh()
    })
    indexed = await index.recordLinked(await refresh(), artifactId, async () => {await refresh()})
  } else {
    const original = await linkedDocuments.confirmRegistration(current, selection, artifactId)
    indexed = await index.confirmLinked(await refresh(), artifactId, original.mediaType)
  }
  await refresh()
  return {...correlation, results: [{communicationId, entry: indexed}]}
}
