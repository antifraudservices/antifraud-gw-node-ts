import {createHash} from 'node:crypto'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {renderInvoiceProofAnnex} from './document-proof-annex.js'
import {communicationChunkSize, encodeCommunicationChunk, type AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import {InvoiceIndexError, type InvoiceDocumentIndex} from './invoice-document-index.js'
import {invoiceOfflineCapability, type InvoiceProofVerification} from './invoice-proof-verification.js'
import type {WorkforceActor} from './index.js'

export const invoiceAnnexOperation = 'read-indexed-invoice-annex'
const maximumAnnexBytes = 8 * 1024 * 1024

export type RegisteredInvoiceAnnex = Readonly<{
  index: Pick<InvoiceDocumentIndex, 'exactEntry'>
  proofs: Pick<InvoiceProofVerification, 'exportOffline'>
}>

export async function executeInvoiceAnnex(
  batch: AdmittedInvoiceCommunicationBatch, refresh: () => Promise<WorkforceActor>,
  {index, proofs}: RegisteredInvoiceAnnex,
) {
  const [entry] = batch.entries
  const operation = entry?.operations[0]
  if (batch.entries.length !== 1 || entry.attachments.length || entry.operations.length !== 1
    || operation?.type !== 'InvoiceIndex' || operation.meta.request.method !== 'GET'
    || Object.keys(operation.meta).some(key => !['request', 'manifestVersion', 'paper', 'offset'].includes(key))) {
    throw new InvoiceIndexError('invalid')
  }
  const {id: artifactId, meta: {manifestVersion, paper, offset}} = operation
  if ((paper !== 'letter' && paper !== 'a4') || typeof offset !== 'number' || !Number.isSafeInteger(offset)
    || offset < 0 || offset >= maximumAnnexBytes || offset % communicationChunkSize !== 0
    || typeof manifestVersion !== 'string') throw new InvoiceIndexError('invalid')
  try {
    assertSha3_384EvidenceContentId(artifactId)
    assertSha3_384EvidenceContentId(manifestVersion)
  } catch {throw new InvoiceIndexError('invalid')}
  const actor = await refresh()
  if (!actor.capabilities.includes(invoiceOfflineCapability)) throw new InvoiceIndexError('unavailable')
  const bundle = await proofs.exportOffline(actor, artifactId)
  if (contentId(Buffer.from(bundle.manifest, 'base64')) !== manifestVersion) throw new InvoiceIndexError('unavailable')
  const bytes = await renderInvoiceProofAnnex(bundle, paper).catch(() => {throw new InvoiceIndexError('unavailable')})
  if (bytes.byteLength <= offset || bytes.byteLength > maximumAnnexBytes) throw new InvoiceIndexError('unavailable')
  const current = await refresh()
  if (!current.capabilities.includes(invoiceOfflineCapability)) throw new InvoiceIndexError('unavailable')
  await index.exactEntry(current, artifactId)
  const {id: communicationId} = entry.communication
  const annexContentId = contentId(bytes)
  const mediaType = 'application/pdf'
  return {inReplyTo: batch.messageId, threadId: batch.threadId,
    results: [{communicationId, annex: {artifactId, manifestVersion, annexContentId, mediaType, paper}}],
    ...encodeCommunicationChunk(communicationId, annexContentId, bytes,
      {representation: 'invoice-proof-annex', offset, mediaType, attachmentId: 'invoice-annex-chunk'}),
  }
}

function contentId(bytes: Uint8Array) {
  return buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
}
