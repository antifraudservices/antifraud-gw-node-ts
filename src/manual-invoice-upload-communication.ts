import {parseConfidentialArtifactInput} from './confidential-artifact-input.js'
import type {AdmitDocumentUpload} from './document-upload-quota.js'
import type {ConfidentialArtifactRepository, WorkforceActor} from './index.js'
import {invoiceClassification, InvoiceIndexError, invoicePdfLimit, type InvoiceDocumentIndex} from './invoice-document-index.js'
import type {AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'

export const manualInvoiceUploadOperation = 'upload-indexed-invoice'
export const manualInvoiceUploadCapability = 'confidential-artifact:write'
const invoiceXmlLimit = 700 * 1024

export type ManualInvoiceUpload = Readonly<{
  index: Pick<InvoiceDocumentIndex, 'validateUpload' | 'recordUploaded' | 'confirmUploaded'>
  artifactsForTenant(tenantId: string): Pick<ConfidentialArtifactRepository, 'get' | 'put'>
  admitDocumentUpload?: AdmitDocumentUpload
}>

export function parseManualInvoiceUpload(batch: AdmittedInvoiceCommunicationBatch) {
  const [entry] = batch.entries
  const job = entry?.operations[0]
  if (batch.entries.length !== 1 || !entry || entry.operations.length !== 1 || entry.attachments.length !== 1
    || job?.type !== 'InvoiceIndex' || job.id !== 'invoices' || job.meta.request.method !== 'POST'
    || Object.keys(job.meta).some(key => key !== 'request' && key !== 'document' && key !== 'fileName')) {
    throw new InvoiceIndexError('invalid')
  }
  const file = parseConfidentialArtifactInput({
    document: job.meta.document, fileName: job.meta.fileName, attachment: entry.attachments[0],
  })
  const limit = file.mediaType === 'application/pdf' ? invoicePdfLimit : invoiceXmlLimit
  if (file.classification !== invoiceClassification || file.bytes.byteLength > limit) throw new InvoiceIndexError('invalid')
  return {communicationId: entry.communication.id, file}
}

/** Commit one invoice to its owner's index only after the protected vault returns the exact original. */
export async function commitManualInvoiceOriginal(
  file: ReturnType<typeof parseConfidentialArtifactInput>, actor: WorkforceActor,
  artifacts: ReturnType<ManualInvoiceUpload['artifactsForTenant']>, index: Pick<InvoiceDocumentIndex, 'recordUploaded'>,
  refresh: () => Promise<WorkforceActor>,
) {
  const {artifactId, mediaType, fileName, bytes} = file
  const artifact = await artifacts.put({artifactId, organizationReference: actor.organizationReference, mediaType, fileName,
    bytes, retryExact: true})
  if (artifact.artifactId !== artifactId || artifact.byteCount !== bytes.byteLength) throw new InvoiceIndexError('unavailable')
  const original = await artifacts.get(artifactId, actor.organizationReference)
    .catch(() => {throw new InvoiceIndexError('unavailable')})
  if (!original || original.mediaType !== mediaType || !Buffer.from(original.bytes).equals(bytes)) throw new InvoiceIndexError('unavailable')
  const indexEntry = await index.recordUploaded(await refresh(), artifactId, mediaType)
  await refresh()
  return {artifact, indexEntry, originalReadback: {artifactId, byteCount: bytes.byteLength}}
}

export async function executeManualInvoiceUpload(
  batch: AdmittedInvoiceCommunicationBatch, {communicationId, file}: ReturnType<typeof parseManualInvoiceUpload>,
  refresh: () => Promise<WorkforceActor>, upload: ManualInvoiceUpload, phase: 'submit' | 'retrieve',
) {
  const actor = await refresh()
  upload.index.validateUpload(actor, file)
  const {artifactId, bytes} = file
  let indexEntry
  if (phase === 'submit') {
    await upload.admitDocumentUpload?.(actor, 'organization', file)
    await refresh()
    const artifacts = upload.artifactsForTenant(actor.tenantId)
    const committed = await commitManualInvoiceOriginal(file, actor, artifacts, upload.index, refresh)
    indexEntry = committed.indexEntry
  } else {
    indexEntry = await upload.index.confirmUploaded(actor, artifactId, file)
    await refresh()
  }
  return {inReplyTo: batch.messageId, threadId: batch.threadId, results: [{
    communicationId, upload: {indexEntry, originalReadback: {artifactId, byteCount: bytes.byteLength}},
  }]}
}
