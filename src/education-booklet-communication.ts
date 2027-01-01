import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {EducationBookletExportError, requireEducationBookletSelection, type EducationBookletExportManager} from './education-booklet-export.js'
import {communicationChunkSize, encodeCommunicationChunk, type AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import type {WorkforceActor} from './index.js'

export const educationBookletListOperation = 'list-education-booklets'
export const educationBookletAnnexOperation = 'read-education-booklet-annex'
const maximumBookletAnnexBytes = 12 * 1024 * 1024

export async function executeEducationBookletList(batch: AdmittedInvoiceCommunicationBatch,
  manager: Pick<EducationBookletExportManager, 'list'>, refresh: () => Promise<WorkforceActor>) {
  const [entry] = batch.entries
  const operation = entry?.operations[0]
  if (batch.entries.length !== 1 || entry.attachments.length || entry.operations.length !== 1
    || operation?.type !== 'EducationBooklet' || operation.id !== 'booklets'
    || operation.meta.request.method !== 'GET'
    || Object.keys(operation.meta).some(key => key !== 'request' && key !== 'cursor')
    || (operation.meta.cursor !== undefined && typeof operation.meta.cursor !== 'string')) {
    throw new EducationBookletExportError('invalid')
  }
  const page = await manager.list(await refresh(), operation.meta.cursor, refresh)
  return {inReplyTo: batch.messageId, threadId: batch.threadId,
    results: [{communicationId: entry.communication.id, page}]}
}

export async function executeEducationBookletAnnex(batch: AdmittedInvoiceCommunicationBatch,
  manager: Pick<EducationBookletExportManager, 'exportAnnex'>, refresh: () => Promise<WorkforceActor>) {
  const [entry] = batch.entries
  const operation = entry?.operations[0]
  if (batch.entries.length !== 1 || entry.attachments.length || entry.operations.length !== 1
    || operation?.type !== 'EducationBooklet' || operation.id !== 'booklets'
    || operation.meta.request.method !== 'GET' || operation.meta.request.operation !== educationBookletAnnexOperation
    || Object.keys(operation.meta).some(key => !['request', 'credentialVersions', 'paper', 'offset'].includes(key))) {
    throw new EducationBookletExportError('invalid')
  }
  const {paper, offset} = operation.meta
  if ((paper !== 'a4' && paper !== 'letter') || typeof offset !== 'number' || !Number.isSafeInteger(offset)
    || offset < 0 || offset >= maximumBookletAnnexBytes || offset % communicationChunkSize !== 0) {
    throw new EducationBookletExportError('invalid')
  }
  const credentialVersions = requireEducationBookletSelection(operation.meta.credentialVersions)
  const pdf = await manager.exportAnnex(await refresh(), credentialVersions, refresh, paper)
  if (pdf.byteLength <= offset || pdf.byteLength > maximumBookletAnnexBytes) throw new EducationBookletExportError('unavailable')
  const annexContentId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(pdf).digest())
  const communicationId = entry.communication.id
  const mediaType = 'application/pdf'
  return {inReplyTo: batch.messageId, threadId: batch.threadId,
    results: [{communicationId, annex: {credentialVersions, paper, mediaType, annexContentId}}],
    ...encodeCommunicationChunk(communicationId, annexContentId, pdf, {
      representation: 'education-booklet-annex', offset, mediaType, attachmentId: 'education-booklet-annex-chunk',
    }),
  }
}
