import {EducationBookletExportError, type EducationBookletExportManager} from './education-booklet-export.js'
import type {AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import type {WorkforceActor} from './index.js'

export const educationBookletListOperation = 'list-education-booklets'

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
