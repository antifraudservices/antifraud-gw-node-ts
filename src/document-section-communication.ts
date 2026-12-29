import type {WorkforceActor} from './index.js'
import type {AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import {SectionDocumentError, type SectionDocumentIndex} from './section-document-index.js'

export const sectionCatalogOperation = 'read-document-section-catalog'
export const sectionListOperation = 'list-document-section'
export const sectionReadCapability = 'document-section:read'

export async function executeSectionReadBatch(
  batch: AdmittedInvoiceCommunicationBatch,
  refresh: () => Promise<WorkforceActor | undefined>, index: Pick<SectionDocumentIndex, 'catalog' | 'list'>,
) {
  const commands = batch.entries.flatMap(({communication, operations, attachments}) => {
    if (attachments.length || !operations.length) throw new SectionDocumentError('invalid')
    return operations.map(({type, id, meta}) => {
      const {request, cursor} = meta
      const catalog = request.operation === sectionCatalogOperation
      if (type !== 'DocumentSection' || request.method !== 'GET'
        || (catalog ? id !== 'catalog' || cursor !== undefined : request.operation !== sectionListOperation)
        || (cursor !== undefined && (typeof cursor !== 'string' || !/^[0-9a-f]{64}$/u.test(cursor)))
        || Object.keys(meta).some(key => key !== 'request' && (catalog || key !== 'cursor'))) {
        throw new SectionDocumentError('invalid')
      }
      return {communicationId: communication.id, id, cursor, catalog}
    })
  })
  if (!commands.length || commands.length > 25) throw new SectionDocumentError('invalid')
  const refreshReader = async () => {
    const current = await refresh()
    if (!current?.capabilities.includes(sectionReadCapability)) throw new SectionDocumentError('unavailable')
    return current
  }
  const results = []
  for (const {communicationId, id, cursor, catalog} of commands) {
    const reader = await refreshReader()
    try {
      results.push(catalog
        ? {communicationId, sections: await index.catalog(reader, refreshReader)}
        : {communicationId, page: await index.list(reader, id, cursor, refreshReader)})
    } catch (error) {
      if (error instanceof SectionDocumentError && error.code === 'forbidden') throw new SectionDocumentError('unavailable')
      throw error
    }
  }
  return {inReplyTo: batch.messageId, threadId: batch.threadId, results}
}
