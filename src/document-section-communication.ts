import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import type {WorkforceActor} from './index.js'
import {communicationChunkSize, encodeCommunicationChunk, type AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import {SectionDocumentError, type SectionDocumentIndex} from './section-document-index.js'

export const sectionCatalogOperation = 'read-document-section-catalog'
export const sectionListOperation = 'list-document-section'
export const sectionOriginalOperation = 'read-document-section-original'
export const sectionReadCapability = 'document-section:read'
const sectionOriginalLimit = 8 * 1024 * 1024

async function currentSectionReader(refresh: () => Promise<WorkforceActor | undefined>) {
  const current = await refresh()
  if (!current?.capabilities.includes(sectionReadCapability)) throw new SectionDocumentError('unavailable')
  return current
}

export async function executeSectionOriginalRead(
  batch: AdmittedInvoiceCommunicationBatch, refresh: () => Promise<WorkforceActor | undefined>,
  index: Pick<SectionDocumentIndex, 'read' | 'exactEntry'>,
) {
  const [entry] = batch.entries
  if (batch.entries.length !== 1 || entry.attachments.length || entry.operations.length !== 1) {
    throw new SectionDocumentError('invalid')
  }
  const {type, id: section, meta} = entry.operations[0]
  const {entryId, artifactId, offset, request} = meta
  if (type !== 'DocumentSection' || request.method !== 'GET' || request.operation !== sectionOriginalOperation
    || typeof entryId !== 'string' || !/^[0-9a-f]{64}$/u.test(entryId) || typeof artifactId !== 'string'
    || typeof offset !== 'number' || !Number.isSafeInteger(offset) || offset < 0
    || offset >= sectionOriginalLimit || offset % communicationChunkSize !== 0
    || Object.keys(meta).some(key => !['request', 'entryId', 'artifactId', 'offset'].includes(key))) {
    throw new SectionDocumentError('invalid')
  }
  try {assertSha3_384EvidenceContentId(artifactId)} catch {throw new SectionDocumentError('invalid')}
  const original = await index.read(await currentSectionReader(refresh), section, entryId, artifactId)
  const active = await index.exactEntry(await currentSectionReader(refresh), section, entryId)
  const {bytes, mediaType, fileName} = original
  if (active.artifactId !== artifactId || active.mediaType !== mediaType
    || bytes.byteLength <= offset || bytes.byteLength > sectionOriginalLimit) throw new SectionDocumentError('unavailable')
  const communicationId = entry.communication.id
  return {inReplyTo: batch.messageId, threadId: batch.threadId,
    results: [{communicationId, original: {section, entryId, artifactId, mediaType, fileName}}],
    ...encodeCommunicationChunk(communicationId, artifactId, bytes,
      {representation: 'section-original', offset, mediaType, attachmentId: 'section-original-chunk'}),
  }
}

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
  const refreshReader = () => currentSectionReader(refresh)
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
