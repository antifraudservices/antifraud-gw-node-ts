import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {parseConfidentialArtifactInput} from './confidential-artifact-input.js'
import type {WorkforceActor} from './index.js'
import {communicationChunkSize, encodeCommunicationChunk, type AdmittedInvoiceCommunicationBatch} from './invoice-communication-attachment.js'
import {SectionDocumentError, type SectionDocumentIndex} from './section-document-index.js'

export const sectionCatalogOperation = 'read-document-section-catalog'
export const sectionListOperation = 'list-document-section'
export const sectionOriginalOperation = 'read-document-section-original'
export const sectionReadCapability = 'document-section:read'
export const sectionLinkPreviewOperation = 'preview-document-section-link'
export const sectionLinkRegistrationOperation = 'register-document-section-link'
export const sectionWriteCapability = 'document-section:write'
const sectionOriginalLimit = 8 * 1024 * 1024

export const sectionUploadOperation = 'upload-document-section'
const sectionUploadByteLimit = 700 * 1024

export function isSingleSectionUpload(batch: AdmittedInvoiceCommunicationBatch): boolean {
  const [entry] = batch.entries
  return batch.entries.length === 1 && entry.operations.length === 1 && entry.attachments.length === 1
    && entry.operations[0].type === 'DocumentSection' && entry.operations[0].meta.request.method === 'POST'
    && entry.operations[0].meta.request.operation === sectionUploadOperation
}

export async function executeSectionUpload(
  batch: AdmittedInvoiceCommunicationBatch, refresh: () => Promise<WorkforceActor | undefined>,
  index: Pick<SectionDocumentIndex, 'upload' | 'readFiledUpload'>, phase: 'submit' | 'retrieve',
) {
  if (!isSingleSectionUpload(batch)) throw new SectionDocumentError('invalid')
  const [entry] = batch.entries
  const {id: section, meta} = entry.operations[0]
  if (Object.keys(meta).some(key => !['request', 'document', 'fileName'].includes(key))) {
    throw new SectionDocumentError('invalid')
  }
  const file = (() => {
    try {
      return parseConfidentialArtifactInput({
        document: meta.document, fileName: meta.fileName, attachment: entry.attachments[0],
      })
    } catch {
      throw new SectionDocumentError('invalid')
    }
  })()
  if (file.bytes.byteLength > sectionUploadByteLimit) throw new SectionDocumentError('invalid')
  const refreshWriter = async () => {
    const actor = await refresh()
    if (!actor?.capabilities.includes(sectionWriteCapability)) throw new SectionDocumentError('unavailable')
    return actor
  }
  const filed = phase === 'submit'
    ? await index.upload(await refreshWriter(), section, file, refreshWriter)
    : await index.readFiledUpload(section, file, refreshWriter)
  return {inReplyTo: batch.messageId, threadId: batch.threadId,
    results: [{communicationId: entry.communication.id, entry: filed}]}
}

export async function executeSectionLink(
  batch: AdmittedInvoiceCommunicationBatch, refresh: () => Promise<WorkforceActor | undefined>,
  index: Pick<SectionDocumentIndex, 'previewLink' | 'link' | 'readFiledLink'>, phase: 'submit' | 'retrieve',
) {
  const [entry] = batch.entries
  if (batch.entries.length !== 1 || entry.attachments.length || entry.operations.length !== 1) {
    throw new SectionDocumentError('invalid')
  }
  const {type, id: section, meta} = entry.operations[0]
  const {documentReference, classification, providerReference, providerDocumentReference, artifactId, request} = meta
  const previewing = request.operation === sectionLinkPreviewOperation
  const registering = request.operation === sectionLinkRegistrationOperation
  if (type !== 'DocumentSection'
    || !(previewing && request.method === 'GET' || registering && request.method === 'POST')
    || typeof documentReference !== 'string' || typeof classification !== 'string'
    || typeof providerReference !== 'string' || typeof providerDocumentReference !== 'string'
    || (registering ? typeof artifactId !== 'string' : artifactId !== undefined)
    || Object.keys(meta).some(key => !['request', 'documentReference', 'classification',
      'providerReference', 'providerDocumentReference', 'artifactId'].includes(key))) {
    throw new SectionDocumentError('invalid')
  }
  const refreshWriter = async () => {
    const actor = await refresh()
    if (!actor?.capabilities.includes(sectionWriteCapability) || !actor.capabilities.includes('linked-document:register')) {
      throw new SectionDocumentError('unavailable')
    }
    return actor
  }
  const selection = {documentReference, classification, providerReference, providerDocumentReference}
  const correlation = {inReplyTo: batch.messageId, threadId: batch.threadId}
  const communicationId = entry.communication.id
  if (typeof artifactId !== 'string') {
    const preview = await index.previewLink(section, selection, refreshWriter)
    return {...correlation, results: [{communicationId, preview}]}
  }
  try {assertSha3_384EvidenceContentId(artifactId)} catch {throw new SectionDocumentError('invalid')}
  const filed = phase === 'submit'
    ? await index.link(await refreshWriter(), section, selection, refreshWriter, artifactId)
    : await index.readFiledLink(section, selection, artifactId, refreshWriter)
  return {...correlation, results: [{communicationId, entry: filed}]}
}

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
