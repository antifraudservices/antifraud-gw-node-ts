import type {ProtectedDocumentIndexPolicy} from './protected-document-index-codec.js'
import {SectionDocumentError, sectionIndexPageSize, type IndexedSectionDocument,
  type SectionDocumentIndexRepository} from './section-document-index.js'

type SectionScope = Parameters<SectionDocumentIndexRepository['get']>[0]

export const sectionDocumentIndexPolicy: ProtectedDocumentIndexPolicy<SectionScope, IndexedSectionDocument> = {
  collection: 'section_document_index', domain: 'antifraud.section-index.v1',
  scope: source => [source.tenantId, source.organizationReference, source.section],
  entryId: entry => entry.entryId,
  pageSize: sectionIndexPageSize,
  invalidCursor: () => new SectionDocumentError('invalid'),
}
