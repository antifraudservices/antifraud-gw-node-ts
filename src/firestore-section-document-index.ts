import type {Firestore} from '@google-cloud/firestore'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {SectionDocumentError, sectionIndexPageSize, type IndexedSectionDocument, type SectionDocumentIndexRepository} from './section-document-index.js'

type SectionScope = Parameters<SectionDocumentIndexRepository['get']>[0]

export function createFirestoreSectionDocumentIndexRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
): SectionDocumentIndexRepository {
  return createFirestoreProtectedDocumentIndex<SectionScope, IndexedSectionDocument>(firestore, prefix, keys, {
    collection: 'section_document_index', domain: 'antifraud.section-index.v1',
    scope: source => [source.tenantId, source.organizationReference, source.section],
    entryId: entry => entry.entryId,
    pageSize: sectionIndexPageSize,
    invalidCursor: () => new SectionDocumentError('invalid'),
  })
}
