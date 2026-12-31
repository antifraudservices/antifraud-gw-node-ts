import type {Firestore} from '@google-cloud/firestore'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {SectionDocumentIndexRepository} from './section-document-index.js'
import {sectionDocumentIndexPolicy} from './section-index-storage-policy.js'

export function createFirestoreSectionDocumentIndexRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
): SectionDocumentIndexRepository {
  return createFirestoreProtectedDocumentIndex(firestore, prefix, keys, sectionDocumentIndexPolicy)
}
