import type {Firestore} from '@google-cloud/firestore'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {createDocumentSectionCatalog, createDocumentSectionCatalogApprovals,
  documentSectionApprovalPolicy, documentSectionCatalogPolicy} from './document-section-catalog.js'

export {createDocumentSectionPolicyResolver, type DocumentSectionCatalogApprovalChange,
  type DocumentSectionCatalogRevision} from './document-section-catalog.js'

export function createFirestoreDocumentSectionCatalog(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
) {
  return createDocumentSectionCatalog(createFirestoreProtectedDocumentIndex(firestore, prefix, keys, documentSectionCatalogPolicy))
}

export function createFirestoreDocumentSectionCatalogApprovals(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
  authority: Parameters<typeof createDocumentSectionCatalogApprovals>[1],
) {
  return createDocumentSectionCatalogApprovals(
    createFirestoreProtectedDocumentIndex(firestore, prefix, keys, documentSectionApprovalPolicy), authority,
  )
}
