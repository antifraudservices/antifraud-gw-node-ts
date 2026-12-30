import type {Firestore} from '@google-cloud/firestore'
import {InvoiceIndexError, invoiceIndexPageSize, type StoredIndexedInvoice, type InvoiceDocumentIndexRepository} from './invoice-document-index.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'

type SourceScope = Parameters<InvoiceDocumentIndexRepository['get']>[0]

export const firestoreInvoiceDocumentIndexCollection = 'invoice_document_index'

/** Private exact lookup and paginated listing under a tenant and organization scope. */
export function createFirestoreInvoiceDocumentIndexRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  collectionPrefix: string,
  keys: ProtectedDocumentIndexKeys,
): InvoiceDocumentIndexRepository {
  return createFirestoreProtectedDocumentIndex<SourceScope, StoredIndexedInvoice>(firestore, collectionPrefix, keys, {
    collection: firestoreInvoiceDocumentIndexCollection, domain: 'antifraud.invoice-index.v1',
    scope: source => [source.tenantId, source.organizationReference],
    entryId: entry => entry.artifactId,
    pageSize: invoiceIndexPageSize,
    invalidCursor: () => new InvoiceIndexError('invalid'),
  })
}
