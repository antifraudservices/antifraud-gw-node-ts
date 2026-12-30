import type {Firestore} from '@google-cloud/firestore'
import type {InvoiceDocumentIndexRepository} from './invoice-document-index.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {invoiceIndexStoragePolicy} from './invoice-index-storage-policy.js'

export const firestoreInvoiceDocumentIndexCollection = invoiceIndexStoragePolicy.collection

/** Private exact lookup and paginated listing under a tenant and organization scope. */
export function createFirestoreInvoiceDocumentIndexRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  collectionPrefix: string,
  keys: ProtectedDocumentIndexKeys,
): InvoiceDocumentIndexRepository {
  return createFirestoreProtectedDocumentIndex(firestore, collectionPrefix, keys, invoiceIndexStoragePolicy)
}
