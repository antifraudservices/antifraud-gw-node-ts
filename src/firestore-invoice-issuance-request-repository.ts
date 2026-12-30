import type {Firestore} from '@google-cloud/firestore'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {InvoiceIssuanceRequestRepository} from './invoice-issuing-manager.js'
import {invoiceIssuanceRequestPolicy} from './invoice-issuance-request-policy.js'

export function createFirestoreInvoiceIssuanceRequestRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
): InvoiceIssuanceRequestRepository {
  return createFirestoreProtectedDocumentIndex(firestore, prefix, keys, invoiceIssuanceRequestPolicy)
}
