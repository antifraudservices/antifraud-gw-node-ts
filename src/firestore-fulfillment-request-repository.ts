import type {Firestore} from '@google-cloud/firestore'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {fulfillmentRequestPolicy} from './fulfillment-storage.js'
import type {FulfillmentRequestRepository} from './fulfillment-request-manager.js'

export function createFirestoreFulfillmentRequestRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
): FulfillmentRequestRepository {
  return createFirestoreProtectedDocumentIndex(firestore, prefix, keys, fulfillmentRequestPolicy)
}
