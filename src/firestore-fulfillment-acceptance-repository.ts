import type {Firestore} from '@google-cloud/firestore'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {createFulfillmentAcceptanceRepository, fulfillmentAcceptancePolicy, type FulfillmentAcceptanceRepository} from './fulfillment-storage.js'

export type {FulfillmentAcceptanceRepository} from './fulfillment-storage.js'

export function createFirestoreFulfillmentAcceptanceRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
): FulfillmentAcceptanceRepository {
  return createFulfillmentAcceptanceRepository(createFirestoreProtectedDocumentIndex(firestore, prefix, keys, fulfillmentAcceptancePolicy))
}
