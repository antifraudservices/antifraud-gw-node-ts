import type {Firestore} from '@google-cloud/firestore'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {AgreementParticipant} from './agreement-proof-manager.js'
import {
  fulfillmentRequestPageSize, participantKey, type AddressedFulfillmentRequest, type FulfillmentRequestRepository,
} from './fulfillment-request-manager.js'
import {FulfillmentSigningError} from './fulfillment-signing-manager.js'

export function createFirestoreFulfillmentRequestRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
): FulfillmentRequestRepository {
  return createFirestoreProtectedDocumentIndex<AgreementParticipant, AddressedFulfillmentRequest>(firestore, prefix, keys, {
    collection: 'fulfillment_requests', domain: 'antifraud.fulfillment-requests.v1',
    scope: participantKey, entryId: entry => entry.requestId,
    pageSize: fulfillmentRequestPageSize, invalidCursor: () => new FulfillmentSigningError('invalid'),
  })
}
