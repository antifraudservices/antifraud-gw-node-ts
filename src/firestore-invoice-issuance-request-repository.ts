import type {Firestore} from '@google-cloud/firestore'
import type {AgreementParticipant} from './agreement-proof-manager.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {participantKey} from './fulfillment-request-manager.js'
import {
  InvoiceIssuingError, invoiceIssuanceRequestPageSize, type AddressedInvoiceIssuanceRequest, type InvoiceIssuanceRequestRepository,
} from './invoice-issuing-manager.js'

export function createFirestoreInvoiceIssuanceRequestRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
): InvoiceIssuanceRequestRepository {
  return createFirestoreProtectedDocumentIndex<AgreementParticipant, AddressedInvoiceIssuanceRequest>(firestore, prefix, keys, {
    collection: 'invoice_issuance_requests', domain: 'antifraud.invoice-issuance-requests.v1',
    scope: participantKey, entryId: entry => entry.requestId,
    pageSize: invoiceIssuanceRequestPageSize, invalidCursor: () => new InvoiceIssuingError('invalid'),
  })
}
