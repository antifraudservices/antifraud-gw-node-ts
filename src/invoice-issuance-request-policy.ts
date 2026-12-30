import type {AgreementParticipant} from './agreement-proof-manager.js'
import {participantKey} from './fulfillment-request-manager.js'
import {InvoiceIssuingError, invoiceIssuanceRequestPageSize, type AddressedInvoiceIssuanceRequest} from './invoice-issuing-manager.js'
import type {ProtectedDocumentIndexPolicy} from './protected-document-index-codec.js'

export const invoiceIssuanceRequestPolicy: ProtectedDocumentIndexPolicy<AgreementParticipant, AddressedInvoiceIssuanceRequest> = {
  collection: 'invoice_issuance_requests', domain: 'antifraud.invoice-issuance-requests.v1',
  scope: participantKey, entryId: entry => entry.requestId,
  pageSize: invoiceIssuanceRequestPageSize, invalidCursor: () => new InvoiceIssuingError('invalid'),
}
