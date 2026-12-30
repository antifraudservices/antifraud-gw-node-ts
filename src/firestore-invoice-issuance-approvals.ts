import type {Firestore} from '@google-cloud/firestore'
import {createFirestoreInvoiceIssuanceRequestRepository} from './firestore-invoice-issuance-request-repository.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {createInvoiceIssuanceApprovals, invoiceIssuanceApprovalPolicy, type InvoiceIssuanceApprovalAuthority} from './invoice-issuance-approvals.js'

export function createFirestoreInvoiceIssuanceApprovals(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
  authority: InvoiceIssuanceApprovalAuthority,
) {
  return createInvoiceIssuanceApprovals(
    createFirestoreProtectedDocumentIndex(firestore, prefix, keys, invoiceIssuanceApprovalPolicy),
    createFirestoreInvoiceIssuanceRequestRepository(firestore, prefix, keys),
    authority,
  )
}
