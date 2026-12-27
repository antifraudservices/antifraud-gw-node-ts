import {randomUUID} from 'node:crypto'
import type {Firestore} from '@google-cloud/firestore'
import type {InvoiceWorkloadAudit} from './document-disclosure-manager.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'

/** Records authorized workload access attempts under the protected source scope. */
export function createFirestoreInvoiceWorkloadAudit(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
) {
  const index = createFirestoreProtectedDocumentIndex<InvoiceWorkloadAudit['actor'], InvoiceWorkloadAudit & {id: string}>(
    firestore, prefix, keys, {
      collection: 'invoice_workload_audit', domain: 'antifraud.invoice-workload-audit.v1',
      scope: actor => [actor.sourceTenantId, actor.sourceOrganizationReference],
      entryId: event => event.id,
      pageSize: 25,
      invalidCursor: () => new Error('Invalid invoice workload audit cursor.'),
    },
  )
  return async (event: InvoiceWorkloadAudit): Promise<void> => {
    await index.record(event.actor, {...event, id: randomUUID()})
  }
}
