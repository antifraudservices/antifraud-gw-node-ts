import type {Firestore} from '@google-cloud/firestore'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import {createInvoiceSettlements, invoiceReceiptBindingPolicy, invoiceSettlementPolicy,
  type InvoiceSettlementAuthority, type InvoiceSettlementEvidence} from './invoice-settlement.js'

export function createFirestoreInvoiceSettlements(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
  authority: InvoiceSettlementAuthority, evidence: InvoiceSettlementEvidence,
) {
  const index = createFirestoreProtectedDocumentIndex(firestore, prefix, keys, invoiceSettlementPolicy)
  const receiptBindings = createFirestoreProtectedDocumentIndex(firestore, prefix, keys, invoiceReceiptBindingPolicy)
  return createInvoiceSettlements({index, receiptBindings, commitReceipt(owner, invoiceId, receiptId, apply) {
    return firestore.runTransaction(async transaction => {
      const settlement = await index.get(owner, invoiceId, transaction)
      const binding = await receiptBindings.get(owner, receiptId, transaction)
      const changes = await apply(settlement, binding)
      if (!changes) return false
      if (changes.settlement) await index.setInTransaction(transaction, owner, changes.settlement)
      if (changes.binding) await receiptBindings.setInTransaction(transaction, owner, changes.binding)
      return true
    })
  }}, authority, evidence)
}
