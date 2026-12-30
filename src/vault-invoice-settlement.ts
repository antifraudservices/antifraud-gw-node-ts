import {createInvoiceSettlements, invoiceReceiptBindingPolicy, invoiceSettlementPolicy,
  type InvoiceSettlementAuthority, type InvoiceSettlementEvidence} from './invoice-settlement.js'
import {createVaultProtectedDocumentIndex, type ProtectedIndexVault, type ProtectedIndexVaultRow} from './vault-protected-document-index.js'
import type {ProtectedDocumentIndexKeys} from './protected-document-index-codec.js'

export function createVaultInvoiceSettlements(vault: ProtectedIndexVault, vaultScope: string,
  keys: ProtectedDocumentIndexKeys, authority: InvoiceSettlementAuthority, evidence: InvoiceSettlementEvidence,
) {
  const vaultName = vaultScope + '__documents'
  const index = createVaultProtectedDocumentIndex(vault, vaultScope, keys, invoiceSettlementPolicy)
  const receiptBindings = createVaultProtectedDocumentIndex(vault, vaultScope, keys, invoiceReceiptBindingPolicy)
  return createInvoiceSettlements({index, receiptBindings, commitReceipt(owner, invoiceId, receiptId, apply) {
    const settlement = index.prepare(owner, invoiceId)
    const binding = receiptBindings.prepare(owner, receiptId)
    return vault.transactVaultDocuments<ProtectedIndexVaultRow, boolean>(
      vaultName, [settlement.address, binding.address], async transaction => {
        const changes = await apply(await settlement.read(transaction), await binding.read(transaction))
        if (!changes) return false
        if (changes.settlement) await settlement.write(transaction, changes.settlement)
        if (changes.binding) await binding.write(transaction, changes.binding)
        return true
      })
  }}, authority, evidence)
}
