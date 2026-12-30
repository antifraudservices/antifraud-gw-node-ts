import {invoiceIndexStoragePolicy} from './invoice-index-storage-policy.js'
import type {InvoiceDocumentIndexRepository} from './invoice-document-index.js'
import type {ProtectedDocumentIndexKeys} from './protected-document-index-codec.js'
import {createVaultProtectedDocumentIndex, type ProtectedIndexVault} from './vault-protected-document-index.js'

export function createVaultInvoiceDocumentIndexRepository(vault: ProtectedIndexVault, vaultScope: string,
  keys: ProtectedDocumentIndexKeys): InvoiceDocumentIndexRepository {
  return createVaultProtectedDocumentIndex(vault, vaultScope, keys, invoiceIndexStoragePolicy)
}
