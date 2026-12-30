import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'
import type {ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import {isScopedVaultPrefix} from './demo-persistence.js'
import {createInvoiceProofRepository, type InvoiceProofRepository, type ProofTransaction} from './invoice-proof-repository.js'
import type {ProtectedDocumentIndexKeys} from './protected-document-index-codec.js'
import type {SectionalDocumentVault} from './sectional-document-vault.js'

type ProofRow = RecordBase & Readonly<{content: ProtectedDataAES}>

export function createVaultInvoiceProofRepository(vault: SectionalDocumentVault, vaultScope: string,
  keys: ProtectedDocumentIndexKeys): InvoiceProofRepository {
  const prefix = vaultScope + '__'
  if (!isScopedVaultPrefix(prefix)) throw new TypeError('A governed Vault host scope is required for invoice proofs.')
  const vaultName = prefix + 'documents'
  const sectionId = 'invoice_proofs'
  const address = (documentId: string) => ({sectionId, documentId})
  return createInvoiceProofRepository({
    async read(id) {return (await vault.get<ProofRow>(vaultName, id, sectionId))?.content},
    transact<T>(ids: readonly string[], apply: (transaction: ProofTransaction) => Promise<T>) {
      return vault.transactVaultDocuments<ProofRow, T>(vaultName, ids.map(address),
        transaction => apply({
          async read(id) {return transaction.read(address(id))?.content},
          create(id, value) {
            if (transaction.read(address(id))) throw new Error('An invoice proof already exists at this address.')
            transaction.write(address(id), {id, content: value})
          },
        }))
    },
  }, prefix, vaultName + '/' + sectionId, keys)
}
