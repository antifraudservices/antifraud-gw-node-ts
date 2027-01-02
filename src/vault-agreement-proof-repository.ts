import type {ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'
import type {AgreementProofRepository} from './agreement-proof-manager.js'
import {createAgreementProofRepository} from './agreement-proof-repository.js'
import {isScopedVaultPrefix} from './demo-persistence.js'
import type {ProtectedDocumentIndexKeys} from './protected-document-index-codec.js'
import type {SectionalDocumentVault} from './sectional-document-vault.js'

type ProofRow = RecordBase & Readonly<{content: ProtectedDataAES}>

export function createVaultAgreementProofRepository(
  vault: SectionalDocumentVault, vaultScope: string, keys: ProtectedDocumentIndexKeys,
): AgreementProofRepository {
  const prefix = vaultScope + '__'
  if (!isScopedVaultPrefix(prefix)) throw new TypeError('A governed Vault host scope is required for agreement proofs.')
  const vaultName = prefix + 'documents'
  const sectionId = 'agreement_proofs'
  function readRow(row: ProofRow | undefined): ProtectedDataAES | undefined {
    if (row && !row.content) throw new Error('Protected agreement proofs are missing.')
    return row?.content
  }
  return createAgreementProofRepository({
    async read(id) {
      return readRow(await vault.get<ProofRow>(vaultName, id, sectionId))
    },
    update(id, change) {
      const address = {sectionId, documentId: id}
      return vault.transactVaultDocuments<ProofRow, boolean>(vaultName, [address], async transaction => {
        const encrypted = await change(readRow(transaction.read(address)))
        if (!encrypted) return false
        transaction.write(address, {id, content: encrypted})
        return true
      })
    },
  }, prefix, vaultName + '/' + sectionId, keys)
}
