import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'
import {isScopedVaultPrefix} from './demo-persistence.js'
import type {DisclosureRevocations} from './document-disclosure-repository.js'
import type {SectionalDocumentVault} from './sectional-document-vault.js'

type RevokedDisclosure = RecordBase & Readonly<{revoked: true}>

/** Store monotonic withdrawal state in the authority Vault, outside the document backup. */
export function createVaultDisclosureRevocations(vault: SectionalDocumentVault, vaultScope: string): DisclosureRevocations {
  const prefix = vaultScope + '__'
  if (!isScopedVaultPrefix(prefix)) throw new TypeError('Disclosure revocations require a governed host scope.')
  const vaultName = prefix + 'documents'

  function address(documentId: string) {
    if (!/^[a-f0-9]{64}$/u.test(documentId)) throw new TypeError('A protected disclosure address is required.')
    return {sectionId: 'document_disclosure_revocations', documentId}
  }

  return {
    async record(id) {
      const target = address(id)
      await vault.transactVaultDocuments<RevokedDisclosure, void>(vaultName, [target], async transaction => {
        const current = transaction.read(target)
        if (current?.revoked !== true) transaction.write(target, {id, revoked: true})
      })
    },
    async read(ids) {
      const unique = [...new Set(ids)]
      const withdrawn = new Set<string>()
      for (let offset = 0; offset < unique.length; offset += 100) {
        const batch = unique.slice(offset, offset + 100).map(address)
        const records = await vault.transactVaultDocuments<RevokedDisclosure, string[]>(vaultName, batch, async transaction =>
          batch.flatMap(target => {
            const record = transaction.read(target)
            if (!record) return []
            if (record.revoked !== true) throw new Error('Invalid protected disclosure revocation.')
            return [target.documentId]
          }))
        for (const id of records) withdrawn.add(id)
      }
      return withdrawn
    },
  }
}
