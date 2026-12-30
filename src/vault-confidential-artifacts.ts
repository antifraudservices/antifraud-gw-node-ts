import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'
import {ConfidentialArtifactStore, isScopedVaultPrefix, type ConfidentialArtifactWallet} from './demo-persistence.js'
import {GatewayDocumentObjectBackend} from './durable-demo-adapters.js'

type VaultDocumentAddress = Readonly<{sectionId: string; documentId: string}>
type VaultDocumentTransaction<T extends RecordBase> = Readonly<{
  read(address: VaultDocumentAddress): T | undefined
  write(address: VaultDocumentAddress, document: T): void
}>

/** The sectional read and declared transaction operations of the SOS Gateway Vault. */
type ConfidentialArtifactVault = Readonly<{
  get<T extends RecordBase>(vaultName: string, documentId: string, sectionId: string): Promise<T | undefined>
  transactVaultDocuments<T extends RecordBase, R>(vaultName: string, addresses: readonly VaultDocumentAddress[],
    apply: (transaction: VaultDocumentTransaction<T>) => Promise<R>): Promise<R>
}>

type ArtifactRow = RecordBase & Readonly<{content: object}>
type ArtifactDocument = Readonly<{collection: string; id: string; value: object}>

/** Keep wallet-sealed originals and their chunks in the Gateway's scoped Vault. */
export function createVaultConfidentialArtifactStore({vault, vaultScope, wallet}: Readonly<{
  vault: ConfidentialArtifactVault
  vaultScope: string
  wallet: ConfidentialArtifactWallet
}>) {
  const objectPrefix = vaultScope + '__'
  if (!isScopedVaultPrefix(objectPrefix)) throw new TypeError('A governed Vault host scope is required for confidential originals.')
  const vaultName = objectPrefix + 'originals'

  async function createBatch(documents: readonly ArtifactDocument[]): Promise<void> {
    const records = documents.map(({collection, id, value}) => ({
      address: {sectionId: collection, documentId: id},
      record: {id, content: value},
    }))
    await vault.transactVaultDocuments<ArtifactRow, void>(vaultName, records.map(item => item.address), async transaction => {
      for (const {address, record} of records) {
        if (transaction.read(address)) throw new Error('Object already exists.')
        transaction.write(address, record)
      }
    })
  }

  const objects = new GatewayDocumentObjectBackend({
    createBatch,
    create(collection, id, value) {
      return createBatch([{collection, id, value}])
    },
    async read(sectionId, id) {
      return (await vault.get<ArtifactRow>(vaultName, id, sectionId))?.content
    },
  })
  return new ConfidentialArtifactStore({objects, wallet, objectPrefix})
}
