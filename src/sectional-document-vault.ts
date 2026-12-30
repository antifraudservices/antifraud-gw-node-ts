import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'

export type VaultDocumentAddress = Readonly<{sectionId: string; documentId: string}>
export type VaultDocumentTransaction<T extends RecordBase> = Readonly<{
  read(address: VaultDocumentAddress): T | undefined
  write(address: VaultDocumentAddress, document: T): void
}>

/** The sectional read and declared transaction operations of the SOS Gateway Vault. */
export type SectionalDocumentVault = Readonly<{
  get<T extends RecordBase>(vaultName: string, documentId: string, sectionId: string): Promise<T | undefined>
  transactVaultDocuments<T extends RecordBase, R>(vaultName: string, addresses: readonly VaultDocumentAddress[],
    apply: (transaction: VaultDocumentTransaction<T>) => Promise<R>): Promise<R>
}>
