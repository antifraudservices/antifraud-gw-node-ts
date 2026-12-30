import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'
import {isScopedVaultPrefix} from './demo-persistence.js'
import {invoiceIndexStoragePolicy as policy} from './invoice-index-storage-policy.js'
import type {InvoiceDocumentIndexRepository} from './invoice-document-index.js'
import {createProtectedDocumentIndexCodec, type ProtectedDocumentIndexKeys, type ProtectedIndexEntry} from './protected-document-index-codec.js'
import type {SectionalDocumentVault} from './sectional-document-vault.js'

type InvoiceIndexRow = RecordBase & Readonly<{
  content: ProtectedIndexEntry
  indexed: Readonly<{attributes: ReadonlyArray<{name: string; value: string}>}>
}>

type InvoiceIndexVault = SectionalDocumentVault & Readonly<{
  query<T extends RecordBase>(vaultName: string, selection: {sectionId: string; where: Array<{name: string; value: string}>},
    options: {hydrate: false; page: {limit: number; after?: string}}): Promise<T[]>
}>

/** Use the Vault's protected attribute lookup and bounded document cursor for the invoice index. */
export function createVaultInvoiceDocumentIndexRepository(vault: InvoiceIndexVault, vaultScope: string,
  keys: ProtectedDocumentIndexKeys): InvoiceDocumentIndexRepository {
  const prefix = vaultScope + '__'
  if (!isScopedVaultPrefix(prefix)) throw new TypeError('A governed Vault host scope is required for the invoice index.')
  const vaultName = prefix + 'documents'
  const sectionId = policy.collection
  const {scopeIndex, entryIndex, scopeAttribute, seal, open} = createProtectedDocumentIndexCodec(
    prefix, vaultName + '/' + sectionId, keys, policy,
  )

  return {
    async record(source, entry) {
      const scope = scopeIndex(source)
      const documentId = entryIndex(scope, entry.artifactId)
      const address = {sectionId, documentId}
      return vault.transactVaultDocuments<InvoiceIndexRow, typeof entry>(vaultName, [address], async transaction => {
        const existing = transaction.read(address)
        if (existing) return open(existing.content, scope, documentId)
        transaction.write(address, {id: documentId, content: await seal(entry, scope, documentId),
          indexed: {attributes: [{name: scopeAttribute, value: scope}]}})
        return entry
      })
    },
    async get(source, artifactId) {
      const scope = scopeIndex(source)
      const documentId = entryIndex(scope, artifactId)
      const row = await vault.get<InvoiceIndexRow>(vaultName, documentId, sectionId)
      return row && open(row.content, scope, documentId)
    },
    async list(source, after) {
      if (after !== undefined && !/^[a-f0-9]{64}$/u.test(after)) throw policy.invalidCursor()
      const scope = scopeIndex(source)
      const rows = await vault.query<InvoiceIndexRow>(vaultName, {sectionId, where: [{name: scopeAttribute, value: scope}]},
        {hydrate: false, page: {limit: policy.pageSize + 1, after}})
      const page = rows.slice(0, policy.pageSize)
      const entries = await Promise.all(page.map(row => open(row.content, scope, row.id)))
      return {entries, ...(rows.length > page.length ? {nextCursor: page.at(-1)?.id} : {})}
    },
  }
}
