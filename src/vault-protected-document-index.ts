import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'
import {isScopedVaultPrefix} from './demo-persistence.js'
import {createProtectedDocumentIndexCodec, type ProtectedDocumentIndexKeys, type ProtectedDocumentIndexPolicy, type ProtectedIndexEntry} from './protected-document-index-codec.js'
import type {SectionalDocumentVault, VaultDocumentTransaction} from './sectional-document-vault.js'

export type ProtectedIndexVaultRow = RecordBase & Readonly<{
  content: ProtectedIndexEntry
  indexed: Readonly<{attributes: ReadonlyArray<{name: string; value: string}>}>
}>

export type ProtectedIndexVault = SectionalDocumentVault & Readonly<{
  query<T extends RecordBase>(vaultName: string, selection: {sectionId: string; where: Array<{name: string; value: string}>},
    options: {hydrate: false; page: {limit: number; after?: string}}): Promise<T[]>
}>

/** Store durable protected metadata using the Vault's atomic row updates and scoped query. */
export function createVaultProtectedDocumentIndex<Scope, Entry extends object>(
  vault: ProtectedIndexVault, vaultScope: string, keys: ProtectedDocumentIndexKeys,
  policy: Omit<ProtectedDocumentIndexPolicy<Scope, Entry>, 'deleteAfter'>,
) {
  const prefix = vaultScope + '__'
  if (!isScopedVaultPrefix(prefix)) throw new TypeError('A governed Vault host scope is required for the protected document index.')
  const vaultName = prefix + 'documents'
  const sectionId = policy.collection
  const {scopeIndex, entryIndex, scopeAttribute, seal, open} = createProtectedDocumentIndexCodec(
    prefix, vaultName + '/' + sectionId, keys, policy,
  )

  function prepare(source: Scope, entryId: string) {
    const scope = scopeIndex(source)
    const documentId = entryIndex(scope, entryId)
    const address = {sectionId, documentId}
    return {
      address,
      async read(transaction: VaultDocumentTransaction<ProtectedIndexVaultRow>) {
        const row = transaction.read(address)
        return row && open(row.content, scope, documentId)
      },
      async write(transaction: VaultDocumentTransaction<ProtectedIndexVaultRow>, entry: Entry) {
        if (policy.entryId(entry) !== entryId) throw new Error('The protected index entry does not match the declared address.')
        transaction.write(address, {id: documentId, content: await seal(entry, scope, documentId),
          indexed: {attributes: [{name: scopeAttribute, value: scope}]}})
      },
    }
  }

  function update<Result extends Entry | undefined>(source: Scope, entry: Entry,
    apply: (current: Entry | undefined) => Result): Promise<Result> {
    const document = prepare(source, policy.entryId(entry))
    return vault.transactVaultDocuments<ProtectedIndexVaultRow, Result>(vaultName, [document.address], async transaction => {
      const current = await document.read(transaction)
      const next = apply(current)
      if (next !== undefined && next !== current) await document.write(transaction, next)
      return next
    })
  }

  return {
    prepare,
    record(source: Scope, entry: Entry) {
      return update(source, entry, current => current ?? entry)
    },
    replaceIf(source: Scope, entry: Entry, matches: (current: Entry | undefined) => boolean) {
      return update(source, entry, current => matches(current) ? entry : undefined)
    },
    async get(source: Scope, artifactId: string) {
      const scope = scopeIndex(source)
      const documentId = entryIndex(scope, artifactId)
      const row = await vault.get<ProtectedIndexVaultRow>(vaultName, documentId, sectionId)
      return row && open(row.content, scope, documentId)
    },
    async list(source: Scope, after?: string) {
      if (after !== undefined && !/^[a-f0-9]{64}$/u.test(after)) throw policy.invalidCursor()
      const scope = scopeIndex(source)
      const rows = await vault.query<ProtectedIndexVaultRow>(vaultName, {sectionId, where: [{name: scopeAttribute, value: scope}]},
        {hydrate: false, page: {limit: policy.pageSize + 1, after}})
      const page = rows.slice(0, policy.pageSize)
      const entries = await Promise.all(page.map(row => open(row.content, scope, row.id)))
      return {entries, ...(rows.length > page.length ? {nextCursor: page.at(-1)?.id} : {})}
    },
  }
}
