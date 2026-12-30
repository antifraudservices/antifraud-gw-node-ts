import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'
import {isScopedVaultPrefix} from './demo-persistence.js'
import {createProtectedDocumentIndexCodec, type ProtectedDocumentIndexKeys, type ProtectedDocumentIndexPolicy, type ProtectedIndexEntry} from './protected-document-index-codec.js'
import type {SectionalDocumentVault} from './sectional-document-vault.js'

type IndexRow = RecordBase & Readonly<{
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

  async function update<Result extends Entry | undefined>(source: Scope, entry: Entry,
    apply: (current: Entry | undefined) => Result): Promise<Result> {
    const scope = scopeIndex(source)
    const documentId = entryIndex(scope, policy.entryId(entry))
    const address = {sectionId, documentId}
    return vault.transactVaultDocuments<IndexRow, Result>(vaultName, [address], async transaction => {
      const existing = transaction.read(address)
      const current = existing && await open(existing.content, scope, documentId)
      const next = apply(current)
      if (next !== undefined && next !== current) {
        transaction.write(address, {id: documentId, content: await seal(next, scope, documentId),
          indexed: {attributes: [{name: scopeAttribute, value: scope}]}})
      }
      return next
    })
  }

  return {
    record(source: Scope, entry: Entry) {
      return update(source, entry, current => current ?? entry)
    },
    replaceIf(source: Scope, entry: Entry, matches: (current: Entry | undefined) => boolean) {
      return update(source, entry, current => matches(current) ? entry : undefined)
    },
    async get(source: Scope, artifactId: string) {
      const scope = scopeIndex(source)
      const documentId = entryIndex(scope, artifactId)
      const row = await vault.get<IndexRow>(vaultName, documentId, sectionId)
      return row && open(row.content, scope, documentId)
    },
    async list(source: Scope, after?: string) {
      if (after !== undefined && !/^[a-f0-9]{64}$/u.test(after)) throw policy.invalidCursor()
      const scope = scopeIndex(source)
      const rows = await vault.query<IndexRow>(vaultName, {sectionId, where: [{name: scopeAttribute, value: scope}]},
        {hydrate: false, page: {limit: policy.pageSize + 1, after}})
      const page = rows.slice(0, policy.pageSize)
      const entries = await Promise.all(page.map(row => open(row.content, scope, row.id)))
      return {entries, ...(rows.length > page.length ? {nextCursor: page.at(-1)?.id} : {})}
    },
  }
}
