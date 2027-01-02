import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'
import {isScopedVaultPrefix} from './demo-persistence.js'
import {standingInvoiceRuleLimit} from './document-disclosure-manager.js'
import {createDocumentDisclosureRepository, type DisclosureIndex, type DisclosureProtectionKeys,
  type DisclosureTransaction, type DisclosureRevocations, type ProtectedDisclosure, type ProtectedDisclosureRow} from './document-disclosure-repository.js'
import type {ProtectedIndexVault} from './vault-protected-document-index.js'
import type {VaultDocumentTransaction} from './sectional-document-vault.js'

type DisclosureRow = RecordBase & Readonly<{
  content: ProtectedDisclosure
  indexed: {attributes: ReadonlyArray<{name: DisclosureIndex; value: string}>}
}>
type GuardRow = RecordBase & Readonly<{revision: number}>

export function createVaultDocumentDisclosureRepository(vault: ProtectedIndexVault, vaultScope: string, keys: DisclosureProtectionKeys,
  revocations?: DisclosureRevocations) {
  const prefix = vaultScope + '__'
  if (!isScopedVaultPrefix(prefix)) throw new TypeError('A governed Vault host scope is required for disclosures.')
  const vaultName = prefix + 'documents'
  const sectionId = 'document_disclosures'
  const guardSection = 'invoice_disclosure_rule_guards'
  const address = (documentId: string) => ({sectionId, documentId})
  const indexNames: readonly DisclosureIndex[] = ['installationIndex', 'invoiceIndex', 'standingIndex']

  function decode(row: DisclosureRow | undefined): ProtectedDisclosureRow | undefined {
    if (!row) return undefined
    const indexed = row.indexed.attributes
    if (indexed.length !== indexNames.filter(name => row.content[name] !== undefined).length
      || indexNames.some(name => row.content[name] !== indexed.find(attribute => attribute.name === name)?.value)) {
      throw new Error('Protected document disclosure indices are invalid.')
    }
    return {id: row.id, value: row.content}
  }

  function grantAccess(tx: VaultDocumentTransaction<DisclosureRow | GuardRow>): DisclosureTransaction {
    return {
      read(id) {return decode(tx.read(address(id)) as DisclosureRow | undefined)},
      write(id, value) {
        const attributes = indexNames.flatMap(name => value[name] === undefined ? [] : [{name, value: value[name]}])
        tx.write(address(id), {id, content: value, indexed: {attributes}})
      },
    }
  }

  async function page(index: DisclosureIndex, value: string, limit: number, after?: string) {
    const rows = await vault.query<DisclosureRow>(vaultName, {sectionId, where: [{name: index, value}]},
      {hydrate: false, page: {limit, after}})
    return rows.map(row => decode(row)!)
  }

  return createDocumentDisclosureRepository({
    path: vaultName + '/' + sectionId,
    async read(id) {return decode(await vault.get<DisclosureRow>(vaultName, id, sectionId))},
    async list(index, value, limit, after) {
      if (limit !== undefined) return page(index, value, limit, after)
      const records: ProtectedDisclosureRow[] = []
      let cursor = after
      for (;;) {
        const batch = await page(index, value, 100, cursor)
        records.push(...batch)
        if (batch.length < 100) return records
        cursor = batch.at(-1)?.id
      }
    },
    transact<T>(ids: readonly string[], apply: (tx: DisclosureTransaction) => Promise<T>) {
      return vault.transactVaultDocuments<DisclosureRow | GuardRow, T>(
        vaultName, ids.map(address), transaction => apply(grantAccess(transaction)))
    },
    async transactStanding(index, id, apply) {
      const guard = {sectionId: guardSection, documentId: index}
      for (let attempt = 0; attempt < 8; attempt++) {
        const marker = await vault.get<GuardRow>(vaultName, index, guardSection)
        const snapshot = await page('standingIndex', index, standingInvoiceRuleLimit + 1)
        const ids = [...new Set([id, ...snapshot.map(row => row.id)])]
        const result = await vault.transactVaultDocuments<DisclosureRow | GuardRow, boolean | 'retry'>(
          vaultName, [guard, ...ids.map(address)], async transaction => {
            const current = transaction.read(guard) as GuardRow | undefined
            // A concurrent insertion changes the guard. Retry with a complete declared set.
            if (current?.revision !== marker?.revision) return 'retry'
            const context = grantAccess(transaction)
            const rows = snapshot.flatMap(({id: candidate}) => {
              const row = context.read(candidate)
              return row?.value.standingIndex === index ? [row] : []
            })
            const created = await apply(context, rows)
            if (created) transaction.write(guard, {id: index, revision: (current?.revision ?? 0) + 1})
            return created
          })
        if (result !== 'retry') return result
      }
      throw new Error('Standing document disclosure capacity changed during reservation.')
    },
  }, keys, revocations)
}
