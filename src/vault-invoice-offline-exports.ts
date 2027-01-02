import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'
import {isScopedVaultPrefix} from './demo-persistence.js'
import type {OfflineExportDocumentStore} from './invoice-offline-exports.js'
import type {InvoiceCommunicationJobVault} from './vault-invoice-communication-jobs.js'

type ExportRow = RecordBase & Readonly<{
  content: object
  retentionGroup: string
  retentionExpiresAtSeconds: number
}>

const sections = ['invoice_offline_exports', 'invoice_offline_export_parts',
  'education_booklet_offline_exports', 'education_booklet_offline_export_parts',
  'agreement_offline_exports', 'agreement_offline_export_parts',
  'employment_offline_exports', 'employment_offline_export_parts'] as const

/** Persist already sealed temporary exports through the shared, host-scoped Vault. */
export function createVaultOfflineExportDocuments(vault: InvoiceCommunicationJobVault, vaultScope: string):
  OfflineExportDocumentStore & Readonly<{purgeExpired?: (atSeconds?: number) => Promise<number>}> {
  const collectionPrefix = vaultScope + '__'
  if (!isScopedVaultPrefix(collectionPrefix)) throw new TypeError('A governed Vault host scope is required for offline exports.')
  const vaultName = collectionPrefix + 'documents'
  const purge = vault.purgeExpiredDocumentGroups?.bind(vault)

  function address(section: string, id: string) {
    if (!sections.some(candidate => section === candidate) || !/^[a-f0-9]{64}$/u.test(id)) {
      throw new TypeError('An offline export section and protected document ID are required.')
    }
    return {sectionId: section, documentId: id}
  }

  function retained(id: string, value: object): ExportRow {
    const {deleteAfter, ...content} = value as {deleteAfter?: unknown}
    if (!(deleteAfter instanceof Date) || !Number.isSafeInteger(deleteAfter.getTime()) || deleteAfter.getTime() <= 0) {
      throw new TypeError('A valid expiration is required for protected offline exports.')
    }
    return {id, content, retentionGroup: id, retentionExpiresAtSeconds: Math.floor(deleteAfter.getTime() / 1000)}
  }

  function restore(row: ExportRow | undefined) {
    if (row) return {...row.content, deleteAfter: new Date(row.retentionExpiresAtSeconds * 1000)}
  }

  return {
    collectionPrefix,
    async read(section, id) {
      const {sectionId} = address(section, id)
      return restore(await vault.get<ExportRow>(vaultName, id, sectionId))
    },
    async createBatch(documents) {
      const batch = documents.map(({collection, id, value}) => ({target: address(collection, id), row: retained(id, value)}))
      await vault.transactVaultDocuments<ExportRow, void>(vaultName, batch.map(({target}) => target), async tx => {
        for (const {target, row} of batch) {
          if (tx.read(target)) throw new Error('An offline export part already exists.')
          tx.write(target, row)
        }
      })
    },
    update<T extends object>(section: string, id: string, apply: (current: Readonly<T> | undefined) => T) {
      const target = address(section, id)
      return vault.transactVaultDocuments<ExportRow, T>(vaultName, [target], async tx => {
        const current = restore(tx.read(target)) as T | undefined
        const next = apply(current)
        if (next !== current) tx.write(target, retained(id, next))
        return next
      })
    },
    ...(purge && {async purgeExpired(atSeconds = Math.floor(Date.now() / 1000)) {
      let deleted = 0
      for (const section of sections) deleted += await purge(vaultName, section, atSeconds, 100)
      return deleted
    }}),
  }
}
