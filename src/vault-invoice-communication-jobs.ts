import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'
import {isScopedVaultPrefix} from './demo-persistence.js'
import {InvoiceCommunicationJobs, type InvoiceCommunicationJob, type InvoiceCommunicationJobPart,
  type InvoiceCommunicationJobTransaction} from './invoice-communication-jobs.js'
import type {SectionalDocumentVault} from './sectional-document-vault.js'

type RetainedRow = RecordBase & Readonly<{retentionGroup: string; retentionExpiresAtSeconds: number}>
type JobRow = RetainedRow & Readonly<{content: InvoiceCommunicationJob}>
type PartRow = RetainedRow & Readonly<{content: InvoiceCommunicationJobPart | null}>
export type InvoiceCommunicationJobVault = SectionalDocumentVault & Readonly<{
  purgeExpiredDocumentGroups?(vaultName: string, sectionId: string, atSeconds: number, groupLimit: number): Promise<number>
}>

const sectionId = 'invoice_communication_jobs'

function invoiceJobVaultName(vaultScope: string): string {
  const prefix = vaultScope + '__'
  if (!isScopedVaultPrefix(prefix)) throw new TypeError('A governed Vault host scope is required for invoice Communication jobs.')
  return prefix + 'documents'
}

export function createInvoiceCommunicationJobRetention(vault: InvoiceCommunicationJobVault, vaultScope: string) {
  const purge = vault.purgeExpiredDocumentGroups?.bind(vault)
  const vaultName = invoiceJobVaultName(vaultScope)
  return purge && ((atSeconds = Math.floor(Date.now() / 1000)) => purge(vaultName, sectionId, atSeconds, 32))
}

/** Store only encrypted request and reply material in the configured host's Vault. */
export function createVaultInvoiceCommunicationJobs(vault: SectionalDocumentVault, vaultScope: string): InvoiceCommunicationJobs {
  const vaultName = invoiceJobVaultName(vaultScope)
  return new InvoiceCommunicationJobs({
    async read(id) {return (await vault.get<JobRow>(vaultName, id, sectionId))?.content},
    transact<T>(id: string, partCount: number, apply: (transaction: InvoiceCommunicationJobTransaction) => Promise<T>) {
      const address = {sectionId, documentId: id}
      const parts = Array.from({length: partCount}, (_, part) => ({sectionId, documentId: id + '-part-' + part}))
      return vault.transactVaultDocuments<JobRow | PartRow, T>(vaultName, [address, ...parts], transaction => {
        const partChanges = new Map<number, InvoiceCommunicationJobPart | null>()
        return apply({
          job: (transaction.read(address) as JobRow | undefined)?.content,
          async readParts(count) {
            return parts.slice(0, count).map(part => (transaction.read(part) as PartRow | undefined)?.content ?? undefined)
          },
          createPart(part) {
            const target = parts[part.part]
            if (transaction.read(target)) throw new Error('An invoice Communication part already exists at this address.')
            partChanges.set(part.part, part)
          },
          clearParts(count) {
            for (let part = 0; part < count; part++) partChanges.set(part, null)
          },
          write(job) {
            const retention = {retentionGroup: id, retentionExpiresAtSeconds: job.expiresAt}
            for (const [part, content] of partChanges) {
              const target = parts[part]
              transaction.write(target, {id: target.documentId, content, ...retention})
            }
            transaction.write(address, {id, content: job, ...retention})
          },
        })
      })
    },
  })
}
