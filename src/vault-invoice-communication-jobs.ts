import type {RecordBase} from 'antifraud-data-utils-ts/vault-repository'
import {isScopedVaultPrefix} from './demo-persistence.js'
import {InvoiceCommunicationJobs, type InvoiceCommunicationJob, type InvoiceCommunicationJobPart,
  type InvoiceCommunicationJobTransaction} from './invoice-communication-jobs.js'
import type {SectionalDocumentVault} from './sectional-document-vault.js'

type JobRow = RecordBase & Readonly<{content: InvoiceCommunicationJob}>
type PartRow = RecordBase & Readonly<{content: InvoiceCommunicationJobPart | null}>

/** Store only encrypted request and reply material in the configured host's Vault. */
export function createVaultInvoiceCommunicationJobs(vault: SectionalDocumentVault, vaultScope: string): InvoiceCommunicationJobs {
  const prefix = vaultScope + '__'
  if (!isScopedVaultPrefix(prefix)) throw new TypeError('A governed Vault host scope is required for invoice Communication jobs.')
  const vaultName = prefix + 'documents'
  const sectionId = 'invoice_communication_jobs'
  return new InvoiceCommunicationJobs({
    async read(id) {return (await vault.get<JobRow>(vaultName, id, sectionId))?.content},
    transact<T>(id: string, partCount: number, apply: (transaction: InvoiceCommunicationJobTransaction) => Promise<T>) {
      const address = {sectionId, documentId: id}
      const parts = Array.from({length: partCount}, (_, part) => ({sectionId, documentId: id + '-part-' + part}))
      return vault.transactVaultDocuments<JobRow | PartRow, T>(vaultName, [address, ...parts], transaction => apply({
        job: (transaction.read(address) as JobRow | undefined)?.content,
        async readParts(count) {
          return parts.slice(0, count).map(part => (transaction.read(part) as PartRow | undefined)?.content ?? undefined)
        },
        createPart(part) {
          const target = parts[part.part]
          if (transaction.read(target)) throw new Error('An invoice Communication part already exists at this address.')
          transaction.write(target, {id: target.documentId, content: part})
        },
        clearParts(count) {
          for (const part of parts.slice(0, count)) transaction.write(part, {id: part.documentId, content: null})
        },
        write(job) {transaction.write(address, {id, content: job})},
      }))
    },
  })
}
