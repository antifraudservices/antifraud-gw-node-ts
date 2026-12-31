import type {Firestore} from '@google-cloud/firestore'
import {InvoiceCommunicationJobs, type InvoiceCommunicationJob, type InvoiceCommunicationJobPart,
  type InvoiceCommunicationJobStorage} from './invoice-communication-jobs.js'

export {isEncryptedInvoiceCommunicationEnvelope, maximumInvoiceCommunicationEnvelopeBytes,
  maximumSectionUploadCommunicationEnvelopeBytes, maximumManualInvoiceUploadEnvelopeBytes,
  type InvoiceCommunicationJobScope} from './invoice-communication-jobs.js'

/** Preserve the direct Firestore storage profile for historical test and migration tooling. */
export class FirestoreInvoiceCommunicationJobs extends InvoiceCommunicationJobs {
  constructor(firestore: Pick<Firestore, 'collection' | 'runTransaction'>, collectionPrefix: string) {
    super(firestoreStorage(firestore, collectionPrefix))
  }
}

function firestoreStorage(firestore: Pick<Firestore, 'collection' | 'runTransaction'>, collectionPrefix: string): InvoiceCommunicationJobStorage {
  if (typeof collectionPrefix !== 'string' || !/^[a-z][a-z0-9_-]{0,127}$/u.test(collectionPrefix)) {
    throw new TypeError('Invoice Communication jobs require a server-owned collection prefix.')
  }
  const collection = firestore.collection(collectionPrefix + 'invoice_communication_jobs')
  return {
    async read(id) {return (await collection.doc(id).get()).data() as InvoiceCommunicationJob | undefined},
    transact(id, _partCount, apply) {
      const reference = collection.doc(id)
      const partReference = (part: number) => collection.doc(id + '-part-' + part)
      return firestore.runTransaction(async transaction => {
        const job = (await transaction.get(reference)).data() as InvoiceCommunicationJob | undefined
        const pending: InvoiceCommunicationJobPart[] = []
        return apply({
          job,
          async readParts(count) {
            const rows = await transaction.getAll(...Array.from({length: count}, (_, part) => partReference(part)))
            return rows.map(row => row.data() as InvoiceCommunicationJobPart | undefined)
          },
          createPart(part) {pending.push(part)},
          clearParts(count) {
            for (let part = 0; part < count; part++) transaction.delete(partReference(part))
          },
          write(value) {
            const deleteAfter = new Date(value.expiresAt * 1000)
            for (const part of pending) transaction.create(partReference(part.part), {...part, deleteAfter})
            transaction.set(reference, {...value, deleteAfter})
          },
        })
      })
    },
  }
}
