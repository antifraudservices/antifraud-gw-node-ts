import type {DocumentSnapshot, Firestore} from '@google-cloud/firestore'
import type {ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import {createInvoiceProofRepository, type InvoiceProofRepository} from './invoice-proof-repository.js'
import type {ProtectedDocumentIndexKeys} from './protected-document-index-codec.js'

export type {InvoiceProofRepository} from './invoice-proof-repository.js'

export function createFirestoreInvoiceProofRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
): InvoiceProofRepository {
  const path = prefix + 'invoice_proofs'
  const documents = () => firestore.collection(path)
  function open(snapshot: DocumentSnapshot) {
    if (!snapshot.exists) return undefined
    const sealed = snapshot.data() as ProtectedDataAES | undefined
    if (!sealed) throw new Error('Protected invoice proof is missing.')
    return sealed
  }
  return createInvoiceProofRepository({
    async read(id) {return open(await documents().doc(id).get())},
    transact(_ids, apply) {
      const collection = documents()
      return firestore.runTransaction(transaction => apply({
        async read(id) {return open(await transaction.get(collection.doc(id)))},
        create(id, value) {transaction.create(collection.doc(id), value)},
      }))
    },
  }, prefix, path, keys)
}
