import type {DocumentSnapshot, Firestore} from '@google-cloud/firestore'
import type {ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import type {AgreementProofRepository} from './agreement-proof-manager.js'
import {createAgreementProofRepository} from './agreement-proof-repository.js'
import type {ProtectedDocumentIndexKeys} from './protected-document-index-codec.js'

export function createFirestoreAgreementProofRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>, prefix: string, keys: ProtectedDocumentIndexKeys,
): AgreementProofRepository {
  const path = prefix + 'agreement_proofs'
  const document = (id: string) => firestore.collection(path).doc(id)

  function readRow(snapshot: DocumentSnapshot): ProtectedDataAES | undefined {
    if (!snapshot.exists) return
    const encrypted = snapshot.data()
    if (!encrypted) throw new Error('Protected agreement proofs are missing.')
    return encrypted as ProtectedDataAES
  }

  return createAgreementProofRepository({
    async read(id) {
      return readRow(await document(id).get())
    },
    update(id, change) {
      const doc = document(id)
      return firestore.runTransaction(async transaction => {
        const encrypted = await change(readRow(await transaction.get(doc)))
        if (!encrypted) return false
        transaction.set(doc, encrypted)
        return true
      })
    },
  }, prefix, path, keys)
}
