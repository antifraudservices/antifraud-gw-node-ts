import {createHmac, createSecretKey, randomBytes} from 'node:crypto'
import type {DocumentSnapshot, Firestore} from '@google-cloud/firestore'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import type {AgreementProofRecord, AgreementProofRepository} from './agreement-proof-manager.js'

type AgreementProofKeys = Readonly<{encryptionKey: Uint8Array; indexKey: Uint8Array}>

export function createFirestoreAgreementProofRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: AgreementProofKeys,
): AgreementProofRepository {
  if (!/^[a-z][a-z0-9_-]{0,127}$/u.test(prefix)
    || keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Agreement proof storage requires a governed collection and separate protection keys.')
  }
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async length => randomBytes(length)})
  const collection = firestore.collection(prefix + 'agreement_proofs')

  function location(version: string) {
    assertSha3_384EvidenceContentId(version)
    const context = JSON.stringify(['antifraud.agreement-proof.v1', collection.path, version])
    const id = createHmac('sha256', indexKey).update(context).digest('hex')
    return {doc: collection.doc(id), context}
  }

  async function reveal(snapshot: DocumentSnapshot, context: string): Promise<AgreementProofRecord[]> {
    if (!snapshot.exists) return []
    const encrypted = snapshot.data() as ProtectedDataAES | undefined
    if (!encrypted) throw new Error('Protected agreement proofs are missing.')
    const records: unknown = JSON.parse(await aes.decrypt(encrypted, encryptionKey, context))
    if (!Array.isArray(records) || records.length > 16) throw new Error('Protected agreement proof state is invalid.')
    return records as AgreementProofRecord[]
  }

  return {
    async read(version) {
      const {doc, context} = location(version)
      return reveal(await doc.get(), context)
    },
    async append(version, expectedCount, proof) {
      if (!Number.isInteger(expectedCount) || expectedCount < 0 || expectedCount >= 16
        || typeof proof.proof !== 'string' || !proof.proof || proof.proof.length > 16384) {
        throw new TypeError('Invalid agreement proof append.')
      }
      const record = structuredClone(proof)
      const {doc, context} = location(version)
      return firestore.runTransaction(async transaction => {
        const records = await reveal(await transaction.get(doc), context)
        if (records.length !== expectedCount) return false
        const protectedData = await aes.encrypt(JSON.stringify([...records, record]), encryptionKey, context)
        transaction.set(doc, protectedData)
        return true
      })
    },
  }
}
