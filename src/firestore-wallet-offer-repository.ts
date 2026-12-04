import type {Firestore} from '@google-cloud/firestore'

const collectionPattern = /^wallet-offers-[a-f0-9]{64}$/u
const referencePattern = /^(?:offer|nonce|external-grant)_[A-Za-z0-9_-]{43}$/u
const lastFirestoreMillisecond = 253402300799999
type Row = {id: string}

interface WalletRecords {
  get<T extends Row>(collection: string, id: string): Promise<T | undefined>
  put<T extends Row>(collection: string, records: T[]): Promise<boolean>
}

/** The shared issuer owns the grant state machine. This repository supplies its Firestore transaction. */
export function createFirestoreWalletOfferRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  collectionPrefix: string,
) {
  if (!/^[a-z][a-z0-9_]{0,127}$/u.test(collectionPrefix)) {
    throw new TypeError('Wallet offer storage requires a server-owned collection prefix.')
  }

  function document(collection: string, id: string) {
    if (!collectionPattern.test(collection) || !referencePattern.test(id)) {
      throw new TypeError('Invalid wallet offer storage reference.')
    }
    return firestore.collection(collectionPrefix + collection).doc(id)
  }

  return {
    runTransaction<T>(operation: (records: WalletRecords) => Promise<T>) {
      return firestore.runTransaction(transaction => operation({
        async get<R extends Row>(collection: string, id: string) {
          const snapshot = await transaction.get(document(collection, id))
          if (!snapshot.exists) return undefined
          const record = snapshot.get('record') as R | undefined
          if (!record || record.id !== id) throw new Error('Stored wallet offer reference is invalid.')
          return record
        },
        async put<R extends Row>(collection: string, records: R[]) {
          for (const record of records) {
            const {expiresAt} = record as R & {expiresAt?: unknown}
            if (typeof expiresAt !== 'number' || !Number.isSafeInteger(expiresAt)
              || expiresAt <= 0 || expiresAt > lastFirestoreMillisecond) {
              throw new TypeError('Invalid wallet offer expiry.')
            }
            transaction.set(document(collection, record.id), {record, deleteAfter: new Date(expiresAt)})
          }
          return true
        },
      }))
    },
  }
}
