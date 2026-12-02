import {createHash} from 'node:crypto'
import type {Firestore} from '@google-cloud/firestore'
import type {PresentationReplayStore} from './credential-presentation-verification.js'

const lastFirestoreSecond = 253402300799

/** Uses a Firestore transaction so each request key is consumed across serving replicas. */
export class FirestorePresentationReplayStore implements PresentationReplayStore {
  readonly kind = 'durable' as const
  readonly #collectionName: string

  constructor(private readonly firestore: Pick<Firestore, 'collection' | 'runTransaction'>, collectionPrefix: string) {
    if (!/^[a-z][a-z0-9_]{0,127}$/u.test(collectionPrefix)) {
      throw new Error('Replay storage requires a server-owned collection prefix.')
    }
    this.#collectionName = collectionPrefix + 'presentation_replay'
  }

  async consume(key: string, expiresAt: number, now: number): Promise<boolean> {
    if (typeof key !== 'string' || key.length === 0 || !Number.isSafeInteger(now) || now < 0
      || !Number.isSafeInteger(expiresAt) || expiresAt <= now || expiresAt > lastFirestoreSecond) return false
    const id = createHash('sha256').update(key).digest('hex')
    const reference = this.firestore.collection(this.#collectionName).doc(id)
    return this.firestore.runTransaction(async transaction => {
      const current = await transaction.get(reference)
      if (current.exists) {
        const deadline: unknown = current.get('expiresAt')
        if (typeof deadline !== 'number' || !Number.isSafeInteger(deadline) || deadline < 0 || deadline > lastFirestoreSecond) {
          throw new Error('Durable replay reservation is invalid.')
        }
        if (deadline > now) return false
      }
      transaction.set(reference, {expiresAt, deleteAfter: new Date(expiresAt * 1000)})
      return true
    })
  }
}
