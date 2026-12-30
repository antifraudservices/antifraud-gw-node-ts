import {FieldPath, type DocumentSnapshot, type Firestore, type Transaction} from '@google-cloud/firestore'
import {createProtectedDocumentIndexCodec, type ProtectedDocumentIndexKeys,
  type ProtectedDocumentIndexPolicy, type ProtectedIndexEntry} from './protected-document-index-codec.js'

export type {ProtectedDocumentIndexKeys} from './protected-document-index-codec.js'

export function createFirestoreProtectedDocumentIndex<Scope, Entry>(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  collectionPrefix: string,
  keys: ProtectedDocumentIndexKeys,
  policy: ProtectedDocumentIndexPolicy<Scope, Entry>,
) {
  const path = collectionPrefix + policy.collection
  const codec = createProtectedDocumentIndexCodec(collectionPrefix, path, keys, policy)
  const {scopeIndex, entryIndex, seal} = codec
  const collection = firestore.collection(path)

  async function open(snapshot: DocumentSnapshot, scope: string): Promise<Entry | undefined> {
    if (!snapshot.exists) return undefined
    const sealed = snapshot.data() as ProtectedIndexEntry | undefined
    if (!sealed) throw new Error('Protected document metadata is missing.')
    return codec.open(sealed, scope, snapshot.id)
  }

  return {
    async record(source: Scope, entry: Entry) {
      const scope = scopeIndex(source)
      const doc = collection.doc(entryIndex(scope, policy.entryId(entry)))
      return firestore.runTransaction(async transaction => {
        const existing = await open(await transaction.get(doc), scope)
        if (existing) return existing
        transaction.create(doc, await seal(entry, scope, doc.id))
        return entry
      })
    },
    async replaceIf(source: Scope, entry: Entry, matches: (current: Entry | undefined) => boolean) {
      const scope = scopeIndex(source)
      const doc = collection.doc(entryIndex(scope, policy.entryId(entry)))
      return firestore.runTransaction(async transaction => {
        const current = await open(await transaction.get(doc), scope)
        if (!matches(current)) return undefined
        transaction.set(doc, await seal(entry, scope, doc.id))
        return entry
      })
    },
    async get(source: Scope, artifactId: string, transaction?: Pick<Transaction, 'get'>) {
      const scope = scopeIndex(source)
      const doc = collection.doc(entryIndex(scope, artifactId))
      return open(await (transaction ? transaction.get(doc) : doc.get()), scope)
    },
    async setInTransaction(transaction: Pick<Transaction, 'set'>, source: Scope, entry: Entry) {
      const scope = scopeIndex(source)
      const doc = collection.doc(entryIndex(scope, policy.entryId(entry)))
      transaction.set(doc, await seal(entry, scope, doc.id))
    },
    async list(source: Scope, after?: string) {
      if (after !== undefined && !/^[0-9a-f]{64}$/u.test(after)) throw policy.invalidCursor()
      const scope = scopeIndex(source)
      const query = collection.where('scopeIndex', '==', scope).orderBy(FieldPath.documentId()).limit(policy.pageSize + 1)
      const snapshot = await (after ? query.startAfter(after) : query).get()
      const page = snapshot.docs.slice(0, policy.pageSize)
      const entries = await Promise.all(page.map(async row => {
        const entry = await open(row, scope)
        if (!entry) throw new Error('Protected document metadata is missing.')
        return entry
      }))
      const nextCursor = snapshot.docs.length > page.length ? page.at(-1)?.id : undefined
      return {entries, ...(nextCursor ? {nextCursor} : {})}
    },
  }
}
