import {createHmac, createSecretKey, randomBytes} from 'node:crypto'
import {FieldPath, type DocumentSnapshot, type Firestore, type Transaction} from '@google-cloud/firestore'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'

export type ProtectedDocumentIndexKeys = Readonly<{encryptionKey: Uint8Array; indexKey: Uint8Array}>
type ProtectedIndexEntry = ProtectedDataAES & Readonly<{scopeIndex: string}>

export function createFirestoreProtectedDocumentIndex<Scope, Entry>(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  collectionPrefix: string,
  keys: ProtectedDocumentIndexKeys,
  policy: Readonly<{
    collection: string
    domain: string
    scope(source: Scope): string[]
    entryId(entry: Entry): string
    pageSize: number
    invalidCursor(): Error
    deleteAfter?(entry: Entry): Date
  }>,
) {
  if (!/^[a-z][a-z0-9_-]{0,127}$/u.test(collectionPrefix)
    || keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Document index requires a governed collection and separate protection keys.')
  }
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async length => randomBytes(length)})
  const collection = firestore.collection(collectionPrefix + policy.collection)

  function scopeIndex(source: Scope): string {
    return mac('scope', ...policy.scope(source))
  }

  function entryIndex(scope: string, artifactId: string): string {
    return mac('entry', scope, artifactId)
  }

  function mac(...parts: string[]): string {
    return createHmac('sha256', indexKey).update(JSON.stringify([policy.domain, collection.path, ...parts])).digest('hex')
  }

  function context(scope: string, id: string): string {
    return JSON.stringify([policy.domain, collection.path, scope, id])
  }

  async function open(snapshot: DocumentSnapshot, scope: string): Promise<Entry | undefined> {
    if (!snapshot.exists) return undefined
    const sealed = snapshot.data() as ProtectedIndexEntry | undefined
    if (!sealed || sealed.scopeIndex !== scope) throw new Error('Protected document metadata has an invalid scope.')
    const entry = JSON.parse(await aes.decrypt(sealed, encryptionKey, context(scope, snapshot.id))) as Entry
    if (entryIndex(scope, policy.entryId(entry)) !== snapshot.id) throw new Error('Protected document metadata has an invalid reference.')
    return entry
  }

  async function seal(entry: Entry, scope: string, id: string) {
    const payload = await aes.encrypt(JSON.stringify(entry), encryptionKey, context(scope, id))
    const deleteAfter = policy.deleteAfter?.(entry)
    return {...payload, scopeIndex: scope, ...(deleteAfter ? {deleteAfter} : {})}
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
