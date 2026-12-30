import {createHmac, createSecretKey, randomBytes} from 'node:crypto'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'

export type ProtectedDocumentIndexKeys = Readonly<{encryptionKey: Uint8Array; indexKey: Uint8Array}>
export type ProtectedIndexEntry = ProtectedDataAES & Readonly<{scopeIndex: string}>
export type ProtectedDocumentIndexPolicy<Scope, Entry> = Readonly<{
  collection: string
  domain: string
  scope(source: Scope): string[]
  entryId(entry: Entry): string
  pageSize: number
  invalidCursor(): Error
  deleteAfter?(entry: Entry): Date
}>

/** Bind protected index metadata to one storage route, scope and exact record. */
export function createProtectedDocumentIndexCodec<Scope, Entry>(
  collectionPrefix: string, path: string, keys: ProtectedDocumentIndexKeys, policy: ProtectedDocumentIndexPolicy<Scope, Entry>,
) {
  if (!/^[a-z][a-z0-9_-]{0,127}$/u.test(collectionPrefix)
    || keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Document index requires a governed collection and separate protection keys.')
  }
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async length => randomBytes(length)})

  function scopeIndex(source: Scope): string {
    return mac('scope', ...policy.scope(source))
  }

  function entryIndex(scope: string, artifactId: string): string {
    return mac('entry', scope, artifactId)
  }

  function mac(...parts: string[]): string {
    return createHmac('sha256', indexKey).update(JSON.stringify([policy.domain, path, ...parts])).digest('hex')
  }

  function context(scope: string, id: string): string {
    return JSON.stringify([policy.domain, path, scope, id])
  }

  async function open(sealed: ProtectedIndexEntry, scope: string, id: string): Promise<Entry> {
    if (sealed.scopeIndex !== scope) throw new Error('Protected document metadata has an invalid scope.')
    const entry = JSON.parse(await aes.decrypt(sealed, encryptionKey, context(scope, id))) as Entry
    if (entryIndex(scope, policy.entryId(entry)) !== id) throw new Error('Protected document metadata has an invalid reference.')
    return entry
  }

  async function seal(entry: Entry, scope: string, id: string) {
    const payload = await aes.encrypt(JSON.stringify(entry), encryptionKey, context(scope, id))
    const deleteAfter = policy.deleteAfter?.(entry)
    return {...payload, scopeIndex: scope, ...(deleteAfter ? {deleteAfter} : {})}
  }

  return {scopeIndex, entryIndex, scopeAttribute: mac('attribute', 'scopeIndex'), seal, open}
}
