import {createHmac, createSecretKey, randomBytes} from 'node:crypto'
import type {DocumentSnapshot, Firestore} from '@google-cloud/firestore'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import {
  sameLinkedDocumentBinding, type LinkedDocumentBinding, type LinkedDocumentRepository, type LinkedDocumentBindingScope,
} from './linked-document-manager.js'

type LinkedDocumentProtectionKeys = Readonly<{encryptionKey: Uint8Array; indexKey: Uint8Array}>

/** Stores immutable bindings under a private, tenant-scoped exact lookup. */
export function createFirestoreLinkedDocumentRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  collectionPrefix: string,
  keys: LinkedDocumentProtectionKeys,
): LinkedDocumentRepository {
  if (!/^[a-z][a-z0-9_-]{0,127}$/u.test(collectionPrefix)) {
    throw new TypeError('Linked document storage requires a server-owned collection prefix.')
  }
  if (keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Linked document storage requires separate 32-byte protection keys.')
  }
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async length => randomBytes(length)})
  const collection = firestore.collection(`${collectionPrefix}linked_document_bindings`)

  function location(source: LinkedDocumentBindingScope, artifactId: string) {
    const scope = source.section === undefined
      ? ['antifraud.linked-document.v1', collection.path, source.tenantId, source.organizationReference]
      : ['antifraud.section-linked-document.v1', collection.path, source.tenantId, source.organizationReference, source.section]
    const context = JSON.stringify([...scope, artifactId])
    const id = createHmac('sha256', indexKey).update(context).digest('hex')
    return {doc: collection.doc(id), context}
  }

  async function read(snapshot: DocumentSnapshot, context: string, artifactId: string) {
    if (!snapshot.exists) return undefined
    const encrypted = snapshot.data() as ProtectedDataAES | undefined
    if (!encrypted) throw new Error('Protected linked document data is missing.')
    const binding = JSON.parse(await aes.decrypt(encrypted, encryptionKey, context)) as LinkedDocumentBinding
    if (binding.artifactId !== artifactId) throw new Error('Protected linked document scope is invalid.')
    return binding
  }

  return {
    async get(source, artifactId) {
      const {doc, context} = location(source, artifactId)
      return read(await doc.get(), context, artifactId)
    },
    async bind(source, binding) {
      const {doc, context} = location(source, binding.artifactId)
      return firestore.runTransaction(async transaction => {
        const existing = await read(await transaction.get(doc), context, binding.artifactId)
        if (existing) return sameLinkedDocumentBinding(existing, binding)
        const sealed = await aes.encrypt(JSON.stringify(binding), encryptionKey, context)
        transaction.create(doc, sealed)
        return true
      })
    },
  }
}
