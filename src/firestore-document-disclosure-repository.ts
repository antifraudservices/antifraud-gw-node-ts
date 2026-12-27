import {createHmac, createSecretKey, randomBytes} from 'node:crypto'
import {FieldPath, type DocumentSnapshot, type Firestore} from '@google-cloud/firestore'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import {DocumentDisclosureError, invoiceDisclosurePageSize, type DocumentDisclosureRecord, type DocumentDisclosureRepository} from './document-disclosure-manager.js'

type DisclosureProtectionKeys = Readonly<{encryptionKey: Uint8Array; indexKey: Uint8Array}>
type ProtectedDisclosure = ProtectedDataAES & Readonly<{installationIndex?: string; invoiceIndex?: string}>

/** Holds confidential grants in a server-owned collection with separate encryption and blind-index keys. */
export function createFirestoreDocumentDisclosureRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  collectionPrefix: string,
  keys: DisclosureProtectionKeys,
): DocumentDisclosureRepository {
  if (!/^[a-z][a-z0-9_]{0,127}$/u.test(collectionPrefix)) {
    throw new TypeError('Document disclosure storage requires a server-owned collection prefix.')
  }
  if (keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Document disclosure storage requires separate 32-byte protection keys.')
  }
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async length => randomBytes(length)})
  const records = firestore.collection(`${collectionPrefix}document_disclosures`)

  function blindIndex(purpose: 'grant' | 'installation' | 'invoice', ...references: string[]): string {
    const input = JSON.stringify(['antifraud.document-disclosure.v1', records.path, purpose, ...references])
    return createHmac('sha256', indexKey).update(input).digest('hex')
  }

  function encryptionContext(documentId: string): string {
    return JSON.stringify(['antifraud.document-disclosure.v1', records.path, documentId])
  }

  function installationIndex(record: DocumentDisclosureRecord): string | undefined {
    return record.revoked ? undefined : blindIndex('installation', record.recipient.tenantId, record.recipient.installationReference)
  }

  function invoiceIndex(source: DocumentDisclosureRecord['source'], artifactId: string): string {
    return blindIndex('invoice', source.tenantId, source.organizationReference, artifactId)
  }

  function indexedInvoice(record: DocumentDisclosureRecord): string | undefined {
    return record.indexedInvoice && !record.revoked ? invoiceIndex(record.source, record.entry.artifactId) : undefined
  }

  async function seal(record: DocumentDisclosureRecord, documentId: string): Promise<ProtectedDisclosure> {
    const payload = await aes.encrypt(JSON.stringify(record), encryptionKey, encryptionContext(documentId))
    const index = installationIndex(record)
    const invoice = indexedInvoice(record)
    return {...payload, ...(index ? {installationIndex: index} : {}), ...(invoice ? {invoiceIndex: invoice} : {})}
  }

  async function open(snapshot: DocumentSnapshot): Promise<DocumentDisclosureRecord | undefined> {
    if (!snapshot.exists) return undefined
    const payload = snapshot.data() as ProtectedDisclosure | undefined
    if (!payload) throw new Error('Protected document disclosure data is missing.')
    const record = JSON.parse(await aes.decrypt(payload, encryptionKey, encryptionContext(snapshot.id))) as DocumentDisclosureRecord
    if (snapshot.id !== blindIndex('grant', record.entry.id) || payload.installationIndex !== installationIndex(record)
      || payload.invoiceIndex !== indexedInvoice(record)) {
      throw new Error('Protected document disclosure scope is invalid.')
    }
    return record
  }

  return {
    async create(record) {
      const document = records.doc(blindIndex('grant', record.entry.id))
      await document.create(await seal(record, document.id))
    },
    async get(id) {
      return open(await records.doc(blindIndex('grant', id)).get())
    },
    async listForInstallation(tenantId, installationReference) {
      const index = blindIndex('installation', tenantId, installationReference)
      const matches = await records.where('installationIndex', '==', index).get()
      const disclosures = []
      for (const snapshot of matches.docs) {
        const record = await open(snapshot)
        if (!record || record.revoked || record.recipient.tenantId !== tenantId
          || record.recipient.installationReference !== installationReference) {
          throw new Error('Document disclosure does not match the authorized installation index.')
        }
        disclosures.push(record)
      }
      return disclosures
    },
    async listForInvoice(source, artifactId, after) {
      if (after !== undefined && !/^[0-9a-f]{64}$/u.test(after)) throw new DocumentDisclosureError('invalid')
      const index = invoiceIndex(source, artifactId)
      const query = records.where('invoiceIndex', '==', index).orderBy(FieldPath.documentId()).limit(invoiceDisclosurePageSize + 1)
      const snapshots = await (after ? query.startAfter(after) : query).get()
      const page = snapshots.docs.slice(0, invoiceDisclosurePageSize)
      const disclosures = await Promise.all(page.map(async snapshot => {
        const record = await open(snapshot)
        if (!record || indexedInvoice(record) !== index) throw new Error('Document disclosure is outside the invoice scope.')
        return record
      }))
      return {
        records: disclosures,
        ...(snapshots.docs.length > page.length ? {nextCursor: page.at(-1)!.id} : {}),
      }
    },
    async revoke(id, source) {
      const document = records.doc(blindIndex('grant', id))
      return firestore.runTransaction(async transaction => {
        const record = await open(await transaction.get(document))
        if (!record || record.source.tenantId !== source.tenantId
          || record.source.organizationReference !== source.organizationReference) return false
        if (!record.revoked) transaction.set(document, await seal({...record, revoked: true}, document.id))
        return true
      })
    },
  }
}
