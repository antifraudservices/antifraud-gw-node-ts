import {createHmac, createSecretKey, randomBytes} from 'node:crypto'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import type {InvoiceEvidence, ProofScope} from './invoice-proof-verification.js'

import type {ProtectedDocumentIndexKeys} from './protected-document-index-codec.js'
type StoredEvidence = Readonly<Omit<InvoiceEvidence, 'manifestBytes'> & {
  manifest: string
  representations: readonly string[]
}>

export interface InvoiceProofRepository {
  /** Used only by a trusted issuer intake after it has verified the invoice and proof. */
  bind(scope: ProofScope, representations: readonly string[], evidence: InvoiceEvidence): Promise<boolean>
  get(scope: ProofScope, artifactId: string): Promise<InvoiceEvidence | undefined>
}

export type ProofTransaction = Readonly<{
  read(id: string): Promise<ProtectedDataAES | undefined>
  create(id: string, value: ProtectedDataAES): void
}>
type ProofStorage = Readonly<{
  read(id: string): Promise<ProtectedDataAES | undefined>
  transact<T>(ids: readonly string[], apply: (transaction: ProofTransaction) => Promise<T>): Promise<T>
}>

export function createInvoiceProofRepository(
  storage: ProofStorage, collectionPrefix: string, path: string, keys: ProtectedDocumentIndexKeys,
): InvoiceProofRepository {
  if (!/^[a-z][a-z0-9_-]{0,127}$/u.test(collectionPrefix)
    || keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Invoice proof storage requires a governed collection and separate protection keys.')
  }
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async length => randomBytes(length)})

  function location(scope: ProofScope, artifactId: string) {
    if (!/^[^\s\p{Cc}]{1,256}$/u.test(scope.tenantId) || !/^[^\s\p{Cc}]{1,256}$/u.test(scope.organizationReference)) {
      throw new TypeError('Invoice proof storage requires an exact tenant and organization scope.')
    }
    assertSha3_384EvidenceContentId(artifactId)
    const context = JSON.stringify(['antifraud.invoice-proof.v1', path, scope.tenantId,
      scope.organizationReference, artifactId])
    const id = createHmac('sha256', indexKey).update(context).digest('hex')
    return {id, context}
  }

  async function reveal(encrypted: ProtectedDataAES | undefined, context: string): Promise<string | undefined> {
    return encrypted === undefined ? undefined : aes.decrypt(encrypted, encryptionKey, context)
  }

  return {
    async bind(scope, representations, evidence) {
      const stored = encodeBinding(representations, evidence)
      const original = JSON.stringify(stored)
      const locations = stored.representations.map(id => location(scope, id))
      return storage.transact(locations.map(location => location.id), async transaction => {
        const previous = await Promise.all(locations.map(async ({context, id}) =>
          reveal(await transaction.read(id), context)))
        if (previous.some(row => row !== undefined)) return previous.every(row => row === original)
        await Promise.all(locations.map(async ({id, context}) => {
          const sealed = await aes.encrypt(original, encryptionKey, context)
          transaction.create(id, sealed)
        }))
        return true
      })
    },
    async get(scope, artifactId) {
      const {id, context} = location(scope, artifactId)
      const stored = await reveal(await storage.read(id), context)
      if (stored === undefined) return undefined
      const {representations, issuerReference, manifest, proof, originals} = JSON.parse(stored) as StoredEvidence
      if (!representations.includes(artifactId)) throw new Error('Protected invoice proof reference does not match.')
      return {issuerReference, manifestBytes: new Uint8Array(Buffer.from(manifest, 'base64')), proof, originals}
    },
  }
}

function encodeBinding(representations: readonly string[], evidence: InvoiceEvidence): StoredEvidence {
  if (representations.length !== 2 || new Set(representations).size !== 2) {
    throw new TypeError('An invoice proof requires two distinct representation references.')
  }
  if (typeof evidence.issuerReference !== 'string' || !evidence.issuerReference.trim() || evidence.issuerReference.length > 256
    || !(evidence.manifestBytes instanceof Uint8Array) || !evidence.manifestBytes.length || evidence.manifestBytes.length > 65536
    || typeof evidence.proof !== 'string' || !evidence.proof.length || evidence.proof.length > 16384
    || evidence.originals.length < 2 || evidence.originals.length > 64) {
    throw new TypeError('Invalid invoice proof material.')
  }
  const originals = evidence.originals.map(({artifactId, origin}) => {
    assertSha3_384EvidenceContentId(artifactId)
    if (origin !== 'linked' && origin !== 'uploaded') throw new TypeError('Invalid invoice original source.')
    return {artifactId, origin}
  }).sort((left, right) => left.artifactId.localeCompare(right.artifactId, 'en'))
  const originalIds = new Set(originals.map(original => original.artifactId))
  if (originalIds.size !== originals.length || !representations.every(id => originalIds.has(id))) {
    throw new TypeError('Each invoice representation must name a distinct bound original.')
  }
  return {
    representations: [...representations].sort(), issuerReference: evidence.issuerReference,
    manifest: Buffer.from(evidence.manifestBytes).toString('base64'), proof: evidence.proof, originals,
  }
}
