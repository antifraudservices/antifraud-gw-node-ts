import {createHmac, createSecretKey, randomBytes} from 'node:crypto'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import type {AgreementProofRecord, AgreementProofRepository} from './agreement-proof-manager.js'
import type {ProtectedDocumentIndexKeys} from './protected-document-index-codec.js'

type AgreementProofStorage = Readonly<{
  read(id: string): Promise<ProtectedDataAES | undefined>
  update(id: string, change: (current: ProtectedDataAES | undefined) => Promise<ProtectedDataAES | undefined>): Promise<boolean>
}>

export function createAgreementProofRepository(
  storage: AgreementProofStorage, prefix: string, path: string, keys: ProtectedDocumentIndexKeys,
): AgreementProofRepository {
  if (!/^[a-z][a-z0-9_-]{0,127}$/u.test(prefix)
    || keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Agreement proof storage requires a governed collection and separate protection keys.')
  }
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async length => randomBytes(length)})

  function location(version: string) {
    assertSha3_384EvidenceContentId(version)
    const context = JSON.stringify(['antifraud.agreement-proof.v1', path, version])
    return {id: createHmac('sha256', indexKey).update(context).digest('hex'), context}
  }

  async function reveal(encrypted: ProtectedDataAES | undefined, context: string): Promise<AgreementProofRecord[]> {
    if (!encrypted) return []
    const records: unknown = JSON.parse(await aes.decrypt(encrypted, encryptionKey, context))
    if (!Array.isArray(records) || records.length > 16) throw new Error('Protected agreement proof state is invalid.')
    return records as AgreementProofRecord[]
  }

  return {
    async read(version) {
      const {id, context} = location(version)
      return reveal(await storage.read(id), context)
    },
    async append(version, expectedCount, proof) {
      if (!Number.isInteger(expectedCount) || expectedCount < 0 || expectedCount >= 16
        || typeof proof.proof !== 'string' || !proof.proof || proof.proof.length > 16384) {
        throw new TypeError('Invalid agreement proof append.')
      }
      const record = structuredClone(proof)
      const {id, context} = location(version)
      return storage.update(id, async current => {
        const records = await reveal(current, context)
        if (records.length !== expectedCount) return
        return aes.encrypt(JSON.stringify([...records, record]), encryptionKey, context)
      })
    },
  }
}
