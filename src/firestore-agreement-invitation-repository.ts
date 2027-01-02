import {createHmac, createSecretKey, randomBytes} from 'node:crypto'
import {FieldPath, type DocumentSnapshot, type Firestore, type Transaction} from '@google-cloud/firestore'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import {agreementInvitationPageSize, type AgreementInvitationRepository, type AgreementParticipant} from './agreement-proof-manager.js'

type InvitationKeys = Readonly<{encryptionKey: Uint8Array; indexKey: Uint8Array}>
type ProtectedInvitation = ProtectedDataAES & Readonly<{scopeIndex: string}>
const identifier = /^[^\s\p{Cc}]{1,256}$/u

export function createFirestoreAgreementInvitationRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: InvitationKeys,
): AgreementInvitationRepository & Readonly<{
  addressIf(version: string, participants: readonly AgreementParticipant[],
    guard: (transaction: Pick<Transaction, 'get'>) => Promise<boolean>): Promise<boolean>
}> {
  if (!/^[a-z][a-z0-9_-]{0,127}$/u.test(prefix)
    || keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Agreement invitation storage requires a governed collection and separate protection keys.')
  }
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async length => randomBytes(length)})
  const collection = firestore.collection(prefix + 'agreement_invitations')

  function context(...parts: string[]) {
    return JSON.stringify(['antifraud.agreement-invitation.v1', collection.path, ...parts])
  }

  function lookup(...parts: string[]) {
    return createHmac('sha256', indexKey).update(context(...parts)).digest('hex')
  }

  function scopeFor(participant: AgreementParticipant): string {
    const parts = [participant.tenantId, participant.organizationReference, participant.employeeReference, participant.assignmentReference]
    if (!parts.every(value => typeof value === 'string' && identifier.test(value))) throw new TypeError('Invalid invitation address.')
    return lookup('participant', ...parts)
  }

  async function open(snapshot: DocumentSnapshot, scopeIndex: string): Promise<string> {
    const sealed = snapshot.data() as ProtectedInvitation | undefined
    if (!sealed || sealed.scopeIndex !== scopeIndex) throw new Error('Protected invitation address does not match.')
    const version = await aes.decrypt(sealed, encryptionKey, context(scopeIndex, snapshot.id))
    assertSha3_384EvidenceContentId(version)
    if (lookup('version', scopeIndex, version) !== snapshot.id) throw new Error('Protected invitation version does not match.')
    return version
  }

  function addresses(version: string, participants: readonly AgreementParticipant[]) {
    assertSha3_384EvidenceContentId(version)
    if (participants.length < 2 || participants.length > 16) throw new TypeError('Invalid invitation roster.')
    const scopes = participants.map(scopeFor)
    if (new Set(scopes).size !== scopes.length) throw new TypeError('Duplicate invitation address.')
    return scopes.map(scopeIndex => ({scopeIndex, doc: collection.doc(lookup('version', scopeIndex, version))}))
  }

  async function addressIf(version: string, participants: readonly AgreementParticipant[],
    guard?: (transaction: Pick<Transaction, 'get'>) => Promise<boolean>) {
    const locations = addresses(version, participants)
    return firestore.runTransaction(async transaction => {
      if (guard && !await guard(transaction)) return false
      const previous = await transaction.getAll(...locations.map(row => row.doc))
      for (const [index, row] of locations.entries()) {
        if (previous[index].exists) {
          await open(previous[index], row.scopeIndex)
          continue
        }
        const record = await aes.encrypt(version, encryptionKey, context(row.scopeIndex, row.doc.id))
        transaction.create(row.doc, {...record, scopeIndex: row.scopeIndex})
      }
      return true
    })
  }

  return {
    addressIf,
    async address(version, participants) {
      await addressIf(version, participants)
    },
    async hasAddressed(version, participants) {
      const locations = addresses(version, participants)
      return firestore.runTransaction(async transaction => {
        const rows = await transaction.getAll(...locations.map(({doc}) => doc))
        const records = await Promise.all(rows.map(async (row, index) =>
          row.exists && await open(row, locations[index].scopeIndex) === version))
        return records.every(Boolean)
      }, {readOnly: true})
    },
    async list(participant, after) {
      if (after !== undefined && !/^[0-9a-f]{64}$/u.test(after)) throw new TypeError('Invalid invitation cursor.')
      const scopeIndex = scopeFor(participant)
      const query = collection.where('scopeIndex', '==', scopeIndex).orderBy(FieldPath.documentId()).limit(agreementInvitationPageSize + 1)
      const snapshot = await (after ? query.startAfter(after) : query).get()
      const page = snapshot.docs.slice(0, agreementInvitationPageSize)
      const versions = await Promise.all(page.map(row => open(row, scopeIndex)))
      const nextCursor = snapshot.docs.length > page.length ? page.at(-1)?.id : undefined
      return {versions, ...(nextCursor ? {nextCursor} : {})}
    },
  }
}
