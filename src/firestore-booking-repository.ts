import {createHmac, createSecretKey, randomBytes} from 'node:crypto'
import type {Firestore, Transaction} from '@google-cloud/firestore'
import {heldBookingSlotStatus, matchesBookingHold} from 'antifraud-data-utils-ts/booking-transitions'
import {AesManager, type ProtectedDataAES} from 'antifraud-data-utils-ts/cryptography'
import type {BookingDecisionRepository, BookingTransaction, StoredBooking, StoredSlot} from './booking-decision-manager.js'

type BookingProtectionKeys = Readonly<{encryptionKey: Uint8Array; indexKey: Uint8Array}>
type BookingRecord = StoredBooking | StoredSlot
type BookingRepository = BookingDecisionRepository & Readonly<{
  /** Seed the exact pair supplied by the trusted scheduling operation. Existing records are never replaced. */
  initialize(booking: StoredBooking, slot: StoredSlot): Promise<void>
}>

/** Stores protected booking records using one Firestore transaction per decision. */
export function createFirestoreBookingRepository(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  collectionPrefix: string,
  keys: BookingProtectionKeys,
): BookingRepository {
  if (!/^[a-z][a-z0-9_]{0,127}$/u.test(collectionPrefix)) {
    throw new TypeError('Booking storage requires a server-owned collection prefix.')
  }
  if (keys.encryptionKey.byteLength !== 32 || keys.indexKey.byteLength !== 32
    || Buffer.from(keys.encryptionKey).equals(Buffer.from(keys.indexKey))) {
    throw new TypeError('Booking storage requires separate 32-byte protection keys.')
  }
  const encryptionKey = new Uint8Array(keys.encryptionKey)
  const indexKey = createSecretKey(keys.indexKey)
  const aes = new AesManager({getRandomBytes: async length => randomBytes(length)})
  const collection = firestore.collection(`${collectionPrefix}booking_records`)

  function location(kind: 'booking' | 'slot', organizationReference: string, reference: string) {
    const context = JSON.stringify(['antifraud.booking.v1', collection.id, kind, organizationReference, reference])
    const id = createHmac('sha256', indexKey).update(context).digest('hex')
    return {document: collection.doc(id), context}
  }

  async function read<R extends BookingRecord>(
    transaction: Transaction, kind: 'booking' | 'slot', organizationReference: string, reference: string,
  ): Promise<R | undefined> {
    const {document, context} = location(kind, organizationReference, reference)
    const snapshot = await transaction.get(document)
    if (!snapshot.exists) return undefined
    const protectedData = snapshot.data() as ProtectedDataAES | undefined
    if (!protectedData) throw new Error('Protected booking data is missing.')
    const record = JSON.parse(await aes.decrypt(protectedData, encryptionKey, context)) as R | undefined
    if (record?.organizationReference !== organizationReference || record.reference !== reference) {
      throw new Error('Protected booking scope is invalid.')
    }
    return record
  }

  async function protect(kind: 'booking' | 'slot', record: BookingRecord) {
    const {document, context} = location(kind, record.organizationReference, record.reference)
    return {document, protectedData: await aes.encrypt(JSON.stringify(record), encryptionKey, context)}
  }

  return {
    async initialize(booking, slot) {
      const expectedHold = heldBookingSlotStatus(booking.status)
      if (!booking.organizationReference || booking.organizationReference !== slot.organizationReference
        || !booking.recipientReference || booking.revision !== 1 || booking.lastDecision !== undefined
        || !Number.isFinite(slot.startsAt) || !expectedHold || !matchesBookingHold(booking, {
          bookingReference: slot.bookingReference, slotReference: slot.reference, status: slot.status,
        }, expectedHold)) throw new TypeError('Invalid booking and initial slot hold.')
      const records = await Promise.all([protect('booking', booking), protect('slot', slot)])
      await firestore.runTransaction(async transaction => {
        for (const {document, protectedData} of records) transaction.create(document, protectedData)
      })
    },
    transact<T>(organizationReference: string, operation: (transaction: BookingTransaction) => Promise<T>): Promise<T> {
      if (!organizationReference) throw new TypeError('Booking storage requires a verified organization.')
      return firestore.runTransaction(async transaction => {
        const bookings = new Set<string>()
        const slots = new Set<string>()
        let committed = false
        return operation({
          async readBooking(reference) {
            const record = await read<StoredBooking>(transaction, 'booking', organizationReference, reference)
            if (record) bookings.add(reference)
            return record
          },
          async readSlot(reference) {
            const record = await read<StoredSlot>(transaction, 'slot', organizationReference, reference)
            if (record) slots.add(reference)
            return record
          },
          async commit(booking, slot) {
            if (committed || booking.organizationReference !== organizationReference || !bookings.has(booking.reference)
              || !slots.has(booking.slotReference)
              || (slot && (slot.organizationReference !== organizationReference || slot.reference !== booking.slotReference))) {
              throw new Error('Invalid booking transaction write.')
            }
            committed = true
            const records = await Promise.all([protect('booking', booking), ...(slot ? [protect('slot', slot)] : [])])
            for (const {document, protectedData} of records) transaction.set(document, protectedData)
          },
        })
      })
    },
  }
}
