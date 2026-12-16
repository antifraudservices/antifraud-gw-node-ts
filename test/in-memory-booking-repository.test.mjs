// Flow contract: the local transactional adapter isolates provider records and commits a booking with its slot once, even when decisions arrive concurrently.
import assert from 'node:assert/strict'
import test from 'node:test'
import {BookingSlotStatuses, BookingStatuses} from 'antifraud-data-utils-ts/booking-transitions'
import {createBookingDecisionManager, InMemoryBookingRepository} from '../dist/index.js'

const organizationReference = 'urn:example:inspection-provider'
const recipientReference = 'urn:example:inspection-customer'
const bookingReference = 'urn:example:inspection-booking'
const slotReference = 'urn:example:inspection-slot'
const now = Date.UTC(2040, 0, 1)
const booking = {
  reference: bookingReference, slotReference, organizationReference, recipientReference,
  status: BookingStatuses.Offered, revision: 1,
}
const slot = {
  reference: slotReference, bookingReference, organizationReference,
  startsAt: now + 3_600_000, status: BookingSlotStatuses.Tentative,
}

test('the losing concurrent decision leaves the winning booking and capacity intact', async () => {
  const repository = new InMemoryBookingRepository({bookings: [booking], slots: [slot]})
  const decide = createBookingDecisionManager({
    repository,
    now: () => now,
    authorize: async () => ({organizationReference, actorReference: recipientReference, party: 'recipient'}),
  })
  const selection = {bookingReference, slotReference, expectedRevision: 1}
  const results = await Promise.allSettled([
    decide({...selection, action: 'accept'}), decide({...selection, action: 'decline'}),
  ])
  const fulfilled = results.filter(result => result.status === 'fulfilled')
  const rejected = results.filter(result => result.status === 'rejected')
  assert.equal(fulfilled.length, 1)
  assert.equal(rejected.length, 1)
  assert.equal(rejected[0].reason.code, 'conflict')
  const current = await repository.transact(organizationReference, async transaction => ({
    booking: await transaction.readBooking(bookingReference), slot: await transaction.readSlot(slotReference),
  }))
  assert.equal(current.booking.revision, 2)
  assert.equal(current.booking.status, fulfilled[0].value.status)
  if (current.booking.status === BookingStatuses.Confirmed) {
    assert.equal(current.slot.status, BookingSlotStatuses.Occupied)
    assert.equal(current.slot.bookingReference, bookingReference)
  } else {
    assert.equal(current.booking.status, BookingStatuses.Cancelled)
    assert.equal(current.slot.bookingReference, undefined)
  }
})

test('a failed transaction applies neither record and another provider cannot read either', async () => {
  const repository = new InMemoryBookingRepository({bookings: [booking], slots: [slot]})
  await assert.rejects(repository.transact(organizationReference, async transaction => {
    await transaction.commit({...booking, revision: 2}, {...slot, status: BookingSlotStatuses.Occupied})
    throw new Error('aborted')
  }), /aborted/u)
  await repository.transact(organizationReference, async transaction => {
    assert.deepEqual(await transaction.readBooking(bookingReference), booking)
    assert.deepEqual(await transaction.readSlot(slotReference), slot)
  })
  await repository.transact('urn:example:another-inspection-provider', async transaction => {
    assert.equal(await transaction.readBooking(bookingReference), undefined)
    assert.equal(await transaction.readSlot(slotReference), undefined)
  })
})
