// Flow contract: a verified provider or recipient decides an exact non-clinical booking in one scoped transaction. A stale decision, another holder's slot or an unrelated principal changes nothing.
import assert from 'node:assert/strict'
import test from 'node:test'
import {BookingSlotStatuses, BookingStatuses} from 'antifraud-data-utils-ts/booking-transitions'
import {createBookingDecisionManager} from '../dist/booking-decision-manager.js'

const organizationReference = 'urn:example:repair-provider'
const recipientReference = 'urn:example:repair-customer'
const technicianReference = 'urn:example:repair-technician'
const bookingReference = 'urn:example:repair-booking'
const slotReference = 'urn:example:repair-slot'
const scheduleReference = 'urn:example:repair-schedule'
const now = Date.UTC(2040, 0, 1)
const decision = {bookingReference, slotReference, expectedRevision: 1, action: 'accept'}
const recipient = {party: 'recipient', actorReference: recipientReference, organizationReference}
const provider = {party: 'provider', actorReference: technicianReference, organizationReference}

function setup({status = BookingStatuses.Offered, slot = {}, authority = recipient} = {}) {
  let booking = {
    reference: bookingReference, organizationReference, recipientReference, slotReference, status, revision: 1,
  }
  let capacity = {
    reference: slotReference, organizationReference, bookingReference, scheduleReference, startsAt: now + 3_600_000,
    status: BookingSlotStatuses.Tentative, ...slot,
  }
  let writes = 0
  const manager = createBookingDecisionManager({
    authorize: async () => authority,
    now: () => now,
    repository: {
      async transact(scope, operation) {
        assert.equal(scope, authority.organizationReference)
        return operation({
          readBooking: async reference => reference === bookingReference ? booking : undefined,
          readSlot: async reference => reference === slotReference ? capacity : undefined,
          async commit(nextBooking, nextCapacity) {
            writes++
            booking = nextBooking
            if (nextCapacity) capacity = nextCapacity
          },
        })
      },
    },
  })
  return {decide: manager, state: () => ({booking, capacity, writes})}
}

test('accepts a provider proposal and returns the exact same receipt on retry', async () => {
  const {decide, state} = setup()
  const applied = await decide(decision)
  assert.equal(applied.status, BookingStatuses.Confirmed)
  assert.equal(applied.revision, 2)
  assert.equal(state().capacity.status, BookingSlotStatuses.Occupied)
  assert.equal(state().writes, 1)
  assert.deepEqual(await decide(decision), applied)
  assert.equal(state().writes, 1)
})

test('releases a declined proposal and rejects a different decision with the same final status', async () => {
  const {decide, state} = setup()
  const declined = await decide({...decision, action: 'decline'})
  assert.equal(declined.status, BookingStatuses.Cancelled)
  assert.equal(state().capacity.status, undefined)
  assert.equal(state().capacity.bookingReference, undefined)
  assert.equal(state().capacity.scheduleReference, scheduleReference)
  assert.deepEqual(await decide({...decision, action: 'decline'}), declined)
  await assert.rejects(decide({...decision, action: 'cancel'}), {code: 'conflict'})
  assert.equal(state().writes, 1)
})

test('provider acceptance, arrival and completion preserve the consumed slot', async () => {
  const {decide, state} = setup({status: BookingStatuses.Requested, authority: provider})
  const confirmed = await decide(decision)
  const arrived = await decide({...decision, action: 'arrive', expectedRevision: confirmed.revision})
  const completed = await decide({...decision, action: 'complete', expectedRevision: arrived.revision})
  assert.equal(completed.status, BookingStatuses.Completed)
  assert.equal(completed.revision, 4)
  assert.equal(state().capacity.status, BookingSlotStatuses.Occupied)
  assert.equal(state().capacity.bookingReference, bookingReference)
})

test('an unrelated customer or organization cannot read or change a booking', async () => {
  for (const authority of [
    {...recipient, actorReference: 'urn:example:another-customer'},
    {...provider, organizationReference: 'urn:example:another-provider'},
  ]) {
    const {decide, state} = setup({authority})
    await assert.rejects(decide(decision), {code: 'forbidden'})
    assert.equal(state().writes, 0)
  }
})

test('conflicting revision, slot hold and elapsed acceptance cause no write', async () => {
  const cases = [
    {input: {...decision, expectedRevision: 2}},
    {input: {...decision, slotReference: 'urn:example:different-slot'}},
    {slot: {bookingReference: 'urn:example:different-booking'}},
    {slot: {status: BookingSlotStatuses.Occupied}},
    {slot: {startsAt: now}},
  ]
  for (const {input = decision, slot} of cases) {
    const {decide, state} = setup({slot})
    await assert.rejects(decide(input), {code: 'conflict'})
    assert.equal(state().writes, 0)
  }
})
