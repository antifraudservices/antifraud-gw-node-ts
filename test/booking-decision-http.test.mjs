// Flow contract: the HTTP handler authenticates an opaque session, resolves exact booking authority server-side, and commits that decision and slot in the provider's local transaction.
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {createServer} from 'node:http'
import test from 'node:test'
import {BookingSlotStatuses, BookingStatuses} from 'antifraud-data-utils-ts/booking-transitions'
import {createAntifraudGatewayHttpHandler, InMemoryBookingRepository} from '../dist/index.js'

const path = '/v1/service-bookings/decisions'
const organizationReference = 'urn:example:inspection-provider'
const actorReference = 'urn:example:inspection-customer'
const bookingReference = 'urn:example:inspection-booking'
const slotReference = 'urn:example:inspection-slot'
const now = Date.UTC(2040, 0, 1)
const selection = {bookingReference, slotReference, expectedRevision: 1, action: 'accept'}

async function withGateway(run, {enabled = true, unavailable = false} = {}) {
  const token = randomUUID()
  const deniedToken = randomUUID()
  const repository = new InMemoryBookingRepository({
    bookings: [{
      reference: bookingReference, slotReference, organizationReference, recipientReference: actorReference,
      status: BookingStatuses.Offered, revision: 1,
    }],
    slots: [{
      reference: slotReference, bookingReference, organizationReference,
      startsAt: now + 3_600_000, status: BookingSlotStatuses.Tentative,
    }],
  })
  const booking = enabled ? {
    repository,
    now: () => now,
    async authenticate(bearer) {
      if (unavailable) throw new Error('private authority failure')
      if (bearer === deniedToken) return async () => undefined
      if (bearer === token) return async command => command.bookingReference === bookingReference
        ? {party: 'recipient', actorReference, organizationReference}
        : undefined
    },
  } : undefined
  const server = createServer(createAntifraudGatewayHttpHandler({gateway: {}, booking, resolveActor: async () => undefined}))
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const send = (body, bearer = token) => fetch(`http://127.0.0.1:${server.address().port}${path}`, {
    method: 'POST',
    headers: {'content-type': 'application/json', ...(bearer && {authorization: `Bearer ${bearer}`})},
    body: JSON.stringify(body),
  })
  try { await run({send, token, deniedToken, repository}) }
  finally { await new Promise(resolve => server.close(resolve)) }
}

test('accepts and replays a proposal through the authenticated HTTP path', async () => {
  await withGateway(async ({send, repository}) => {
    const accepted = await send(selection)
    assert.equal(accepted.status, 200)
    assert.equal(accepted.headers.get('cache-control'), 'no-store')
    const result = await accepted.json()
    assert.deepEqual(result, {bookingReference, slotReference, revision: 2, status: BookingStatuses.Confirmed})
    const replay = await send(selection)
    assert.equal(replay.status, 200)
    assert.deepEqual(await replay.json(), result)
    assert.equal((await send({...selection, action: 'decline'})).status, 409)
    await repository.transact(organizationReference, async transaction => {
      assert.equal((await transaction.readBooking(bookingReference)).revision, 2)
      assert.equal((await transaction.readSlot(slotReference)).status, BookingSlotStatuses.Occupied)
    })
  })
})

test('rejects unauthenticated callers, missing authority and caller-selected scope without changing capacity', async () => {
  await withGateway(async ({send, deniedToken, repository}) => {
    assert.equal((await send(selection, null)).status, 401)
    assert.equal((await send(selection, randomUUID())).status, 401)
    assert.equal((await send(selection, deniedToken)).status, 403)
    assert.equal((await send({...selection, organizationReference})).status, 400)
    assert.equal((await send({...selection, party: 'provider'})).status, 400)
    assert.equal((await send({...selection, expectedRevision: '1'})).status, 400)
    assert.equal((await send({...selection, action: 'override'})).status, 400)
    assert.equal((await send({...selection, bookingReference: 'urn:example:another-booking'})).status, 403)
    await repository.transact(organizationReference, async transaction => {
      assert.equal((await transaction.readBooking(bookingReference)).status, BookingStatuses.Offered)
      assert.equal((await transaction.readSlot(slotReference)).status, BookingSlotStatuses.Tentative)
    })
  })
})

test('leaves the route disabled without composition and redacts authority failures', async () => {
  await withGateway(async ({send}) => assert.equal((await send(selection)).status, 404), {enabled: false})
  await withGateway(async ({send}) => {
    const result = await send(selection)
    assert.equal(result.status, 503)
    assert.deepEqual(await result.json(), {error: 'Booking decisions are unavailable.'})
  }, {unavailable: true})
})
