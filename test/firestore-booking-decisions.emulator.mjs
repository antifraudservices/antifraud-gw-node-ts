// Flow contract: two authenticated Gateway workers compete for one inspection booking. The winning booking and capacity survive worker restart without exposing confidential state in storage.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import {createServer} from 'node:http'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {BookingSlotStatuses, BookingStatuses} from 'antifraud-data-utils-ts/booking-transitions'
import {createAntifraudGatewayHttpHandler, createFirestoreBookingRepository} from '../dist/index.js'

const organizationReference = 'urn:example:independent-inspection-company'
const actorReference = 'urn:example:inspection-customer'
const bookingReference = 'urn:example:appliance-inspection-booking'
const slotReference = 'urn:example:appliance-inspection-slot'
const scheduleReference = 'urn:example:appliance-inspection-calendar'
const now = Date.UTC(2040, 0, 1)
const selection = {bookingReference, slotReference, expectedRevision: 1}
const booking = {
  reference: bookingReference, slotReference, organizationReference, recipientReference: actorReference,
  revision: 1, status: BookingStatuses.Offered,
}
const slot = {
  reference: slotReference, bookingReference, organizationReference, scheduleReference,
  startsAt: now + 3_600_000, status: BookingSlotStatuses.Tentative,
}

async function startGateway(repository, token) {
  const server = createServer(createAntifraudGatewayHttpHandler({
    gateway: {},
    resolveActor: async () => undefined,
    booking: {
      repository,
      now: () => now,
      authenticate: async bearer => bearer === token
        ? async command => command.bookingReference === bookingReference
          ? {organizationReference, actorReference, party: 'recipient'}
          : undefined
        : undefined,
    },
  }))
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    decide: action => fetch(`http://127.0.0.1:${server.address().port}/v1/service-bookings/decisions`, {
      method: 'POST', headers: {authorization: `Bearer ${token}`, 'content-type': 'application/json'},
      body: JSON.stringify({...selection, action}),
    }),
    stop: () => new Promise(resolve => server.close(resolve)),
  }
}

test('competing HTTP decisions persist one protected result across Firestore clients and Gateway restart', async () => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'demo-antifraud-booking'
  const clients = [new Firestore({projectId}), new Firestore({projectId})]
  const prefix = `antifraud_test_${randomUUID().replaceAll('-', '')}_`
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const [first, second] = clients.map(db => createFirestoreBookingRepository(db, prefix, keys))
  const token = randomUUID()
  const running = new Set()
  try {
    await first.initialize(booking, slot)
    await assert.rejects(second.initialize(booking, slot))
    const a = await startGateway(first, token)
    running.add(a)
    const b = await startGateway(second, token)
    running.add(b)
    const outcomes = await Promise.all([a.decide('accept'), b.decide('decline')])
    assert.deepEqual(outcomes.map(response => response.status).sort(), [200, 409])
    const accepted = outcomes[0].status === 200
    const winner = await outcomes[accepted ? 0 : 1].json()
    assert.equal(winner.status, accepted ? BookingStatuses.Confirmed : BookingStatuses.Cancelled)
    assert.equal(winner.revision, 2)
    await Promise.all([a.stop(), b.stop()])
    running.clear()
    await Promise.all(clients.splice(0).map(client => client.terminate()))

    const restart = new Firestore({projectId})
    clients.push(restart)
    const reopened = createFirestoreBookingRepository(restart, prefix, keys)
    const c = await startGateway(reopened, token)
    running.add(c)
    const retried = await c.decide(accepted ? 'accept' : 'decline')
    assert.equal(retried.status, 200)
    assert.deepEqual(await retried.json(), winner)
    await reopened.transact(organizationReference, async transaction => {
      assert.equal((await transaction.readBooking(bookingReference)).revision, 2)
      const savedSlot = await transaction.readSlot(slotReference)
      assert.equal(savedSlot.scheduleReference, scheduleReference)
      assert.equal(savedSlot.bookingReference, accepted ? bookingReference : undefined)
      assert.equal(savedSlot.status, accepted ? BookingSlotStatuses.Occupied : undefined)
    })
    await reopened.transact('urn:example:another-provider', async transaction => {
      assert.equal(await transaction.readBooking(bookingReference), undefined)
      assert.equal(await transaction.readSlot(slotReference), undefined)
    })

    const collection = await restart.collection(`${prefix}booking_records`).get()
    assert.equal(collection.size, 2)
    const raw = JSON.stringify(collection.docs.map(document => ({id: document.id, fields: document.data()})))
    for (const confidential of [organizationReference, actorReference, bookingReference, slotReference, scheduleReference, winner.status, token]) {
      assert.equal(raw.includes(confidential), false)
    }
    for (const row of collection.docs) {
      assert.match(row.id, /^[a-f0-9]{64}$/u)
      assert.deepEqual(Object.keys(row.data()).sort(), ['ciphertext', 'iv', 'tag'])
    }
    await collection.docs[0].ref.set(collection.docs[1].data())
    await assert.rejects(reopened.transact(organizationReference, async transaction => {
      await transaction.readBooking(bookingReference)
      await transaction.readSlot(slotReference)
    }))
  } finally {
    await Promise.all([...running].map(server => server.stop()))
    await Promise.all(clients.map(client => client.terminate()))
  }
})
