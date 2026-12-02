// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Two independently constructed replicas contend for the same signed-request identifier. Only
// one may reserve it, and its durable reservation must survive a fresh reader. Trust namespaces
// are independent, and expiration permits reuse without depending on the background TTL job.
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import * as runtime from '../dist/index.js'

test('reserves one durable request across Firestore clients and only reuses it at expiry', async () => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^(?:127\.0\.0\.1|localhost):[0-9]+$/u)
  const projectId = 'demo-reviewed-wallet-replay'
  const firstDb = new Firestore({projectId})
  const secondDb = new Firestore({projectId})
  const scope = 'antifraud_test_network_' + randomUUID().replaceAll('-', '')
  const key = randomUUID()
  const now = Math.floor(Date.now()/1000)
  try {
    const first = new runtime.FirestorePresentationReplayStore(firstDb, scope)
    const second = new runtime.FirestorePresentationReplayStore(secondDb, scope)
    const contenders = await Promise.all([first.consume(key, now + 60, now), second.consume(key, now + 60, now)])
    assert.equal(contenders.filter(Boolean).length, 1)
    const recovered = new runtime.FirestorePresentationReplayStore(secondDb, scope)
    assert.equal(await recovered.consume(key, now + 120, now + 59), false)
    const separate = new runtime.FirestorePresentationReplayStore(secondDb, scope + '_isolated')
    assert.equal(await separate.consume(key, now + 60, now), true)
    assert.equal(await recovered.consume(key, now + 120, now + 60), true)
    assert.equal(await first.consume(key, now + 240, now + 61), false)
    assert.equal(await first.consume(key, now + 61, now + 61), false)
  } finally { await Promise.all([firstDb.terminate(), secondDb.terminate()]) }
})
