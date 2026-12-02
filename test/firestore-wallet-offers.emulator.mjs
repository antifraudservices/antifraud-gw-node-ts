// Flow contract: two independent workers use the shared issuer's transaction
// contract. A wallet grant and its nonce can be consumed once across workers.
// Reloaded workers enforce the result and other issuers remain isolated.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {createTransactionalWalletOfferStore} from 'antifraud-sdk-node-ts'
import {createFirestoreWalletOfferRepository} from '../dist/index.js'

const reference = () => randomBytes(32).toString('base64url')
const issuer = 'https://example.invalid/identity/openid/wallet'

test('reserves a reviewed external grant and nonce atomically across Firestore clients', async () => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^(?:127\.0\.0\.1|localhost):[0-9]+$/u)
  const projectId = 'demo-antifraud-wallet-offers'
  const firstDb = new Firestore({projectId})
  const secondDb = new Firestore({projectId})
  const prefix = 'antifraud_test_network_' + randomUUID().replaceAll('-', '') + '_'
  const store = (firestore, credentialIssuer = issuer, namespace = prefix) => createTransactionalWalletOfferStore({
    credentialIssuer, repository: createFirestoreWalletOfferRepository(firestore, namespace),
  })
  const input = {grantDigest: reference(), nonceDigest: reference(),
    grantExpiresAt: Date.now() + 120_000, nonceExpiresAt: Date.now() + 60_000}
  try {
    const first = store(firstDb)
    const second = store(secondDb)
    const attempts = await Promise.all([first.consumeExternalForIssuance(input), second.consumeExternalForIssuance(input)])
    assert.deepEqual(attempts.sort(), [false, true])
    const reopened = store(secondDb)
    const otherNonce = reference()
    assert.equal(await reopened.consumeExternalForIssuance({...input, nonceDigest: otherNonce}), false)
    assert.equal(await reopened.consumeExternalForIssuance({...input, grantDigest: reference(), nonceDigest: otherNonce}), true)
    assert.equal(await second.consumeExternalForIssuance({...input, grantDigest: reference()}), false)
    assert.equal(await store(firstDb, issuer + '/other').consumeExternalForIssuance(input), true)
    assert.equal(await store(secondDb, issuer, prefix + 'isolated_').consumeExternalForIssuance(input), true)

    const expired = {...input, grantDigest: reference(), nonceDigest: reference(), grantExpiresAt: Date.now() - 1}
    assert.equal(await first.consumeExternalForIssuance(expired), false)
    assert.equal(await second.consumeExternalForIssuance({...expired, grantExpiresAt: Date.now() + 120_000}), true)
  } finally {
    await Promise.all([firstDb.terminate(), secondDb.terminate()])
  }
})
