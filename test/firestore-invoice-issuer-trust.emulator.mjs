// Flow contract: 1. Admit the registered issuer key for the exact verified buyer organization.
// 2. Rotate under a fresh controller decision while retaining verification of historical originals.
// 3. Reopen with another client and reject mismatched buyers, credentials, key aliases and stale decisions.
// 4. Revoke the original key while a verification request is unresolved. Deny it on that request and
// after restart. A prior decision or a replacement key with the same identifier cannot revive it.
// 5. A full trust record can refuse new keys and still record a withdrawal.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {createFirestoreInvoiceIssuerTrust} from '../dist/index.js'
import {createFirestoreProtectedDocumentIndex} from '../dist/firestore-protected-document-index.js'

const issuer = 'org:synthetic-supplier'
const buyer = {tenantId: 'tenant:buyer', organizationReference: 'org:buyer'}
const other = {...buyer, tenantId: 'tenant:other'}
const key = (id, bytes = randomBytes(1952)) => ({kty: 'AKP', alg: 'ML-DSA-65', kid: id, pub: bytes.toString('base64url')})

test('reopens scoped issuer trust and preserves historical revocation across clients', {timeout: 20_000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const clients = [new Firestore({projectId: 'gudi-disclosures-emulator'}), new Firestore({projectId: 'gudi-disclosures-emulator'})]
  t.after(() => Promise.all(clients.map(client => client.terminate())))
  const prefix = 'antifraud_issuers_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const oldKey = key('supplier-key-1')
  const newKey = key('supplier-key-2')
  const conflictKey = key('supplier-key-3')
  const aliasKey = {...oldKey, kid: 'alias'}
  const directory = new Map([oldKey, newKey, conflictKey, aliasKey].map(entry => [entry.kid, entry]))
  let organizationVerified = true
  let beforeRead
  const authority = {
    async authorizeChange(command) {return command.decisionReference === 'approval:' + command.operation + ':' + command.keyId},
    async resolveVerifiedIssuer(reference, scope) {
      return organizationVerified && reference === issuer && scope.tenantId === buyer.tenantId
        && scope.organizationReference === buyer.organizationReference
    },
    async readEnrolledKey(reference, kid) {
      if (reference !== issuer) return
      await beforeRead?.(kid)
      return directory.get(kid)
    },
  }
  const writer = createFirestoreInvoiceIssuerTrust(clients[0], prefix, keys, authority)
  const reader = createFirestoreInvoiceIssuerTrust(clients[1], prefix, keys, authority)
  const command = (keyId, expectedRevision = null, operation = 'activate', scope = buyer) =>
    ({scope, issuerReference: issuer, operation, keyId, expectedRevision,
      decisionReference: 'approval:' + operation + ':' + keyId})
  const initial = command(oldKey.kid)
  assert.equal(await writer.change({...initial, decisionReference: 'unverified'}), undefined)
  assert.equal(await writer.change(command(oldKey.kid, null, 'activate', other)), undefined)
  assert.equal(await writer.change(command('unknown')), undefined)
  directory.set('private', {...key('private'), priv: 'secret'})
  assert.equal(await writer.change(command('private')), undefined)
  const first = await writer.change(initial)
  assert.match(first, /^[0-9a-f-]{36}$/u)
  assert.equal(await writer.change(initial), first)
  assert.deepEqual(await reader.resolveTrustedIssuer(issuer, buyer), {reference: issuer, key: oldKey})
  assert.equal(await reader.resolveTrustedIssuer(issuer, other), undefined)
  assert.equal(await reader.resolveTrustedIssuerKey('org:unrelated', buyer, oldKey.kid), undefined)
  assert.equal(await writer.change(command(aliasKey.kid, first)), undefined)

  const [next, alternate] = await Promise.all([
    writer.change(command(newKey.kid, first)),
    reader.change(command(conflictKey.kid, first)),
  ])
  assert.equal(Number(!!next) + Number(!!alternate), 1)
  const current = next ? newKey : conflictKey
  const revision = next || alternate
  assert.equal(await writer.change(initial), undefined)
  assert.deepEqual(await reader.resolveTrustedIssuer(issuer, buyer), {reference: issuer, key: current})
  assert.deepEqual(await reader.resolveTrustedIssuerKey(issuer, buyer, oldKey.kid), {reference: issuer, key: oldKey})
  directory.set(oldKey.kid, key(oldKey.kid))
  assert.equal(await reader.resolveTrustedIssuerKey(issuer, buyer, oldKey.kid), undefined)
  directory.set(oldKey.kid, oldKey)
  organizationVerified = false
  assert.equal(await reader.resolveTrustedIssuer(issuer, buyer), undefined)
  organizationVerified = true

  const entered = Promise.withResolvers()
  const resume = Promise.withResolvers()
  beforeRead = async kid => {
    if (kid === oldKey.kid) {
      entered.resolve()
      await resume.promise
    }
  }
  const pending = reader.resolveTrustedIssuerKey(issuer, buyer, oldKey.kid)
  await entered.promise
  const revoke = command(oldKey.kid, revision, 'revoke')
  const withdrawn = await writer.change(revoke)
  assert.ok(withdrawn)
  resume.resolve()
  assert.equal(await pending, undefined)
  beforeRead = undefined
  const reopened = createFirestoreInvoiceIssuerTrust(clients[1], prefix, keys, authority)
  assert.equal(await reopened.resolveTrustedIssuerKey(issuer, buyer, oldKey.kid), undefined)
  assert.deepEqual(await reopened.resolveTrustedIssuerKey(issuer, buyer, current.kid), {reference: issuer, key: current})
  assert.equal(await writer.change(revoke), withdrawn)
  assert.equal(await writer.change(command(oldKey.kid, withdrawn)), undefined)
  const revokeActive = await writer.change(command(current.kid, withdrawn, 'revoke'))
  assert.ok(revokeActive)
  assert.equal(await reopened.resolveTrustedIssuer(issuer, buyer), undefined)
  assert.equal(await reopened.resolveTrustedIssuerKey(issuer, buyer, current.kid), undefined)

  const rows = await clients[1].collection(prefix + 'invoice_issuer_trust').get()
  assert.equal(rows.size, 1)
  assert.deepEqual(Object.keys(rows.docs[0].data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
  for (const secret of [issuer, buyer.tenantId, buyer.organizationReference, oldKey.kid, newKey.pub]) {
    assert.ok(!JSON.stringify(rows.docs[0].data()).includes(secret))
  }
})

test('reserves revocation capacity after the trust record reaches its enrollment limit', {timeout: 15_000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const client = new Firestore({projectId: 'gudi-disclosures-emulator'})
  t.after(() => client.terminate())
  const prefix = 'antifraud_issuers_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const stored = createFirestoreProtectedDocumentIndex(client, prefix, keys, {
    collection: 'invoice_issuer_trust', domain: 'antifraud.invoice-issuer-trust.v1',
    scope: scope => [scope.tenantId, scope.organizationReference],
    entryId: entry => entry.issuerReference, pageSize: 1,
    invalidCursor: () => new Error('Unexpected cursor.'),
  })
  const activeKeyId = 'active-issuer-key'
  const revision = randomUUID()
  const record = {
    issuerReference: issuer, revision, activeKeyId,
    bindings: [{keyId: activeKeyId, thumbprint: 'fixture-pin', revoked: false}],
    lastDecision: {operation: 'activate', keyId: activeKeyId, expectedRevision: null, decisionReference: 'activation'},
  }
  // Seed a near-capacity historical register in one write so the test exercises the capacity check itself.
  while (Buffer.byteLength(JSON.stringify(record)) < 256 * 1024 - 120) {
    record.bindings.push({keyId: randomUUID(), thumbprint: randomBytes(32).toString('base64url'), revoked: true})
  }
  assert.ok(Buffer.byteLength(JSON.stringify(record)) < 256 * 1024)
  await stored.record(buyer, record)
  const trust = createFirestoreInvoiceIssuerTrust(client, prefix, keys, {
    async authorizeChange() {return true},
    async resolveVerifiedIssuer() {return true},
    async readEnrolledKey(_reference, keyId) {return key(keyId)},
  })
  const base = {scope: buyer, issuerReference: issuer, expectedRevision: revision, decisionReference: 'decision:' + 'a'.repeat(230)}
  await assert.rejects(trust.change({...base, operation: 'activate', keyId: 'overflow'}), /storage capacity/u)
  assert.ok(await trust.change({...base, operation: 'revoke', keyId: activeKeyId}))
  assert.equal((await stored.get(buyer, issuer)).bindings[0].revoked, true)
})
