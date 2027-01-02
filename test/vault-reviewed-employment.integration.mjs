// Flow contract:
// 1. An enrolled employer stores a dated approval in its protected Vault scope.
// 2. Two independent Gateway adapters issue the same approved proof concurrently, then reopen it after closing the writers.
// 3. A correction wins atomically over issuance between signing and commit.
// 4. The former revision, a withdrawn wallet and a foreign employer's Vault scope cannot issue.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {pathToFileURL} from 'node:url'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import * as gateway from '../dist/index.js'

test('reopens the exact committed employment proof and rejects a concurrent correction', {timeout: 60000}, async t => {
  const firestore = process.env.ANTIFRAUD_TEST_SOS_FIRESTORE_VAULT_MODULE
  const postgres = process.env.ANTIFRAUD_TEST_SOS_POSTGRES_MODULE
  assert.notEqual(Boolean(firestore), Boolean(postgres), 'Select exactly one local Vault adapter.')
  const {openVault} = await import(pathToFileURL(firestore ?? postgres).href)
  let open
  if (firestore) {
    assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '', /^127\.0\.0\.1:\d+$/u)
    open = scope => openVault({projectId: 'demo-employment-vault'}, scope)
  } else {
    const url = new URL(process.env.ANTIFRAUD_TEST_POSTGRES_URL)
    assert.equal(url.protocol, 'postgresql:')
    assert.equal(url.hostname, '127.0.0.1')
    const schema = 'employment_runtime_' + randomUUID().replaceAll('-', '')
    open = scope => openVault(url.href, scope, schema)
  }
  const {encodeEmploymentAttestation: encode} = await import(pathToFileURL(process.env.ANTIFRAUD_TEST_EMPLOYMENT_PACKAGE_ENTRY).href)
  const hostScope = 'dev_test_employment-' + randomUUID().replaceAll('-', '')
  const attached = []
  async function connect() {
    const client = await open(hostScope)
    attached.push(client)
    return client.repository
  }
  t.after(() => Promise.all(attached.map(client => client.close())))

  const crypto = new CryptographyService({
    async getRandomBytes(count) {return randomBytes(count)},
    async digestString(value, algorithm) {return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')},
    randomUUID,
  })
  const {publicJWKey, secretKeyBytes} = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  t.after(() => secretKeyBytes.fill(0))
  const issuerKey = {...publicJWKey, kid: 'urn:example:employment-proof-key'}
  const header = Buffer.from(JSON.stringify({alg: issuerKey.alg, kid: issuerKey.kid, b64: false, crit: ['b64']})).toString('base64url')
  const sign = async ({attestation}) => {
    const proof = await crypto.signBytes(Buffer.concat([Buffer.from(header + '.'), attestation]), secretKeyBytes, 'ML-DSA-65')
    return header + '..' + Buffer.from(proof).toString('base64url')
  }
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const request = {issuerReference: 'urn:example:employer', subjectReference: 'urn:example:former-worker',
    relationshipReference: 'urn:example:closed-employment', holderKeyId: 'urn:example:wallet-a'}
  const authorityScope = {tenantReference: 'urn:example:employer-tenant', issuerReference: request.issuerReference}
  const reviewed = {state: 'approved', subjectReference: request.subjectReference, relationshipReference: request.relationshipReference,
    holderKeyIds: [request.holderKeyId, 'urn:example:wallet-b'], startDate: '2021-03-03', endDate: '2024-03-03',
    observedOn: '2027-01-02', authorizationReference: 'urn:example:reviewed-record', issuerKey}
  const start = async (scope = authorityScope) => {
    const vault = await connect()
    const records = gateway.createVaultReviewedEmploymentSource(vault, hostScope, keys, scope, encode, sign)
    return {vault, records, issuer: gateway.createReviewedEmploymentIssuer(records.source, encode, crypto)}
  }

  // Bootstrap the empty schema once before testing competing issuance against it.
  const first = await start()
  const second = await start()
  assert.equal(await first.records.replaceReview(0, reviewed), 1)
  assert.equal(await second.records.replaceReview(0, reviewed), undefined)
  assert.equal(await second.issuer.issue({...request, subjectReference: 'urn:example:another-worker'}), undefined)
  const foreign = await start({...authorityScope, tenantReference: 'urn:example:another-tenant'})
  assert.equal(await foreign.issuer.issue(request), undefined)

  const firstAndSecond = await Promise.all([first.issuer.issue(request), second.issuer.issue(request)])
  assert.deepEqual(firstAndSecond[0], firstAndSecond[1])
  assert.ok(firstAndSecond[0].qrParts.length === 2)
  await Promise.all(attached.splice(0).map(client => client.close()))
  const [reopened, correctionWriter] = await Promise.all([start(), start()])
  assert.deepEqual(await reopened.issuer.issue(request), firstAndSecond[0])
  assert.equal(JSON.parse(Buffer.from(firstAndSecond[0].attestation)).endDate, reviewed.endDate)

  let resume
  let entered
  const waiting = new Promise(resolve => {entered = resolve})
  const racedIssuer = gateway.createReviewedEmploymentIssuer({...reopened.records.source,
    async commitIfCurrent(input) {
      entered()
      await new Promise(resolve => {resume = resolve})
      return reopened.records.source.commitIfCurrent(input)
    },
  }, encode, crypto)
  const raced = racedIssuer.issue({...request, holderKeyId: 'urn:example:wallet-b'})
  await Promise.race([waiting, raced.then(() => assert.fail('Issuance returned before the conditional commit.'))])
  try {
    assert.equal(await correctionWriter.records.replaceReview(1, {...reviewed, endDate: '2024-04-01',
      holderKeyIds: [request.holderKeyId]}), 2)
  } finally {
    resume()
  }
  assert.equal(await raced, undefined)
  assert.equal(await reopened.issuer.issue({...request, holderKeyId: 'urn:example:wallet-b'}), undefined)
  const corrected = await reopened.issuer.issue(request)
  assert.notEqual(corrected.version, firstAndSecond[0].version)
  assert.equal(JSON.parse(Buffer.from(corrected.attestation)).endDate, '2024-04-01')
  assert.equal(await correctionWriter.records.replaceReview(2, {state: 'withdrawn',
    relationshipReference: request.relationshipReference}), 3)
  assert.equal(await reopened.issuer.issue(request), undefined)

  const raw = await reopened.vault.listContainersInSection(hostScope + '__documents', 'reviewed_employment')
  assert.equal(raw.length, 3)
  for (const row of raw) {
    const stored = JSON.stringify(row)
    assert.doesNotMatch(stored, /former-worker|closed-employment|wallet-a|2024-04-01|detachedProof/u)
    assert.match(row.id, /^[a-f0-9]{64}$/u)
  }
})
