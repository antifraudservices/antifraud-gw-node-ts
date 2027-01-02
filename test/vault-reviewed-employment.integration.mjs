// Flow contract:
// 1. An enrolled employer stores a dated approval in its protected Vault scope.
// 2. Two independent Gateway adapters issue the same approved proof concurrently, then reopen it after closing the writers.
// 3. A correction wins atomically over issuance between signing and commit.
// 4. The former revision, a withdrawn wallet and a foreign employer's Vault scope cannot issue.
// 5. After reopening, export the issued proof with a separately signed status.
// 6. With printed verification enabled, decode both A4 and Letter faces at 203 dpi
//    and verify the scanned proof and status in a process with network denied.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {execFileSync, spawnSync} from 'node:child_process'
import {mkdtemp, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import test from 'node:test'
import {fileURLToPath, pathToFileURL} from 'node:url'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import * as gateway from '../dist/index.js'
import {prepareApprovedEmployment} from '../dist/reviewed-employment-issuance.js'

test('reopens the exact committed employment proof and rejects a concurrent correction', {timeout: 180000}, async t => {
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
  const contractEntry = pathToFileURL(process.env.ANTIFRAUD_TEST_EMPLOYMENT_PACKAGE_ENTRY).href
  const {encodeEmploymentAttestation: encode, encodeEmploymentAttestationStatus, verifyEmploymentHistory} = await import(contractEntry)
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
  const {publicJWKey: statusPublicKey, secretKeyBytes: statusSecretKey} = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  t.after(() => statusSecretKey.fill(0))
  const statusKey = {...statusPublicKey, kid: 'urn:example:employment-status-key'}
  async function signBytes(key, secret, bytes) {
    const header = Buffer.from(JSON.stringify({alg: key.alg, kid: key.kid, b64: false, crit: ['b64']})).toString('base64url')
    const proof = await crypto.signBytes(Buffer.concat([Buffer.from(header + '.'), bytes]), secret, 'ML-DSA-65')
    return header + '..' + Buffer.from(proof).toString('base64url')
  }
  let signingOnline = true
  const sign = ({attestation}) => {
    assert.equal(signingOnline, true, 'Committed employer proofs do not require the signing service.')
    return signBytes(issuerKey, secretKeyBytes, attestation)
  }
  const now = Date.parse('2027-01-02T12:00:00Z')
  const statusOptions = {scope: 'urn:example:employment-status', key: statusKey,
    validForMs: 60000, now: () => now, encodeStatus: encodeEmploymentAttestationStatus,
    signStatus: bytes => signBytes(statusKey, statusSecretKey, bytes)}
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
    return {vault, records, issuer: gateway.createReviewedEmploymentIssuer(records.source, encode, crypto, statusOptions)}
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
  signingOnline = false
  const version = firstAndSecond[0].version
  assert.deepEqual(await reopened.issuer.issue(request), firstAndSecond[0])
  const exported = await reopened.issuer.exportOffline(request, version, 'a4')
  const approved = prepareApprovedEmployment(request, await reopened.records.source.readAuthorizedReview(request), encode)
  assert.equal(await reopened.records.source.commitIfCurrent({
    request, approvalDigest: approved.approvalDigest,
    artifact: {version: 'different-version', attestation: exported.attestation, detachedProof: 'different-proof'},
  }), undefined)
  assert.deepEqual(exported.attestation, firstAndSecond[0].attestation)
  assert.deepEqual(exported.qrParts, firstAndSecond[0].qrParts)
  const trust = {key: statusKey, scope: statusOptions.scope, minimumRevision: 1, maxAgeMs: 60000, now}
  const verify = (evidence, clock) => verifyEmploymentHistory([evidence], {
    subjectReference: request.subjectReference, selectedVersions: [version], async resolveTrust() {return {...trust, now: clock}},
  }, crypto)
  assert.equal((await verify(exported, now)).status, 'verified')
  assert.equal((await verify(exported, now + 60000)).entries[0].status, 'trust-stale')
  if (process.env.ANTIFRAUD_TEST_EMPLOYMENT_PRINT_SCANS === 'true') {
    const letter = await reopened.issuer.exportOffline(request, version, 'letter')
    await verifyPrintedEmployment(contractEntry, request.subjectReference, trust,
      [['a4', 210, 297, exported], ['letter', 215.9, 279.4, letter]])
  }
  signingOnline = true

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
  assert.notEqual(corrected.version, version)
  assert.equal(await reopened.issuer.exportOffline(request, version), undefined)
  assert.equal(JSON.parse(Buffer.from(corrected.attestation)).endDate, '2024-04-01')
  assert.equal(await correctionWriter.records.replaceReview(2, {state: 'withdrawn',
    relationshipReference: request.relationshipReference}), 3)
  assert.equal(await reopened.issuer.issue(request), undefined)
  assert.equal(await reopened.issuer.exportOffline(request, corrected.version), undefined)

  const raw = await reopened.vault.listContainersInSection(hostScope + '__documents', 'reviewed_employment')
  assert.equal(raw.length, 3)
  for (const row of raw) {
    const stored = JSON.stringify(row)
    assert.doesNotMatch(stored, /former-worker|closed-employment|wallet-a|2024-04-01|detachedProof/u)
    assert.match(row.id, /^[a-f0-9]{64}$/u)
  }
})


async function verifyPrintedEmployment(contractEntry, subjectReference, trust, layouts) {
  const directory = await mkdtemp(join(tmpdir(), 'af-printed-employment-'))
  const decoder = fileURLToPath(new URL('../examples/offline/read-qr-faces.swift', import.meta.url))
  const sandbox = '(version 1)(allow default)(deny network*)'
  const program = `
    const {verifyEmploymentHistory, CryptographyService} = await import(process.argv[1]);
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    const {attestation, qrParts, snapshot, subjectReference, version, trust} = JSON.parse(Buffer.concat(chunks));
    const unavailable = () => {throw new Error('No signing in the verifier.');};
    const crypto = new CryptographyService({getRandomBytes: unavailable, digestString: unavailable, randomUUID: unavailable});
    const result = await verifyEmploymentHistory([{
      attestation: Buffer.from(attestation, 'base64'), qrParts,
      snapshot: {bytes: Buffer.from(snapshot.bytes, 'base64'), proof: snapshot.proof},
    }], {subjectReference, selectedVersions: [version], async resolveTrust() {return trust;}}, crypto);
    console.log(JSON.stringify(result));
  `
  try {
    for (const [paper, width, height, evidence] of layouts) {
      const pdf = join(directory, paper + '.pdf')
      await writeFile(pdf, evidence.annex, {mode: 0o600})
      const dpi = 203
      const half = Math.floor(width * dpi / 25.4 / 2)
      const rows = Math.floor(height * dpi / 25.4)
      const images = [0, half].map((x, index) => {
        const name = join(directory, paper + '-' + index)
        execFileSync('pdftoppm', ['-r', String(dpi), '-f', '1', '-l', '1', '-singlefile',
          '-x', String(x), '-y', '0', '-W', String(half), '-H', String(rows), '-png', pdf, name])
        return name + '.png'
      })
      const scans = spawnSync('/usr/bin/sandbox-exec', ['-p', sandbox, '/usr/bin/swift', decoder, ...images],
        {encoding: 'utf8', stdio: ['ignore', 'ignore', 'ignore', 'pipe'], timeout: 60000})
      assert.equal(scans.status, 0)
      const qrParts = JSON.parse(scans.output[3])
      assert.deepEqual(qrParts, evidence.qrParts)
      const verify = parts => {
        const result = execFileSync('/usr/bin/sandbox-exec',
          ['-p', sandbox, process.execPath, '--input-type=module', '--eval', program, contractEntry],
          {encoding: 'utf8', input: JSON.stringify({subjectReference, trust, version: evidence.version, qrParts: parts,
            attestation: Buffer.from(evidence.attestation).toString('base64'),
            snapshot: {bytes: Buffer.from(evidence.snapshot.bytes).toString('base64'), proof: evidence.snapshot.proof}})})
        return JSON.parse(result)
      }
      assert.equal(verify(qrParts).status, 'verified')
      assert.equal(verify(qrParts.slice(0, 1)).entries[0].status, 'proof-invalid')
    }
  } finally {
    await rm(directory, {recursive: true, force: true})
  }
}
