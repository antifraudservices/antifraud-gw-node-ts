// Flow contract:
// 1. An enrolled employer stores a dated approval in its protected Vault scope.
// 2. Two independent Gateway adapters issue the same approved proof concurrently, then reopen it after closing the writers.
// 3. A correction wins atomically over issuance between signing and commit.
// 4. The former revision, a withdrawn wallet and a foreign employer's Vault scope cannot issue.
// 5. After reopening, export the issued proof with a separately signed status.
// 6. With printed verification enabled, decode both A4 and Letter faces at 203 dpi
//    and verify the scanned proof and status in a process with network denied.
// 7. Retrieve the exact package through the registered encrypted POST exchange.
//    Reject an unapproved wallet and cached replies or chunks after withdrawal.
//    An existing employment relationship cannot be reassigned to a new holder.
// 8. With the exact Node SDK package installed, retrieve and verify the package
//    through its same-origin Personal BFF, then deny a fresh request after correction.
// 9. In the real Personal portal, download the Letter annex and signed package
//    over the same registered POST transport. A foreign wallet cannot download.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync, randomBytes, randomUUID, sign as signJwt} from 'node:crypto'
import {execFileSync, spawnSync} from 'node:child_process'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {once} from 'node:events'
import {createServer, request as httpsRequest} from 'node:https'
import {createServer as createHttpServer} from 'node:http'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import test from 'node:test'
import {fileURLToPath, pathToFileURL} from 'node:url'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import * as gateway from '../dist/index.js'
import {prepareApprovedEmployment} from '../dist/reviewed-employment-issuance.js'
import {createHealthInvoiceCustody} from './helpers/registered-health-invoice-custody.mjs'
import {withRegisteredDocumentPortal} from './helpers/registered-document-portal-browser.mjs'
import {EncryptedInvoiceCommunicationExchange} from '../dist/encrypted-invoice-communication-exchange.js'
import {createInvoiceOfflineExports, offlineExportChunkSize} from '../dist/invoice-offline-exports.js'
import {createVaultOfflineExportDocuments} from '../dist/vault-invoice-offline-exports.js'
import {createVaultInvoiceCommunicationJobs} from '../dist/vault-invoice-communication-jobs.js'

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
  const wrongHolder = {...reviewed, subjectReference: 'urn:example:different-worker',
    holderKeyIds: ['urn:example:different-wallet']}
  assert.equal(await second.records.replaceReview(1, wrongHolder), undefined)
  assert.equal(await first.issuer.issue({...request, subjectReference: wrongHolder.subjectReference,
    holderKeyId: wrongHolder.holderKeyIds[0]}), undefined)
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
  const delivery = await exerciseRegisteredDelivery(t, {vault: reopened.vault, hostScope, keys, crypto,
    issuer: reopened.issuer, request, version, verify})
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
  await delivery.expectWithdrawal()
  assert.equal(JSON.parse(Buffer.from(corrected.attestation)).endDate, '2024-04-01')
  assert.equal(await correctionWriter.records.replaceReview(2, {state: 'withdrawn',
    relationshipReference: request.relationshipReference}), 3)
  assert.equal(await reopened.issuer.issue(request), undefined)
  assert.equal(await reopened.issuer.exportOffline(request, corrected.version), undefined)
  assert.equal(await reopened.records.replaceReview(3, wrongHolder), undefined)
  assert.equal(await reopened.records.replaceReview(3, reviewed), 4)

  const raw = await reopened.vault.listContainersInSection(hostScope + '__documents', 'reviewed_employment')
  assert.equal(raw.length, 3)
  for (const row of raw) {
    const stored = JSON.stringify(row)
    assert.doesNotMatch(stored, /former-worker|different-worker|closed-employment|wallet-a|different-wallet|2024-04-01|detachedProof/u)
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


async function exerciseRegisteredDelivery(t, {vault, hostScope, keys, crypto, issuer, request, version, verify}) {
  const capability = 'employment:export-evidence'
  const actor = {tenantId: 'tenant:holder', organizationReference: 'org:holder', employeeReference: 'holder:controller',
    assignmentReference: 'assignment:personal', active: true, groupReferences: ['group:personal'], capabilities: [capability]}
  const foreign = {...actor, tenantId: 'tenant:foreign'}
  const clientId = 'wallet-personal'
  const bindings = await createHealthInvoiceCustody(crypto)
  const wallet = await bindings({subject: 'holder-employment', clientId})
  const foreignWallet = await bindings({subject: 'foreign-employment', clientId})
  const tokenKeys = generateKeyPairSync('rsa', {modulusLength: 2048})
  const now = Math.floor(Date.now() / 1000)
  const tokenIssuer = 'https://example.invalid/holder-token-authority'
  const audience = 'urn:example:antifraud-personal'
  const token = (subject, scope = capability) => {
    const unsigned = [{alg: 'RS256', typ: 'at+jwt', kid: 'wallet-token-authority'},
      {iss: tokenIssuer, aud: audience, sub: subject, jti: 'session:' + subject, client_id: clientId, scope, iat: now, exp: now + 120}]
      .map(value => Buffer.from(JSON.stringify(value)).toString('base64url')).join('.')
    return unsigned + '.' + signJwt('sha256', Buffer.from(unsigned), tokenKeys.privateKey).toString('base64url')
  }
  const jwks = {keys: [{...tokenKeys.publicKey.export({format: 'jwk'}), kid: 'wallet-token-authority', alg: 'RS256'}]}
  const auth = gateway.createDocumentAccessTokenResolvers({
    source: {issuer: tokenIssuer, audience, clients: [clientId], jwks},
    recipient: {issuer: tokenIssuer, audience: 'urn:example:recipient', clients: ['recipient-client'], jwks},
    async resolveRecipient() {return undefined},
    now: () => now,
    async resolveSource(binding) {return binding.subject === 'holder' ? actor : binding.subject === 'foreign' ? foreign : undefined},
  })
  const store = createInvoiceOfflineExports(createVaultOfflineExportDocuments(vault, hostScope), keys, 'employment')
  const exchange = new EncryptedInvoiceCommunicationExchange({
    jobs: createVaultInvoiceCommunicationJobs(vault, hostScope),
    verification: {async executeCommunicationBatch() {assert.fail('Employment evidence must not use invoice verification.')}},
    employmentEvidence: {
      store,
      async resolveSelection(principal, binding, selected) {
        if (principal.tenantId === actor.tenantId && binding.clientId === clientId
          && binding.enrollmentVersion === wallet.enrollment.enrollmentVersion && selected === version) return {request, issuer}
      },
    },
    async authenticate(credential) {
      const admitted = await auth.resolveSourceAuthorization(credential)
      if (!admitted) return
      return {...(admitted.actor.tenantId === actor.tenantId ? wallet.enrollment : foreignWallet.enrollment),
        actor: admitted.actor, clientId}
    },
  })

  const directory = await mkdtemp(join(tmpdir(), 'employment-registered-transport-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const cert = join(directory, 'cert.pem')
  const key = join(directory, 'key.pem')
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], {stdio: 'ignore'})
  const ca = await readFile(cert)
  const handler = gateway.createAntifraudGatewayHttpHandler({invoiceCommunications: exchange, resolveActor: auth.resolveActor})
  const server = createServer({cert: ca, key: await readFile(key)}, handler)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve())))
  const send = (credential, envelope, result = false) => new Promise((resolve, reject) => {
    const outbound = httpsRequest({hostname: '127.0.0.1', port: server.address().port, ca, method: 'POST',
      path: '/v1/didcomm/communications' + (result ? '/_result' : ''),
      headers: {authorization: 'Bearer ' + credential, 'content-type': 'application/json'}}, response => {
      const body = []
      response.on('data', bytes => body.push(bytes))
      response.on('end', () => resolve({status: response.statusCode, text: Buffer.concat(body).toString()}))
    })
    outbound.on('error', reject)
    outbound.end(JSON.stringify({request: envelope}))
  })
  const envelope = (transport, meta, selected = version) => {
    const id = randomUUID()
    const attachment = randomUUID()
    return transport.seal({id, thid: id, body: {data: [{type: 'Communication', id: randomUUID(),
      relationships: {operationDocument: {data: {type: 'Attachment', id: attachment}}}}]},
    attachments: [{id: attachment, media_type: 'application/vnd.api+json', data: {json: {data: [
      {type: 'EmploymentAttestation', id: selected, meta},
    ]}}}]})
  }
  const access = token('holder')
  const prepare = {request: {method: 'POST', operation: 'prepare-employment-evidence'}, paper: 'a4'}
  const invalid = await envelope(wallet.transport, {...prepare, holderKeyId: 'other-device'})
  assert.equal((await send(access, invalid)).status, 400)
  const requestEnvelope = await envelope(wallet.transport, prepare)
  assert.equal((await send(token('holder', 'document:read-own'), requestEnvelope)).status, 404)
  assert.equal((await send(token('foreign'), await envelope(foreignWallet.transport, prepare))).status, 404)
  assert.equal((await send(access, requestEnvelope)).status, 202)
  const read = await send(access, requestEnvelope, true)
  assert.equal(read.status, 200)
  assert.ok(!read.text.includes(request.subjectReference))
  const sealed = JSON.parse(read.text).response
  const {archive} = (await wallet.transport.openVerifiedReply(sealed)).results[0]
  assert.equal(archive.version, version)
  assert.equal(archive.paper, 'a4')
  assert.equal((await send(access, requestEnvelope)).status, 202)
  assert.equal(JSON.parse((await send(access, requestEnvelope, true)).text).response, sealed)

  const chunks = []
  let lastChunk
  for (let offset = 0; offset < archive.totalBytes; offset += offlineExportChunkSize) {
    lastChunk = await envelope(wallet.transport, {request: {method: 'GET', operation: 'read-employment-evidence'},
      paper: 'a4', exportHandle: archive.handle, offset})
    assert.equal((await send(access, lastChunk)).status, 202)
    const received = await send(access, lastChunk, true)
    assert.equal(received.status, 200)
    const opened = await wallet.transport.openVerifiedReply(JSON.parse(received.text).response)
    const data = opened.body.data[0].meta
    assert.equal(data.artifactId, archive.contentId)
    assert.equal(data.offset, offset)
    chunks.push(Buffer.from(opened.attachments[0].data.base64, 'base64url'))
  }
  const bytes = Buffer.concat(chunks)
  assert.equal(buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest()), archive.contentId)
  const exported = JSON.parse(bytes)
  assert.equal(Buffer.from(exported.annex, 'base64').subarray(0, 5).toString(), '%PDF-')
  const evidence = {attestation: Buffer.from(exported.attestation, 'base64'), qrParts: exported.qrParts,
    snapshot: {bytes: Buffer.from(exported.snapshot.bytes, 'base64'), proof: exported.snapshot.proof}}
  assert.equal((await verify(evidence, Date.parse('2027-01-02T12:00:00Z'))).status, 'verified')
  const sdkEntry = process.env.ANTIFRAUD_TEST_EMPLOYMENT_SDK_ENTRY
  let deliver
  if (sdkEntry) {
    const {createEmploymentEvidenceRoute} = await import(pathToFileURL(sdkEntry).href)
    const portalOrigin = 'https://personal.example.invalid'
    const gatewayEndpoint = 'https://127.0.0.1:' + server.address().port
    const route = createEmploymentEvidenceRoute({portalOrigin, gatewayEndpoint,
      async resolveSession(cookie) {if (cookie === 'session=holder') return {gatewayAccessToken: access}},
      async resolveCommunication(cookie, credential) {if (cookie === 'session=holder' && credential === access) return wallet.transport},
      async fetch(input, init) {
        const url = new URL(input)
        assert.equal(url.origin, gatewayEndpoint)
        assert.equal(init.method, 'POST')
        assert.ok(['/v1/didcomm/communications', '/v1/didcomm/communications/_result'].includes(url.pathname))
        const {request: encrypted} = JSON.parse(init.body)
        const wrapped = await send(new Headers(init.headers).get('authorization').slice(7), encrypted, url.pathname.endsWith('/_result'))
        return new Response(wrapped.status === 202 ? null : wrapped.text, {status: wrapped.status,
          headers: {'content-type': 'application/json'}})
      },
    })
    deliver = () => route(new Request(portalOrigin + '/api/documents/employment', {method: 'POST',
      headers: {origin: portalOrigin, cookie: 'session=holder', 'content-type': 'application/json'},
      body: JSON.stringify({version, paper: 'letter'})}))
    const downloaded = await deliver()
    assert.equal(downloaded.status, 200)
    assert.equal(downloaded.headers.get('cache-control'), 'no-store')
    const bundle = await downloaded.json()
    assert.equal(bundle.version, version)
    assert.deepEqual(Buffer.from(bundle.attestation, 'base64'), evidence.attestation)
    assert.equal((await verify({attestation: Buffer.from(bundle.attestation, 'base64'), qrParts: bundle.qrParts,
      snapshot: {bytes: Buffer.from(bundle.snapshot.bytes, 'base64'), proof: bundle.snapshot.proof}},
    Date.parse('2027-01-02T12:00:00Z'))).status, 'verified')
  }
  const portalRoot = process.env.ANTIFRAUD_TEST_EMPLOYMENT_PORTAL_ROOT
  if (portalRoot) {
    const playwrightModule = process.env.ANTIFRAUD_TEST_PLAYWRIGHT_MODULE
    assert.ok(playwrightModule, 'Set the Playwright entry point for the registered browser journey.')
    const localGateway = createHttpServer(handler).listen(0, '127.0.0.1')
    await once(localGateway, 'listening')
    try {
      const fixture = {playwrightModule, gateway: 'http://127.0.0.1:' + localGateway.address().port, actors: {
        holder: {credential: () => access, custody: wallet},
        foreign: {credential: () => token('foreign'), custody: foreignWallet},
      }}
      const route = '/api/documents/employment'
      await withRegisteredDocumentPortal(portalRoot, fixture, route, async ({open, act, download}) => {
        const page = await open('holder')
        await page.getByLabel('Credential reference').fill(version)
        await page.getByLabel('Paper size').selectOption('letter')
        const bundle = JSON.parse(await download(page, page.getByRole('button', {name: 'Download employment evidence'})))
        assert.equal(bundle.version, version)
        assert.deepEqual(Buffer.from(bundle.attestation, 'base64'), evidence.attestation)
        assert.equal((await verify({attestation: Buffer.from(bundle.attestation, 'base64'), qrParts: bundle.qrParts,
          snapshot: {bytes: Buffer.from(bundle.snapshot.bytes, 'base64'), proof: bundle.snapshot.proof}},
        Date.parse('2027-01-02T12:00:00Z'))).status, 'verified')
        const [annexResponse, annex] = await Promise.all([
          page.waitForResponse(response => new URL(response.url()).pathname === route && response.request().method() === 'POST'),
          download(page, page.getByRole('button', {name: 'Download printable annex'})),
        ])
        assert.deepEqual(annexResponse.request().postDataJSON(), {version, paper: 'letter'})
        assert.equal(annexResponse.headers()['cache-control'], 'no-store')
        assert.deepEqual(annex, Buffer.from((await annexResponse.json()).annex, 'base64'))
        assert.equal(annex.subarray(0, 5).toString(), '%PDF-')
        const denied = await open('foreign')
        await denied.getByLabel('Credential reference').fill(version)
        await act(denied, 'Download employment evidence', 'POST', 404)
        await denied.getByRole('alert').filter({hasText: 'Employment evidence could not be downloaded.'}).waitFor()
      })
    } finally {
      const closed = once(localGateway, 'close')
      localGateway.close()
      localGateway.closeAllConnections()
      await closed
    }
  }
  return {async expectWithdrawal() {
    assert.equal((await send(access, requestEnvelope, true)).status, 404)
    assert.equal((await send(access, lastChunk, true)).status, 404)
    if (deliver) assert.equal((await deliver()).status, 404)
  }}
}
