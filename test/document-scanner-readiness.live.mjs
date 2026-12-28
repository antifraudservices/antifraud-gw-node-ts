// Flow contract:
// 1. Start a real ClamAV daemon with a disposable signature database and private Unix socket.
// 2. Serve the clean original under an authorized holder assignment, and deny a matched synthetic fixture.
// 3. Stop the daemon and verify readiness and both downloads fail closed while Gateway liveness stays healthy.
// 4. Restart the daemon and verify readiness and the exact authorized bytes recover.
import assert from 'node:assert/strict'
import {spawn} from 'node:child_process'
import {createHash, generateKeyPairSync, sign} from 'node:crypto'
import {once} from 'node:events'
import {mkdir, mkdtemp, rm, writeFile} from 'node:fs/promises'
import {join, isAbsolute} from 'node:path'
import {setTimeout as delay} from 'node:timers/promises'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'

test('proves document scan, readiness and restart against real ClamAV', {timeout: 40000}, async t => {
  const executable = process.env.ANTIFRAUD_TEST_CLAMD
  assert.ok(executable && isAbsolute(executable), 'Set ANTIFRAUD_TEST_CLAMD to an absolute ClamAV daemon path.')
  const work = await mkdtemp('/tmp/antifraud-clamd-')
  const signatures = join(work, 'db')
  const socketPath = join(work, 'clam.sock')
  const configPath = join(work, 'clamd.conf')
  const marker = 'ANTIFRAUD-SYNTHETIC-SCAN-QA-X4T59Z'
  const clean = Buffer.from('%PDF-1.4\nSynthetic clean PDF\n%%EOF\n')
  const blocked = Buffer.from('%PDF-1.4\n%' + marker + '\n%%EOF\n')
  await mkdir(signatures, {mode: 0o700})
  await writeFile(join(signatures, 'local.ndb'), 'Antifraud.Local.QA:0:*:' + Buffer.from(marker).toString('hex') + '\n')
  await writeFile(configPath, [
    'Foreground yes', 'DatabaseDirectory ' + signatures, 'LocalSocket ' + socketPath,
    'LocalSocketMode 600', 'MaxThreads 2', 'StreamMaxLength 8M',
  ].join('\n') + '\n')

  let daemon
  let terminated
  let runtime
  async function stopDaemon() {
    if (!daemon) return
    daemon.kill('SIGTERM')
    await terminated
    daemon = undefined
  }
  t.after(async () => {
    try { await runtime?.close() } finally {
      await stopDaemon()
      await rm(work, {recursive: true, force: true})
    }
  })
  async function startDaemon() {
    daemon = spawn(executable, ['--config-file=' + configPath], {stdio: 'ignore'})
    terminated = once(daemon, 'exit').catch(() => undefined)
    const scan = gateway.createClamdDocumentScanner({socketPath, timeoutMs: 250})
    for (let attempt = 0; attempt < 50 && daemon.exitCode === null; attempt++) {
      if (await scan(clean).catch(() => undefined) === 'clean') {
        assert.equal(await scan(blocked), 'infected')
        return
      }
      await delay(100)
    }
    throw new Error('The local ClamAV fixture did not return a clean and blocked verdict.')
  }

  const now = Math.floor(Date.now() / 1000)
  const actor = {tenantId: 'tenant:document-lab', organizationReference: 'org:document-lab',
    employeeReference: 'employee:document-lab', assignmentReference: 'assignment:document-lab',
    groupReferences: ['group:document-lab'], capabilities: ['education:export-booklet'], active: true}
  const issuer = 'https://identity.example.invalid/'
  const audience = 'urn:antifraud:scanner-lab'
  const {privateKey, publicKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
  const jwks = {keys: [{...publicKey.export({format: 'jwk'}), kid: 'scanner-lab', alg: 'RS256'}]}
  const segments = [{typ: 'at+jwt', alg: 'RS256', kid: 'scanner-lab'}, {iss: issuer, aud: audience, sub: actor.employeeReference,
    client_id: 'scanner-lab', jti: 'token:scanner-lab', iat: now, exp: now + 120, scope: 'education:export-booklet'}]
    .map(part => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.')
  const bearer = segments + '.' + sign('sha256', Buffer.from(segments), privateKey).toString('base64url')
  const versionOf = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
  const manifest = Buffer.from('synthetic education credential')
  const selection = versionOf(manifest)
  const index = Buffer.from('synthetic holder selection')
  let original = clean

  await startDaemon()
  runtime = await gateway.createConfiguredAntifraudServer({
    ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/scanner-lab.mjs',
    ANTIFRAUD_DOCUMENT_SCAN_SOCKET: socketPath,
  }, {
    async openDocuments() {
      const artifacts = {async get() {}, async put() {}}
      return {
        artifacts,
        authentication: {
          source: {issuer, audience, clients: ['scanner-lab'], jwks}, async resolveSource() {return actor},
          recipient: {issuer, audience: audience + ':recipient', clients: ['unused-lab'], jwks}, async resolveRecipient() {},
        },
        disclosureRepository: new gateway.InMemoryDocumentDisclosureRepository(),
        async resolveDisclosureRecipient() {},
        linkedDocuments: new gateway.LinkedDocumentManager({repository: new gateway.InMemoryLinkedDocumentRepository(),
          async resolveProvider() {}}),
        educationBooklets: {
          async resolveHolder() {return {...actor, subjectReference: 'subject:scanner-lab'}},
          async list() {return {entries: []}},
          async authorize(_holder, version) {return version === selection},
          async readCredential() {
            return {manifest, originals: [{contentId: versionOf(original), bytes: original}],
              qrParts: ['pqc:/1/2/1234', 'pqc:/2/2/5678'], snapshot: {bytes: index, proof: 'synthetic status'}}
          },
          encodeIndex: () => index,
          async verify() {
            return {status: 'verified', bookletVersion: versionOf(index), entries: [{status: 'verified', credentialVersion: selection}]}
          },
        },
        async close() {},
      }
    },
  })
  runtime.server.listen(0, '127.0.0.1')
  await once(runtime.server, 'listening')
  const origin = 'http://127.0.0.1:' + runtime.server.address().port
  const download = (format = '') => fetch(origin + '/v1/document-index/education-booklets' + format, {
    method: 'POST', headers: {authorization: 'Bearer ' + bearer, 'content-type': 'application/json'},
    body: JSON.stringify({credentialVersions: [selection]}),
  })
  async function confirmClean() {
    const readiness = await fetch(origin + '/readyz')
    assert.equal(readiness.status, 200)
    assert.deepEqual(await readiness.json(), {status: 'ok'})
    const booklet = await download()
    assert.equal(booklet.status, 200)
    assert.equal((await booklet.json()).credentials[0].originals[0].bytes, clean.toString('base64'))
    const annex = await download('?format=proof-annex')
    assert.equal(annex.status, 200)
    assert.equal(Buffer.from(await annex.arrayBuffer()).subarray(0, 5).toString(), '%PDF-')
  }
  await confirmClean()
  original = blocked
  assert.equal((await download()).status, 404)
  assert.equal((await download('?format=proof-annex')).status, 404)
  original = clean
  await stopDaemon()
  const readiness = await fetch(origin + '/readyz')
  assert.equal(readiness.status, 503)
  assert.equal(readiness.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await readiness.json(), {status: 'unavailable'})
  assert.equal((await fetch(origin + '/healthz')).status, 200)
  assert.equal((await download()).status, 404)
  assert.equal((await download('?format=proof-annex')).status, 404)
  await startDaemon()
  await confirmClean()
})
