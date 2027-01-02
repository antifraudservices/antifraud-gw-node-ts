// Flow contract: file the issued SOS wallet credential under the verified holder, verify the training issuer's separate booklet proof, reopen the committed record and export by encrypted POST. A different holder or a revoked source cannot retrieve the version.
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {mkdtemp, rm, writeFile} from 'node:fs/promises'
import {createServer} from 'node:https'
import {tmpdir} from 'node:os'
import {isAbsolute, join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {Firestore} from '@google-cloud/firestore'
import {AntifraudGatewayClient, NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {encodePostQuantumDetachedProofQr} from 'antifraud-data-utils-ts/cryptography'
import {
  buildSha3_384EvidenceContentIdFromDigest, decodeEducationBookletPackage, decodeEducationCredentialManifest, encodeEducationBooklet,
  encodeEducationCredentialManifest, encodeEducationCredentialStatus, verifyEducationBooklet,
} from 'antifraud-data-utils-ts'
import {
  ConfidentialArtifactStore, createAntifraudGatewayHttpHandler, createFirestoreIndexedEducationBookletSource,
  createFirestoreSectionDocumentIndexRepository, FirestoreGatewayDocumentBackend, FirestoreInvoiceCommunicationJobs,
  GatewayDocumentObjectBackend, NamespacedGatewayDocumentStore,
} from '../../dist/index.js'
import {EducationBookletExportManager} from '../../dist/education-booklet-export.js'
import {EncryptedInvoiceCommunicationExchange} from '../../dist/encrypted-invoice-communication-exchange.js'
import {sameFilingOwner} from '../../dist/governed-section-original.js'
import {createInvoiceOfflineExports} from '../../dist/invoice-offline-exports.js'
import {SectionDocumentIndex} from '../../dist/section-document-index.js'
import {createHealthInvoiceCustody} from './registered-health-invoice-custody.mjs'
import {verifyEducationBookletPortal} from './education-booklet-portal-browser.mjs'

const cid = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())

export async function openIssuedQualificationBooklet(t, {credential, qualification, holderReference, issuerKey, crypto, isCurrent, localTls}) {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '', /^127\.0\.0\.1:[0-9]+$/u)
  const holder = {tenantId: 'tenant:antifraud-personal', organizationReference: 'organization:personal-training-index',
    subjectReference: holderReference}
  const actor = {tenantId: holder.tenantId, organizationReference: holder.organizationReference,
    employeeReference: 'actor:personal-training-holder', assignmentReference: 'assignment:training-holder',
    active: true, groupReferences: ['group:education'], capabilities: ['document-section:write', 'education:export-booklet']}
  const foreign = {...actor, tenantId: 'tenant:another-holder'}
  const section = 'education'
  const classification = 'https://schema.org/DigitalDocument'
  const wallet = new NodeManagedWallet()
  await wallet.provision(holder.organizationReference)
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const prefix = 'dev_test_training-' + randomUUID().slice(0, 12) + '__'
  const projectId = 'gudi-sos-training-booklet'
  const bytes = Buffer.from(JSON.stringify({credential}))
  const artifactId = cid(bytes)
  const issuerReference = qualification.issuer.organizationReference
  const manifest = encodeEducationCredentialManifest({qualificationReference: qualification.id,
    subjectReference: holder.subjectReference, issuerReference, type: qualification.type, classification: qualification.code,
    documents: [{role: 'credential-json', mediaType: 'application/json', contentId: artifactId}]})
  const version = cid(manifest)
  const statusKey = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  t.after(() => statusKey.secretKeyBytes.fill(0))
  const sign = async (key, value) => {
    const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: key.publicJWKey.kid, b64: false, crit: ['b64']})).toString('base64url')
    const signature = await crypto.signBytes(Buffer.concat([Buffer.from(header + '.'), value]), key.secretKeyBytes, 'ML-DSA-65')
    return header + '..' + Buffer.from(signature).toString('base64url')
  }
  const qrParts = encodePostQuantumDetachedProofQr(await sign(issuerKey, manifest))
  const scope = 'trust:local-training-status'
  const issuedAt = Date.now()
  async function snapshot(status, revision) {
    const bytes = encodeEducationCredentialStatus(version, {scope, issuerReference, status, revision, issuedAt,
      validUntil: issuedAt + 300_000, key: issuerKey.publicJWKey})
    return {bytes, proof: await sign(statusKey, bytes)}
  }
  const activeStatus = await snapshot('active', 1)
  const policy = bookletVersion => ({subjectReference: holder.subjectReference, bookletVersion,
    async resolveTrust(issuer, selection) {
      if (issuer !== issuerReference || selection !== version) return
      return {key: statusKey.publicJWKey, scope, now: Date.now(), minimumRevision: 1, maxAgeMs: 300_000}
    },
  })
  const sameHolder = candidate => Object.keys(holder).every(field => holder[field] === candidate[field])
  function open() {
    const db = new Firestore({projectId})
    t.after(() => db.terminate())
    const documents = new NamespacedGatewayDocumentStore(new FirestoreGatewayDocumentBackend(db), prefix)
    const storage = new ConfidentialArtifactStore({objects: new GatewayDocumentObjectBackend(documents), objectPrefix: prefix,
      wallet: {protectArtifact: (owner, data) => wallet.protectArtifactBytes(owner, data),
        unprotectArtifact: (owner, data) => wallet.unprotectArtifactBytes(owner, data)}})
    const sections = new SectionDocumentIndex({repository: createFirestoreSectionDocumentIndexRepository(db, prefix, keys),
      linkedDocuments: {}, artifactsForTenant: storage.forSectionDocuments.bind(storage),
      async resolvePolicy() {return [{id: section, read: true, write: true,
        classifications: [{id: classification, mediaTypes: ['application/json']}]}]}})
    const source = createFirestoreIndexedEducationBookletSource(db, prefix, keys, {
      index: sections,
      resolveFilingActor: async candidate => sameFilingOwner(candidate, holder) ? {...actor,
        capabilities: [...actor.capabilities, 'document-section:read']} : undefined,
      decodeManifest: input => decodeEducationCredentialManifest(input).manifest,
      authorize: async (candidate, requestedVersion, issuer) => sameHolder(candidate) && requestedVersion === version
        && issuer === issuerReference && await isCurrent(),
      resolveProof: async () => ({qrParts, snapshot: activeStatus}),
      encodeIndex: encodeEducationBooklet,
      verify: (input) => verifyEducationBooklet(input, policy(input.bookletVersion), crypto),
    })
    return {db, documents, sections, source}
  }
  const intake = open()
  const original = await intake.sections.upload(actor, section, {documentReference: qualification.id, classification,
    artifactId, bytes, mediaType: 'application/json', fileName: 'credential.json'})
  const filing = {tenantId: holder.tenantId, organizationReference: holder.organizationReference, section, entryId: original.entryId}
  await assert.rejects(intake.source.record({...holder, subjectReference: 'holder:wrong'}, {manifest, filings: [filing]}), {code: 'invalid'})
  assert.equal(await intake.source.record(holder, {manifest, filings: [filing], label: 'Reviewed training'}), version)
  const readback = open()
  const manager = new EducationBookletExportManager({
    resolveHolder: async candidate => candidate.tenantId === holder.tenantId
      && candidate.assignmentReference === actor.assignmentReference ? holder : undefined,
    list: readback.source.list, authorize: readback.source.authorize, readCredential: readback.source.readCredential,
    encodeIndex: encodeEducationBooklet, verify: input => verifyEducationBooklet(input, policy(input.bookletVersion), crypto),
  })
  const clientId = 'client:personal-qualification'
  const {transport, enrollment} = await (await createHealthInvoiceCustody(crypto))({subject: 'booklet-holder', clientId})
  const resolveActor = async token => token === 'booklet-holder' ? actor : token === 'booklet-foreign' ? foreign : undefined
  const exchange = new EncryptedInvoiceCommunicationExchange({
    educationBooklets: manager, educationBookletAnnex: manager,
    educationBookletPackages: {manager, store: createInvoiceOfflineExports(readback.documents, keys, 'education_booklet')},
    jobs: new FirestoreInvoiceCommunicationJobs(readback.db, prefix),
    verification: {async executeCommunicationBatch() {assert.fail('Unexpected invoice verification')}},
    async authenticate(token) {
      const actor = await resolveActor(token)
      return actor ? {...enrollment, actor, clientId} : undefined
    },
  })
  const handler = createAntifraudGatewayHttpHandler({resolveActor, educationBooklets: manager, invoiceCommunications: exchange})
  const requests = []
  const server = createServer({key: localTls.key, cert: localTls.cert}, (req, res) => {
    requests.push([req.method, req.url])
    void handler(req, res)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(resolve => {
    server.close(resolve)
    server.closeAllConnections()
  }))
  const endpoint = 'https://127.0.0.1:' + server.address().port
  const client = token => new AntifraudGatewayClient({baseUrl: endpoint,
    bearerCredential: async () => token, invoiceCommunication: transport})
  const holderClient = client('booklet-holder')
  assert.deepEqual(await holderClient.listEducationBookletItems(), {entries: [{credentialVersion: version,
    qualificationReference: qualification.id, type: qualification.type, label: 'Reviewed training'}]})
  await assert.rejects(client('booklet-foreign').readRegisteredEducationBookletPackage([version]), {status: 404})
  const exported = await holderClient.readRegisteredEducationBookletPackage([version])
  const portable = decodeEducationBookletPackage(exported.bytes)
  assert.deepEqual(Buffer.from(portable.credentials[0].originals[0].bytes), bytes)
  assert.equal(portable.credentials[0].qrParts.length, 2)
  const trust = policy(portable.bookletVersion)
  assert.equal((await verifyEducationBooklet(portable, trust, crypto)).status, 'verified')
  assert.equal((await verifyEducationBooklet(portable, {...trust, subjectReference: 'holder:wrong'}, crypto)).status, 'selection-mismatch')
  const cut = {...portable.credentials[0], qrParts: [qrParts[0]]}
  assert.equal((await verifyEducationBooklet({...portable, credentials: [cut]}, trust, crypto)).entries[0].status, 'proof-incomplete')
  assert.deepEqual(new Set(requests.map(parts => parts.join(' '))),
    new Set(['POST /v1/didcomm/communications', 'POST /v1/didcomm/communications/_result']))
  async function verifyInBrowser(root, playwrightModule, withdraw) {
    assert.ok(isAbsolute(root) && isAbsolute(playwrightModule), 'Select the Personal portal and Playwright by absolute path.')
    const files = await verifyEducationBookletPortal(root, {
      playwrightModule, certificate: localTls.certificatePath, gateway: endpoint, holder: 'booklet-holder', foreign: 'booklet-foreign',
      transport, original: bytes, label: 'Reviewed training', credentialVersion: version, withdraw,
    })
    const decoded = decodeEducationBookletPackage(files.bookletBytes)
    assert.equal((await verifyEducationBooklet(decoded, trust, crypto)).status, 'verified')
    if (process.env.ANTIFRAUD_TEST_QUALIFICATION_PRINTED_QR === 'true') {
      await verifyPrintedBooklet(files, {subjectReference: holder.subjectReference, bookletVersion: portable.bookletVersion,
        issuers: {[issuerReference]: await trust.resolveTrust(issuerReference, version)}})
    }
  }
  return {verifyInBrowser, async verifyWithdrawal() {
    assert.deepEqual(await holderClient.listEducationBookletItems(), {entries: []})
    await assert.rejects(holderClient.readRegisteredEducationBookletPackage([version]), {status: 404})
    const revoked = {...portable.credentials[0], snapshot: await snapshot('revoked', 2)}
    assert.equal((await verifyEducationBooklet({...portable, credentials: [revoked]}, trust, crypto)).entries[0].status, 'credential-revoked')
  }}
}

async function verifyPrintedBooklet({bookletBytes, annexes}, settings) {
  assert.equal(process.platform, 'darwin', 'The printed proof decoder requires macOS.')
  const directory = await mkdtemp(join(tmpdir(), 'af-qualification-printed-'))
  try {
    const policyPath = join(directory, 'policy.json')
    const bookletPath = join(directory, 'booklet.json')
    await writeFile(policyPath, JSON.stringify(settings), {mode: 0o600})
    await writeFile(bookletPath, bookletBytes, {mode: 0o600})
    const cli = fileURLToPath(new URL('../../examples/offline/verify.mjs', import.meta.url))
    const dpi = 203
    const sandbox = '(version 1)(allow default)(deny network*)'
    for (const [paper, width, height] of [['a4', 210, 297], ['letter', 215.9, 279.4]]) {
      const pdf = join(directory, paper + '.pdf')
      await writeFile(pdf, annexes[paper], {mode: 0o600})
      const half = Math.floor(width * dpi / 25.4 / 2)
      const rows = Math.floor(height * dpi / 25.4)
      const faces = [0, half].map((x, index) => {
        const name = join(directory, paper + '-' + index)
        execFileSync('pdftoppm', ['-r', String(dpi), '-f', '1', '-l', '1', '-singlefile',
          '-x', String(x), '-y', '0', '-W', String(half), '-H', String(rows), '-png', pdf, name])
        return name + '.png'
      })
      const verify = images => spawnSync('/usr/bin/sandbox-exec',
        ['-p', sandbox, process.execPath, cli, 'education', policyPath, bookletPath, '--faces', ...images], {encoding: 'utf8'})
      const verified = verify(faces)
      assert.equal(verified.status, 0, verified.stdout + verified.stderr)
      assert.equal(JSON.parse(verified.stdout).status, 'verified')
      const incomplete = verify(faces.slice(0, 1))
      assert.equal(incomplete.status, 1)
      assert.notEqual(JSON.parse(incomplete.stdout).status, 'verified')
    }
  } finally {
    await rm(directory, {recursive: true, force: true})
  }
}
