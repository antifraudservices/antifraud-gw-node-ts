// Flow contract: a SOS tenant signs its exact workforce approval request. The mounted Antifraud authority verifies the tenant, wallet and qualification, reserves replay keys in Firestore and signs a short-lived receipt. The SOS client pins its issuer and verifies the qualification over TLS.
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {createHash, createPublicKey, randomBytes, randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {createServer} from 'node:https'
import {createRequire} from 'node:module'
import {tmpdir} from 'node:os'
import {isAbsolute, join} from 'node:path'
import {getCACertificates, setDefaultCACertificates} from 'node:tls'
import {pathToFileURL} from 'node:url'
import {Firestore} from '@google-cloud/firestore'
import {toJwkThumbprintSha256Urn} from 'antifraud-data-utils-ts/jwk-thumbprints'
import {createConfiguredAntifraudServer, reviewedWalletApprovalPath} from '../../dist/index.js'
import {FirestorePresentationReplayStore} from '../../dist/firestore-presentation-replay-store.js'

export async function openSosQualificationHandoff(t, modulePath, {gateway, crypto, request, employee}) {
  assert.ok(isAbsolute(modulePath), 'Select the compiled SOS review client by absolute path.')
  assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '', /^127\.0\.0\.1:[0-9]+$/u)
  const {createReviewedWalletAuthority, readReviewedWalletAuthority} = await import(pathToFileURL(modulePath).href)
  const directory = await mkdtemp(join(tmpdir(), 'af-sos-qualification-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const keyPath = join(directory, 'tls.key')
  const certificatePath = join(directory, 'tls.pem')
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', keyPath, '-out', certificatePath], {stdio: 'ignore'})
  const cert = await readFile(certificatePath, 'utf8')
  const authorities = getCACertificates('default')
  setDefaultCACertificates([...authorities, cert])
  t.after(() => setDefaultCACertificates(authorities))
  const sourceKey = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const receiptKey = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const holderKey = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  t.after(() => [sourceKey, receiptKey, holderKey].forEach(key => key.secretKeyBytes.fill(0)))
  const compact = async (key, claims) => crypto.jwsToCompact(await crypto.signDataJws(claims,
    {alg: 'ML-DSA-65', kid: key.publicJWKey.kid}, key.secretKeyBytes))
  const tenantDid = 'did:web:example.invalid:sos-provider'
  const issuer = 'did:web:example.invalid:antifraud-qualification-authority'
  const profile = {configurationId: 'employer-qualification', vct: 'https://example.invalid/employer-qualification'}
  const registeredEmployee = {tenantDid, employeeId: 'employee:registered', clientId: 'client:sos',
    actorDid: request.holderReference}
  const walletKeyThumbprint = toJwkThumbprintSha256Urn(holderKey.publicJWKey)
  const wallet = {tenantDid, employeeId: registeredEmployee.employeeId, holderReference: registeredEmployee.actorDid,
    clientId: registeredEmployee.clientId, configurationId: profile.configurationId, active: true,
    employerOrganizationReference: request.employerOrganizationReference, evidenceId: request.evidenceId,
    employmentReference: employee.employmentReference, walletKeyThumbprint}
  const tenant = {tenantDid, active: true, employerOrganizationReference: request.employerOrganizationReference,
    configurations: {[profile.configurationId]: 'qualification'}, jwks: {keys: [sourceKey.publicJWKey]}}
  const database = new Firestore({projectId: 'gudi-sos-review-handoff'})
  t.after(() => database.terminate())
  const prefix = 'local_review_' + randomUUID().replaceAll('-', '') + '_'
  let configured
  const https = createServer({key: await readFile(keyPath), cert},
    (incoming, outgoing) => configured.server.emit('request', incoming, outgoing))
  https.listen(0, '127.0.0.1')
  await once(https, 'listening')
  t.after(() => new Promise(resolve => {
    https.close(resolve)
    https.closeAllConnections()
  }))
  const endpoint = 'https://127.0.0.1:' + https.address().port + reviewedWalletApprovalPath
  configured = await createConfiguredAntifraudServer({
    ANTIFRAUD_RUNTIME: 'reviewed-wallet-authority',
    ANTIFRAUD_NETWORK_KIND: 'local-network', ANTIFRAUD_TEST_NETWORK_ENABLED: 'true',
    ANTIFRAUD_REVIEWED_WALLET_ENDPOINT: endpoint, ANTIFRAUD_REVIEWED_WALLET_SOURCE_MODULE: '/trusted/qualification-fixture.mjs',
    ANTIFRAUD_REVIEWED_WALLET_SIGNER_JSON: JSON.stringify({issuer, kid: receiptKey.publicJWKey.kid}),
  }, {
    async openSource() {
      return {authority: {kind: 'fabric', readTenant: async id => id === tenantDid ? tenant : undefined,
        readWallet: async () => wallet}, evidence: gateway, close: async () => {}}
    },
    async openManaged() {
      return {replay: new FirestorePresentationReplayStore(database, prefix),
        signReceipt: claims => compact(receiptKey, claims), cryptography: crypto, close: async () => {}}
    },
  })
  t.after(() => configured.close())
  const config = readReviewedWalletAuthority({PROFESSIONAL_WALLET_REVIEW_AUTHORITY_JSON: JSON.stringify({
    tenantDid, issuer, endpoint, jwks: {keys: [receiptKey.publicJWKey]}, reviewedQualification: profile,
  })})
  const {reviewedQualification} = createReviewedWalletAuthority(config, {cryptography: crypto,
    sign: async (_employee, claims) => compact(sourceKey, claims),
  })
  const readApproval = (changes = {}) => reviewedQualification.readApproval({...registeredEmployee, ...changes})
  const localTls = {key: await readFile(keyPath), cert}
  const issuerRoutes = await openSosWalletIssuer(t, modulePath, {...localTls,
    crypto, directory, registeredEmployee, reviewedQualification, holderKey})
  return {readApproval, walletKeyThumbprint, localTls: {...localTls, certificatePath}, ...issuerRoutes, async checkDurableAdmission() {
    const replay = await database.collection(prefix + 'presentation_replay').get()
    assert.ok(replay.size >= 2, 'The authority must durably reserve the assertion and nonce.')
    assert.equal(replay.docs.every(row => Object.keys(row.data()).sort().join(',') === 'deleteAfter,expiresAt'), true)
  }}
}

async function openSosWalletIssuer(t, modulePath, {key, cert, crypto, directory, registeredEmployee, reviewedQualification, holderKey}) {
  const build = new URL('../', pathToFileURL(modulePath))
  const load = relative => import(new URL(relative, build).href)
  const require = createRequire(modulePath)
  const express = require('express')
  const {HealthcareActorRoles} = require('sos-data-utils-ts/healthcare-roles')
  const {EudiVerifierClient} = await import(require.resolve('antifraud-sdk-node-ts'))
  const [
    {ProfessionalWalletIssuanceManager}, {createProfessionalWalletRouter}, {createMemoryWalletOfferStore},
    {ReplayProtectionStoreMem}, {VaultMemRepository}, {KmsService}, {TenantsCacheManager}, {AdapterCryptoSdkNode},
  ] = await Promise.all([
    load('managers/ProfessionalWalletIssuanceManager.js'), load('routes/professional-wallet.js'),
    load('adapters/professional-wallet-offer-store-mem.js'), load('adapters/replay-protection-store.js'),
    load('database/repositories/vault/vault.mem.repository.js'), load('services/KmsService.js'),
    load('managers/TenantsCacheManager.js'), load('gdc-backend-utils-node/adapters/node/crypto.js'),
  ])
  const app = express().use(express.json()).use(express.urlencoded({extended: false}))
  const server = createServer({key, cert}, app)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(resolve => {
    server.close(resolve)
    server.closeAllConnections()
  }))
  const apiBase = 'https://127.0.0.1:' + server.address().port
  const profile = {tenantId: 'sos-training-fixture', jurisdiction: 'CA', sector: 'health-care',
    configurationId: 'employee', credentialSigningAlgorithm: 'ML-DSA-65', vct: apiBase + '/types/employee'}
  const tenantVaultId = profile.sector + '_' + profile.tenantId
  const repository = new VaultMemRepository()
  const tenantsCache = new TenantsCacheManager(repository, () => kms, profile.tenantId)
  const kms = new KmsService(new (require('antifraud-data-utils-ts/cryptography').CryptographyService)(new AdapterCryptoSdkNode()), tenantsCache)
  await kms.init()
  await kms.provisionKeys(tenantVaultId)
  const root = '/' + profile.tenantId + '/cds-CA/v1/health-care/identity/openid/wallet'
  const clock = () => Math.floor(Date.now() / 1000)
  const signer = await kms.getPublicVerificationKey(tenantVaultId, 'ML-DSA-65', 'vc_sign')
  const issuerCertificates = await certifyWalletKey(directory, signer)
  const qualification = {...reviewedQualification, credentialSigningAlgorithm: 'ML-DSA-65',
    holderProofAlgorithms: ['ML-DSA-65']}
  const walletIssuer = apiBase + root
  const verifier = mountTrainingVerifier(app, {crypto, apiBase, walletIssuer, signer, issuerCertificates, qualification, clock})
  const presentationVerifier = new EudiVerifierClient({baseUrl: apiBase})
  const approvedProfiles = new Set()
  const manager = new ProfessionalWalletIssuanceManager({repository, kms, replay: new ReplayProtectionStoreMem(),
    reviewedQualification, presentationVerifier, async verify(input) {
      assert.equal(input.tenantDid, registeredEmployee.tenantDid)
      assert.equal(input.clientId, registeredEmployee.clientId)
      assert.ok(approvedProfiles.has(input.presentation), 'Only the synthetic enrolled SOS employee enters the review.')
      return {...registeredEmployee, role: HealthcareActorRoles.GeneralistMedicalPractitioner,
        expiresAt: clock() + 60, presentationId: input.presentation}
    }})
  app.use(createProfessionalWalletRouter({profile, apiBase, publicOrigin: apiBase, secret: randomBytes(32),
    issuerCertificates, store: createMemoryWalletOfferStore(), manager, reviewedQualification: qualification,
    presentation: {start: manager.startPresentation.bind(manager), check: manager.checkPresentation.bind(manager)},
    tenants: {isTenantOperational: async () => true, getTenantDid: async () => registeredEmployee.tenantDid}}))
  const post = (path, value, headers = {}) => {
    const form = value instanceof URLSearchParams
    return fetch(apiBase + root + path, {method: 'POST', headers: {
      'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json', ...headers,
    }, body: form ? value : JSON.stringify(value)})
  }
  const proofKey = ({publicJWKey: {kty, alg, pub}}) => ({kty, alg, pub})
  async function json(response, status) {
    assert.equal(response.status, status, await response.clone().text())
    return response.json()
  }
  const present = reference => {
    const presentation = randomUUID()
    approvedProfiles.add(presentation)
    return post('/_present', {client_id: registeredEmployee.clientId, vp_token: presentation,
      credential_configuration_id: qualification.configurationId, ...(reference && {reference})})
  }
  return {
    async preparePresentation(credential) {
      const started = await json(await present(), 201)
      assert.deepEqual(await json(await present(started.reference), 200), {outcome: 'pending'})
      const {nonce, transactionId} = verifier.request(started.requestUri)
      const binding = crypto.jwsToCompact(await crypto.signDataJws({
        aud: started.clientId, nonce, iat: clock(), sd_hash: createHash('sha256').update(credential, 'ascii').digest('base64url'),
      }, {alg: 'ML-DSA-65', typ: 'kb+jwt'}, holderKey.secretKeyBytes))
      verifier.submit(transactionId, credential + binding)
      return () => present(started.reference)
    },
    async prepareRedemption(wallet = holderKey) {
      const presentation = randomUUID()
      approvedProfiles.add(presentation)
      const prepared = await json(await post('/_authorize', {client_id: registeredEmployee.clientId,
        vp_token: presentation, credential_configuration_id: qualification.configurationId}), 201)
      const offer = await json(await fetch(prepared.offerUri), 200)
      assert.deepEqual(offer.credential_configuration_ids, [qualification.configurationId])
      const grantType = 'urn:ietf:params:oauth:grant-type:pre-authorized_code'
      const token = await json(await post('/token', new URLSearchParams({grant_type: grantType,
        'pre-authorized_code': offer.grants[grantType]['pre-authorized_code'], tx_code: prepared.transactionCode})), 200)
      const nonce = await json(await post('/nonce', {}), 200)
      const proof = crypto.jwsToCompact(await crypto.signDataJws({nonce: nonce.c_nonce, aud: offer.credential_issuer,
        iat: clock()}, {alg: 'ML-DSA-65', typ: 'openid4vci-proof+jwt', jwk: proofKey(wallet)}, wallet.secretKeyBytes))
      return () => post('/credential', {credential_configuration_id: qualification.configurationId, proofs: {jwt: [proof]}},
        {authorization: 'Bearer ' + token.access_token})
    },
    async verifyIssuedQualification(response, expectedIssuer) {
      const issued = await json(response, 200)
      const [jws, disclosure, tail] = issued.credentials[0].credential.split('~')
      assert.equal(tail, '')
      assert.equal(await crypto.verifyJws(jws, signer), true)
      const {payload} = crypto.parseCompactJws(jws)
      assert.equal(payload.iss, walletIssuer)
      assert.equal(payload.vct, qualification.vct)
      assert.deepEqual(payload.cnf, {jwk: proofKey(holderKey)})
      assert.deepEqual(payload._sd, [createHash('sha256').update(disclosure).digest('base64url')])
      const [, claim, value] = JSON.parse(Buffer.from(disclosure, 'base64url').toString())
      assert.equal(claim, 'hasCredential')
      assert.equal(value.publisher['@id'], expectedIssuer)
      assert.equal(value['@type'], 'EducationalOccupationalCredential')
      assert.equal(Object.hasOwn(payload, claim), false)
      return issued.credentials[0].credential
    },
  }
}


async function certifyWalletKey(directory, signer) {
  const openssl = (...args) => execFileSync('openssl', args, {cwd: directory, stdio: ['ignore', 'pipe', 'pipe']})
  openssl('req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
    '-subj', '/CN=Training wallet fixture trust anchor', '-addext', 'basicConstraints=critical,CA:TRUE',
    '-days', '1', '-keyout', 'wallet-ca.key', '-out', 'wallet-ca.pem')
  const issuerKey = createPublicKey({key: signer, format: 'jwk'})
  await writeFile(join(directory, 'wallet-issuer.pem'), issuerKey.export({type: 'spki', format: 'pem'}))
  await writeFile(join(directory, 'wallet-issuer.ext'),
    'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=IP:127.0.0.1\n')
  const leaf = openssl('x509', '-new', '-force_pubkey', 'wallet-issuer.pem', '-CA', 'wallet-ca.pem', '-CAkey', 'wallet-ca.key',
    '-subj', '/CN=Training wallet fixture issuer', '-extfile', 'wallet-issuer.ext', '-set_serial', '1', '-days', '1', '-outform', 'DER')
  return {certificateChain: [leaf.toString('base64')],
    trustAnchor: openssl('x509', '-in', 'wallet-ca.pem', '-outform', 'DER').toString('base64')}
}

// Local relying party pins the tenant issuer. The actual Gateway SDK independently verifies the holder proof.
function mountTrainingVerifier(app, {crypto, apiBase, walletIssuer, signer, issuerCertificates, qualification, clock}) {
  const challenges = new Map()
  const clientId = 'x509_hash:training-fixture'
  app.post('/ui/presentations', (request, response) => {
    assert.deepEqual(request.body.dcql_query, {credentials: [{id: qualification.configurationId, format: 'dc+sd-jwt',
      meta: {vct_values: [qualification.vct]}, require_cryptographic_holder_binding: true}]})
    assert.match(request.body.nonce, /^[A-Za-z0-9_-]{43}$/u)
    const transactionId = randomUUID()
    challenges.set(transactionId, {nonce: request.body.nonce})
    return response.json({transaction_id: transactionId, client_id: clientId,
      request_uri: apiBase + '/training-verifier/request/' + transactionId, request_uri_method: 'get'})
  })
  app.get('/ui/presentations/:transactionId', async (request, response) => {
    const {presentation} = challenges.get(request.params.transactionId) ?? {}
    if (!presentation) return response.status(400).json({error: 'PresentationNotSubmitted'})
    const [jws, disclosure, binding] = presentation.split('~')
    const header = JSON.parse(Buffer.from(jws.split('.')[0], 'base64url').toString('utf8'))
    const {payload} = crypto.parseCompactJws(jws)
    const digest = createHash('sha256').update(disclosure, 'ascii').digest('base64url')
    if (!binding || header.alg !== 'ML-DSA-65' || header.typ !== 'dc+sd-jwt'
      || header.x5c?.[0] !== issuerCertificates.certificateChain[0] || payload._sd?.[0] !== digest
      || payload.iss !== walletIssuer || payload.vct !== qualification.vct || payload.exp <= clock()
      || !await crypto.verifyJws(jws, signer)) {
      return response.json({error: 'access_denied'})
    }
    return response.json({vp_token: {[qualification.configurationId]: [presentation]}})
  })
  return {
    request(requestUri) {
      const transactionId = new URL(requestUri).pathname.split('/').at(-1)
      const challenge = challenges.get(transactionId)
      assert.ok(challenge)
      return {transactionId, nonce: challenge.nonce}
    },
    submit(transactionId, presentation) {
      const challenge = challenges.get(transactionId)
      assert.ok(challenge)
      challenge.presentation = presentation
    },
  }
}
