// Flow contract: the normal Gateway HTTP entry points accept short-lived, correctly purposed OAuth access tokens for an individual controller, a workforce member and an ERP connection. Registered live assignments supply all authority. Stale assignments, wrong audiences, clients, keys and scopes fail before reading a provider. Agreement export requires its own scope and a live grant. An automated invoice workload uses its own audience, exact operation scopes and live service admission. Unapproved provider originals are denied by the configured runtime. Uploaded originals and disclosures bind the exact tenant even if two tenants have the same organization reference. Invalid configured verification keys prevent the document Gateway from opening. An indexed agreement source requires the runtime section index and closes its resources if startup fails. Hosted document intake requires a configured scanner and quota reservation. An education original from a trusted source adapter is scanned before a private download can leave the Gateway. An invoice supplier uses a distinct access token audience and a current supplier admission, scoped to inline or linked delivery. The readiness route performs a bounded clean scan and fails if the named storage probe fails and withholds both scanner and storage diagnostics. Configured invoice Communications bind the authenticated client and current assignment before calling registered custody. Hosted invoice indices require the encrypted index read operation as well as registered custody before enabling document routes. Hosted education booklets require encrypted list, export and printable annex operations before startup, and their direct download route stays unavailable. A successful invoice upload returns evidence of an exact storage reread before publishing the index entry. The portal credential issuer admits only the live browser session with the signed source token claims. Hosted profiles require a scoped storage readiness probe before startup.
// Document startup accepts durable job operations from the storage adapter without a database client.
// A named Firestore runtime uses the exact client created at startup and closes the authority on a mismatched store.
// Hosted invoice settlement keeps reads and receipt recording in the same registered encrypted transport. Startup rejects a partial registration before opening the settlement manager.
// Hosted document-index routes are unavailable regardless of which registered document capabilities the authority supplies.
// A hosted Gateway refuses agreement sources that would expose direct signing, invitation or offline export routes. A configured registered signing and export profile opens without making a request or touching its storage.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync, sign} from 'node:crypto'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {once} from 'node:events'
import {mkdtemp, rm} from 'node:fs/promises'
import {createServer as createSocketServer} from 'node:net'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import test from 'node:test'
import {buildDidCommInlineBinaryAttachment, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {
  ConfidentialArtifactStore, createConfiguredAntifraudServer, createDocumentAccessTokenResolvers, createDocumentPortalSourceIssuer,
  InMemoryGatewayObjectBackend, InMemoryInvoiceDocumentIndexRepository,
  InMemoryDocumentDisclosureRepository, InMemoryLinkedDocumentRepository, LinkedDocumentManager,
} from '../dist/index.js'

const {publicKey, privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
const secondKey = generateKeyPairSync('rsa', {modulusLength: 2048}).privateKey
const jwks = {keys: [{...publicKey.export({format: 'jwk'}), kid: 'auth-1', alg: 'RS256'}]}
const now = 1_800_000_000
const issuer = 'https://issuer.example.invalid/'
const portal = 'https://gateway.example.invalid/document-source'
const erp = 'https://gateway.example.invalid/document-recipient'
const sourceScope = 'document:register document:disclose'
const recipientScope = 'document:retrieve'
const person = {
  tenantId: 'tenant:individual', organizationReference: 'org:individual', employeeReference: 'controller:self',
  assignmentReference: 'assignment:self', active: true, groupReferences: ['group:personal-records'],
  capabilities: ['linked-document:register', 'document-disclosure:manage'],
}
const worker = {...person, tenantId: 'tenant:farm', organizationReference: 'org:farm', employeeReference: 'employee:officer'}
const accountant = {
  tenantId: 'tenant:accountant', organizationReference: 'org:accountant', employeeReference: 'employee:bookkeeper',
  assignmentReference: 'assignment:bookkeeping', roleReference: 'role:bookkeeper', installationReference: 'installation:erpnext',
}
const bytes = Buffer.from('exact original linked file')
const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())

function token(overrides = {}, options = {}) {
  const header = {typ: options.typ ?? 'at+jwt', alg: options.alg ?? 'RS256', kid: options.kid ?? 'auth-1'}
  const payload = {iss: issuer, aud: portal, sub: 'user:individual', client_id: 'portal-personal',
    iat: now - 5, exp: now + 60, jti: 'token:personal', scope: sourceScope, ...overrides}
  const parts = [header, payload].map(value => Buffer.from(JSON.stringify(value)).toString('base64url'))
  const key = options.alg === 'ES256' ? {key: options.key, dsaEncoding: 'ieee-p1363'} : options.key ?? privateKey
  const signature = sign('sha256', Buffer.from(parts.join('.')), key)
  return [...parts, signature.toString('base64url')].join('.')
}

function fixture() {
  const live = {person: true, worker: true, accountant: true, recipientToken: true}
  const lookups = []
  const config = {
    source: {issuer, audience: portal, clients: ['portal-personal', 'portal-professional'], jwks},
    recipient: {issuer, audience: erp, clients: ['erpnext'], jwks},
    now: () => now,
    async resolveSource(binding) {
      lookups.push(binding)
      if (live.person && binding.clientId === 'portal-personal' && binding.subject === 'user:individual'
        && binding.tokenId === 'token:personal') return person
      if (live.worker && binding.clientId === 'portal-professional' && binding.subject === 'user:officer'
        && binding.tokenId === 'token:professional') return worker
    },
    async resolveRecipient(binding) {
      lookups.push(binding)
      if (live.accountant && live.recipientToken && binding.clientId === 'erpnext' && binding.subject === 'user:bookkeeper'
        && binding.tokenId === 'token:erp') return accountant
    },
  }
  const auth = createDocumentAccessTokenResolvers(config)
  return {live, lookups, auth, config}
}

test('issues only an exact signed source credential for an admitted portal session', async () => {
  const {config} = fixture()
  const {tenantId, organizationReference, employeeReference, assignmentReference} = person
  const identity = {tenantId, organizationReference, employeeReference, assignmentReference}
  const session = {subject: 'user:individual', sessionReference: 'session:holder', expiresAt: now + 30,
    identity, scopes: sourceScope.split(' ')}
  const writes = []
  let isLive = true
  let changeClaims = false
  const resolveDocumentSession = createDocumentPortalSourceIssuer({
    source: config.source, clientId: 'portal-personal', now: () => now,
    resolveSession: async cookie => cookie === 'session=holder' ? session : undefined,
    signAccessToken: async claims => token(changeClaims ? {...claims, scope: 'document:read-own'} : claims),
    admitPortalSource: async admission => { writes.push(admission); return isLive },
  })

  assert.equal(await resolveDocumentSession('session=foreign'), undefined)
  changeClaims = true
  assert.equal(await resolveDocumentSession('session=holder'), undefined)
  assert.equal(writes.length, 0)

  changeClaims = false
  const issued = await resolveDocumentSession('session=holder')
  assert.ok(issued?.gatewayAccessToken)
  const {binding, expiresAt, sessionReference, identity: admittedIdentity} = writes[0]
  assert.deepEqual({issuer: binding.issuer, subject: binding.subject, clientId: binding.clientId},
    {issuer, subject: session.subject, clientId: 'portal-personal'})
  assert.ok(binding.tokenId)
  assert.deepEqual({expiresAt, sessionReference, admittedIdentity},
    {expiresAt: session.expiresAt, sessionReference: session.sessionReference, admittedIdentity: identity})

  isLive = false
  assert.equal(await resolveDocumentSession('session=holder'), undefined)
  assert.notEqual(writes[1].binding.tokenId, binding.tokenId)
})

test('rejects bad token purpose, client, key, dates and scopes before delegating', async () => {
  const {auth, lookups} = fixture()
  for (const bearer of [
    token({aud: erp}), token({aud: [portal, erp]}), token({iss: 'https://other.example.invalid/'}),
    token({client_id: 'other'}), token({nbf: now + 1}), token({exp: now}), token({exp: now + 3600}),
    token({scope: 'document:retrieve'}), token({}, {typ: 'JWT'}), token({}, {key: secondKey}),
  ]) assert.equal(await auth.resolveActor(bearer), undefined)
  assert.equal(lookups.length, 0)
  const upload = await auth.resolveActor(token({scope: 'document:register', capabilities: ['controller:admin']}))
  assert.deepEqual(upload.capabilities, ['linked-document:register'])
  assert.equal(upload.organizationReference, person.organizationReference)
  assert.equal(await auth.authenticateRecipient(token({aud: erp, client_id: 'erpnext'})), undefined)
  assert.equal(await auth.resolveActor(token({jti: 'token:revoked'})), undefined)
})

test('restricts invoice supplier tokens to a separate audience and current delivery scopes', async () => {
  const {config} = fixture()
  const audience = 'https://gateway.example.invalid/invoice-delivery'
  const binding = {issuer, subject: 'supplier-service', clientId: 'linked-erp', tokenId: 'supplier-session'}
  const live = {now, capabilities: ['confidential-artifact:write', 'linked-document:register']}
  const lookups = []
  const invoiceSender = {issuer, audience, clients: ['linked-erp'], jwks, async resolveAdmission(value) {
    lookups.push(value)
    if (value.tokenId === binding.tokenId && live.capabilities.length) {
      live.now += live.advance ?? 0
      return {senderReference: 'did:example:supplier', capabilities: live.capabilities}
    }
  }}
  const auth = createDocumentAccessTokenResolvers({...config, now: () => live.now, invoiceSender})
  assert.throws(() => createDocumentAccessTokenResolvers({...config, invoiceSender: {...invoiceSender, audience: portal}}),
    /distinct audiences/)
  const invoice = (overrides = {}, options) => token({aud: audience, sub: binding.subject, client_id: binding.clientId,
    jti: binding.tokenId, scope: 'invoice:deliver-inline', ...overrides}, options)
  for (const rejected of [
    invoice({aud: portal}), invoice({client_id: 'unregistered'}), invoice({scope: sourceScope}),
    invoice({exp: now}), invoice({}, {key: secondKey}),
  ]) assert.equal(await auth.authenticateInvoiceSender(rejected), undefined)
  assert.equal(lookups.length, 0)
  assert.equal(await auth.resolveActor(invoice()), undefined)
  assert.deepEqual(await auth.authenticateInvoiceSender(invoice()), {
    senderReference: 'did:example:supplier', capabilities: ['confidential-artifact:write'],
  })
  assert.deepEqual(lookups, [binding])
  assert.deepEqual(await auth.authenticateInvoiceSender(invoice({scope: 'invoice:deliver-link'})), {
    senderReference: 'did:example:supplier', capabilities: ['linked-document:register'],
  })
  assert.equal(await auth.authenticateInvoiceSender(invoice({jti: 'no-admission'})), undefined)
  live.capabilities = ['linked-document:register']
  assert.equal(await auth.authenticateInvoiceSender(invoice()), undefined)
  live.capabilities = ['confidential-artifact:write']
  live.advance = 61
  assert.equal(await auth.authenticateInvoiceSender(invoice()), undefined)
})

test('intersects distinct agreement publication and export scopes with the live assignment', async () => {
  const {config} = fixture()
  let allowExtraOperations = true
  const auth = createDocumentAccessTokenResolvers({...config, async resolveSource() {
    return {...person, capabilities: ['agreement:sign', ...(allowExtraOperations ? ['agreement:export-offline', 'agreement:invite'] : [])]}
  }})
  const full = token({scope: 'agreement:sign agreement:export-offline'})
  assert.deepEqual((await auth.resolveActor(full)).capabilities, ['agreement:sign', 'agreement:export-offline'])
  assert.deepEqual((await auth.resolveActor(token({scope: 'agreement:invite'}))).capabilities, ['agreement:invite'])
  assert.deepEqual((await auth.resolveActor(token({scope: 'agreement:sign'}))).capabilities, ['agreement:sign'])
  allowExtraOperations = false
  assert.deepEqual((await auth.resolveActor(full)).capabilities, ['agreement:sign'])
  assert.equal(await auth.resolveActor(token({scope: 'agreement:invite'})), undefined)
})

test('real Gateway routes use signed tokens and current account bindings for an individual, employee and ERP', async t => {
  const {config, live} = fixture()
  let upstreamReads = 0
  let withdrawTokenDuringRead = false
  const linkedProviderAuthority = {
    repository: new InMemoryLinkedDocumentRepository(),
    admissions: {async get(selection) {
      if (![person, worker].some(actor => actor.tenantId === selection.tenantId
        && actor.organizationReference === selection.organizationReference)
        || selection.providerReference !== 'provider:portal' || selection.documentReference !== 'document:invoice') return
      return {documentReference: selection.documentReference, revision: 'approved:1', readerReference: 'reader:fixture'}
    }},
    async openReader(selection, reader) {
      assert.equal(reader, 'reader:fixture')
      return {async read(reference) {
        assert.equal(reference, selection.documentReference)
        upstreamReads++
        if (withdrawTokenDuringRead) live.recipientToken = false
        return {bytes, mediaType: 'application/pdf', fileName: 'invoice.pdf'}
      }}
    },
  }
  const environment = {
    STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents',
    ANTIFRAUD_NETWORK_KIND: 'local-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true',
    ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs',
  }
  let closed = 0
  const local = await createConfiguredAntifraudServer(environment, {
    async openDocuments(path, networkKind, persistence) {
      assert.equal(path, '/trusted/documents.mjs')
      assert.equal(networkKind, 'local-network')
      assert.equal(persistence.collectionPrefix, 'dev_test_document-fixture__')
      return {
        authentication: config, linkedProviderAuthority, disclosureRepository: new InMemoryDocumentDisclosureRepository(),
        artifacts: {async get() { throw new Error('This test uses a provider original.') }, async put() {}},
        resolveDisclosureRecipient: async reference => live.accountant && reference === 'recipient:erp' ? accountant : undefined,
        async close() { closed++ },
      }
    },
  })
  assert.equal(local.runtime, 'documents')
  const {server} = local
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    await local.close()
    await local.close()
    assert.equal(closed, 1)
  })
  const base = `http://127.0.0.1:${server.address().port}`
  const request = (path, bearer, method = 'GET', payload) => fetch(base + path, {
    method, headers: {authorization: `Bearer ${bearer}`, ...(payload ? {'content-type': 'application/json'} : {})},
    ...(payload ? {body: JSON.stringify(payload)} : {}),
  })
  const people = [token(), token({sub: 'user:officer', client_id: 'portal-professional', jti: 'token:professional'})]
  const registration = {artifactId, providerReference: 'provider:portal', documentReference: 'document:invoice'}
  assert.equal((await request('/v1/linked-documents', token({scope: 'document:disclose'}), 'POST', registration)).status, 403)
  assert.equal((await request('/v1/linked-documents', people[0], 'POST', {...registration, documentReference: 'document:unapproved'})).status, 404)
  assert.equal(upstreamReads, 0)
  assert.equal((await request('/v1/clearing-house/inbox', people[0])).status, 404)
  const issued = []
  for (const actor of people) {
    assert.equal((await request('/v1/linked-documents', actor, 'POST', registration)).status, 201)
    const grant = await request('/v1/document-disclosures', actor, 'POST', {
      artifactId, recipientReference: 'recipient:erp', expiresAt: now * 1000 + 600_000,
    })
    assert.equal(grant.status, 201)
    issued.push(await grant.json())
  }
  live.worker = false
  assert.equal((await request('/v1/linked-documents', people[1], 'POST', registration)).status, 401)
  const erpBearer = token({aud: erp, sub: 'user:bookkeeper', client_id: 'erpnext', jti: 'token:erp', scope: recipientScope})
  assert.deepEqual((await (await request('/v1/document-disclosures', erpBearer)).json()).items, issued)
  const file = `/v1/document-disclosures/${issued[0].id}/file`
  assert.equal((await request(file, people[0])).status, 401)
  const download = await request(file, erpBearer)
  assert.equal(download.status, 200)
  assert.deepEqual(Buffer.from(await download.arrayBuffer()), bytes)
  withdrawTokenDuringRead = true
  const duringWithdrawal = await request(file, erpBearer)
  assert.equal(duringWithdrawal.status, 404)
  assert.equal(Buffer.from(await duringWithdrawal.arrayBuffer()).includes(bytes), false)
  withdrawTokenDuringRead = false
  live.recipientToken = true
  live.accountant = false
  const before = upstreamReads
  assert.equal((await request(file, erpBearer)).status, 401)
  assert.equal(upstreamReads, before)
})

test('a document runtime requires explicitly enabled persistence and a trusted admission module', async () => {
  const environment = {
    STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents',
    ANTIFRAUD_NETWORK_KIND: 'local-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true',
    ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs',
  }
  const never = {openDocuments: async () => { assert.fail('Invalid configuration reached the source module.') }}
  for (const invalid of [
    {ANTIFRAUD_TEST_NETWORK_ENABLED: 'false'}, {ANTIFRAUD_NETWORK_KIND: 'test'},
    {ANTIFRAUD_DOCUMENT_SOURCE_MODULE: './relative.mjs'}, {ANTIFRAUD_DEMO_MODE: 'true'},
  ]) await assert.rejects(createConfiguredAntifraudServer({...environment, ...invalid}, never), /governed network/u)
})

test('rejects missing, incomplete or competing linked provider authority at startup', async () => {
  const {config} = fixture()
  const environment = {STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs'}
  const authority = {repository: new InMemoryLinkedDocumentRepository(),
    admissions: {async get() {}}, async openReader() {}}
  const legacy = new LinkedDocumentManager({repository: authority.repository, resolveProvider: async () => undefined})
  let closed = 0
  for (const adapters of [
    {},
    {linkedProviderAuthority: {...authority, admissions: {}}},
    {linkedProviderAuthority: authority, linkedDocuments: legacy},
  ]) {
    await assert.rejects(createConfiguredAntifraudServer(environment, {
      async openDocuments() {
        return {...adapters, authentication: config, disclosureRepository: new InMemoryDocumentDisclosureRepository(),
          artifacts: {async get() {}, async put() {}}, async resolveDisclosureRecipient() {}, async close() {closed++}}
      },
    }), /requires linked document authority|invalid or ambiguous/u)
  }
  assert.equal(closed, 3)
})

test('configured invoice Communications require proof and bind enrolled custody to the live document token', async t => {
  const {config, live} = fixture()
  const environment = {STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs'}
  const repository = new InMemoryInvoiceDocumentIndexRepository()
  const linkedDocuments = new LinkedDocumentManager({repository: new InMemoryLinkedDocumentRepository(), async resolveProvider() {}})
  const bindings = []
  const invoiceCommunications = {
    jobs: {admit() {assert.fail('An invalid envelope must not reach storage.')},
      claim() {assert.fail('An invalid envelope must not reach storage.')},
      complete() {assert.fail('An invalid envelope must not reach storage.')},
      readReply() {assert.fail('An invalid envelope must not reach storage.')}},
    prefix: 'configured_invoice_',
    async resolveEnrollment(binding) {
      bindings.push(binding)
      return {enrollmentVersion: 'registered:one',
        async open() {throw new Error('Invalid test envelope.')},
        async seal() {assert.fail('An invalid envelope must not reach signing.')}}
    },
  }
  let closed = 0
  const source = {
    authentication: {...config, async resolveSource(binding) {
      const actor = await config.resolveSource(binding)
      return actor && {...actor, capabilities: [...actor.capabilities, 'confidential-artifact:read']}
    }},
    artifacts: {async get() {}, async put() {}}, linkedDocuments, invoiceIndexRepository: repository,
    disclosureRepository: new InMemoryDocumentDisclosureRepository(),
    async resolveDisclosureRecipient() {}, async close() {closed++},
  }
  const start = overrides => createConfiguredAntifraudServer(environment, {async openDocuments() {
    return {...source, invoiceCommunications, ...overrides}
  }})
  await assert.rejects(start({}), /invoice Communications require protected invoice verification/u)
  const invoiceProofs = {async resolveEvidence() {}, async resolveTrustedIssuer() {}, async readOriginal() {}, async verify() {}}
  await assert.rejects(start({invoiceProofs, invoiceCommunications: {...invoiceCommunications, prefix: undefined}}),
    /server-owned collection prefix/u)
  assert.equal(closed, 2)
  const runtime = await start({invoiceProofs})
  t.after(() => runtime.close())
  runtime.server.listen(0, '127.0.0.1')
  await once(runtime.server, 'listening')
  const url = 'http://127.0.0.1:' + runtime.server.address().port + '/v1/didcomm/communications'
  const submit = bearer => fetch(url, {method: 'POST',
    headers: {authorization: 'Bearer ' + bearer, 'content-type': 'application/json'},
    body: JSON.stringify({request: 'invalid-envelope'})})
  const reader = token({scope: 'document:read-own'})
  assert.equal((await submit(token())).status, 404)
  assert.equal((await submit(token({scope: 'document:read-own', client_id: 'foreign-client'}))).status, 404)
  assert.deepEqual(bindings, [])
  assert.equal((await submit(reader)).status, 400)
  assert.deepEqual(bindings, [{issuer, subject: 'user:individual', clientId: 'portal-personal', tokenId: 'token:personal'}])
  live.person = false
  assert.equal((await submit(reader)).status, 404)
  assert.equal(bindings.length, 1)
})

test('refuses to combine managed invoice sender tokens with another sender authority', async () => {
  const {config} = fixture()
  const environment = {STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs'}
  const invoiceSender = {issuer, audience: 'urn:example:invoice-delivery', clients: ['supplier'], jwks, async resolveAdmission() {}}
  const linkedDocuments = new LinkedDocumentManager({repository: new InMemoryLinkedDocumentRepository(), async resolveProvider() {}})
  let closed = 0
  for (const addressableInvoiceIntake of [
    undefined,
    {async authenticate() {}},
    {directory: {async authenticateVerifiedSender() {}, async resolveVerifiedRecipient() {}}},
  ]) {
    await assert.rejects(createConfiguredAntifraudServer(environment, {async openDocuments() {
      return {addressableInvoiceIntake, authentication: {...config, invoiceSender}, linkedDocuments,
        disclosureRepository: new InMemoryDocumentDisclosureRepository(), artifacts: {async put() {}, async get() {}},
        async resolveDisclosureRecipient() {}, async close() {closed++}}
    }}), /exclusive sender authentication/)
  }
  assert.equal(closed, 3)
})

test('rejects malformed, ambiguous and non-public issuer keys during document Gateway startup', async () => {
  const {config} = fixture()
  const ecPair = generateKeyPairSync('ec', {namedCurve: 'prime256v1'})
  const ec = ecPair.publicKey.export({format: 'jwk'})
  const tooShort = generateKeyPairSync('rsa', {modulusLength: 1024}).publicKey.export({format: 'jwk'})
  const environment = {
    STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs',
  }
  const currentKey = jwks.keys[0]
  let closed = 0
  for (const keys of [
    [{...currentKey, n: ''}],
    [{...tooShort, kid: currentKey.kid, alg: 'RS256'}],
    [currentKey, {...currentKey}],
    [{...privateKey.export({format: 'jwk'}), kid: currentKey.kid}],
    [{...ec, kid: 'ec-only', alg: 'ES256'}],
    [{...currentKey, kid: ''}],
    [{...currentKey, use: 'enc'}],
    [{...currentKey, key_ops: ['sign']}],
  ]) {
    await assert.rejects(createConfiguredAntifraudServer(environment, {
      async openDocuments() {
        return {
          authentication: {...config, source: {...config.source, jwks: {keys}}},
          linkedDocuments: new LinkedDocumentManager({
            repository: new InMemoryLinkedDocumentRepository(), resolveProvider: async () => undefined,
          }),
          disclosureRepository: new InMemoryDocumentDisclosureRepository(),
          artifacts: {async get() {}, async put() {}},
          resolveDisclosureRecipient: async () => undefined,
          async close() { closed++ },
        }
      },
    }), /^TypeError: Invalid document access token verification keys\.$/u)
  }
  assert.equal(closed, 8)
  const signingKeys = {keys: [
    currentKey, {...ec, kid: 'rotation-ec'},
    {...publicKey.export({format: 'jwk'}), kid: 'encryption', use: 'enc'},
  ]}
  const auth = createDocumentAccessTokenResolvers({...config, source: {...config.source, jwks: signingKeys}})
  assert.equal((await auth.resolveActor(token())).organizationReference, person.organizationReference)
  const ecAuth = createDocumentAccessTokenResolvers({...config, source: {...config.source, jwks: signingKeys, algorithm: 'ES256'}})
  const ecToken = token({}, {alg: 'ES256', kid: 'rotation-ec', key: ecPair.privateKey})
  assert.equal((await ecAuth.resolveActor(ecToken)).organizationReference, person.organizationReference)
  assert.equal(await ecAuth.resolveActor(token()), undefined)
})

test('requires separate trust and scope for an invoice workload token', async () => {
  const {config} = fixture()
  const audience = 'https://gateway.example.invalid/invoice-workload'
  const workload = {principalType: 'workload', tenantId: accountant.tenantId, organizationReference: accountant.organizationReference,
    serviceReference: 'service:erp-job', assignmentReference: 'assignment:approved-job', installationReference: accountant.installationReference,
    purpose: 'invoice-accounting', operations: ['discover', 'verify', 'download'], sourceTenantId: worker.tenantId, sourceOrganizationReference: worker.organizationReference}
  let current = workload
  const workloadTrust = {issuer, audience, clients: ['erp-job-client'], jwks}
  const auth = createDocumentAccessTokenResolvers({...config, workload: workloadTrust,
    resolveWorkload: async identity => identity.subject === workload.serviceReference ? current : undefined,
  })
  const claims = {aud: audience, sub: workload.serviceReference, client_id: 'erp-job-client', scope: 'document:retrieve-invoices'}
  const credential = token(claims)
  assert.deepEqual(await auth.authenticateRecipient(credential, 'download'), {...workload, operations: ['download']})
  assert.equal(await auth.authenticateRecipient(credential, 'discover'), undefined)
  assert.equal(await auth.authenticateRecipient(credential, 'verify'), undefined)
  assert.equal(await auth.authenticateRecipient(credential), undefined)
  const readMetadata = token({...claims, scope: 'document:discover-invoices document:verify-invoices'})
  assert.deepEqual(await auth.authenticateRecipient(readMetadata, 'discover'), {...workload, operations: ['discover','verify']})
  assert.deepEqual(await auth.authenticateRecipient(readMetadata, 'verify'), {...workload, operations: ['discover','verify']})
  assert.equal(await auth.authenticateRecipient(readMetadata, 'download'), undefined)
  current = {...workload, operations: ['discover']}
  assert.deepEqual(await auth.authenticateRecipient(readMetadata, 'discover'), current)
  assert.equal(await auth.authenticateRecipient(readMetadata, 'verify'), undefined)
  current = workload

  assert.equal(await auth.authenticateRecipient(token({...claims, scope: recipientScope})), undefined)
  assert.equal(await auth.authenticateRecipient(token({...claims, aud: erp})), undefined)
  const disabled = createDocumentAccessTokenResolvers({...config, resolveWorkload: async () => workload})
  assert.equal(await disabled.authenticateRecipient(credential, 'download'), undefined)

  const mistaken = createDocumentAccessTokenResolvers({...config, resolveRecipient: async () => workload})
  assert.equal(await mistaken.authenticateRecipient(token({aud: erp, client_id: 'erpnext', scope: recipientScope})), undefined)
  current = {...workload, employeeReference: accountant.employeeReference}
  assert.equal(await auth.authenticateRecipient(credential, 'download'), undefined)
  current = undefined
  assert.equal(await auth.authenticateRecipient(credential, 'download'), undefined)
  assert.throws(() => createDocumentAccessTokenResolvers({...config, workload: {...workloadTrust, audience: erp},
    resolveWorkload: async () => workload}), /distinct/)
})


test('rejects hosted document storage without tenant selection', async () => {
  const {config} = fixture()
  const environment = {STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test-network', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'test-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs'}
  await assert.rejects(createConfiguredAntifraudServer(environment, {
    async openDocuments() {
      return {
        authentication: config, disclosureRepository: new InMemoryDocumentDisclosureRepository(),
        artifacts: {async get() {}, async put() {}}, async resolveDisclosureRecipient() {}, async close() {},
        linkedDocuments: new LinkedDocumentManager({repository: new InMemoryLinkedDocumentRepository(),
          resolveProvider: async () => undefined}),
      }
    },
  }), /require tenant-scoped storage/u)
})

test('scopes retained invoice bytes and legacy readback to their admitted tenant', async t => {
  const {config} = fixture()
  const first = {...person, capabilities: ['confidential-artifact:write', 'confidential-artifact:read', 'document-disclosure:manage']}
  const second = {...first, tenantId: worker.tenantId, employeeReference: worker.employeeReference}
  const auth = {...config, resolveSource: async binding => binding.subject === 'user:individual' ? first : second}
  const own = token({scope: 'document:register document:read-own document:disclose'})
  const other = token({sub: 'user:officer', scope: 'document:register document:read-own document:disclose'})
  const erpToken = token({aud: erp, client_id: 'erpnext', jti: 'token:erp', sub: 'user:bookkeeper', scope: recipientScope})
  const wallet = new NodeManagedWallet()
  await wallet.provision(first.organizationReference)
  const objects = new InMemoryGatewayObjectBackend()
  let missingObject
  let discardWrite = false
  const artifacts = new ConfidentialArtifactStore({
    objects: {async put(name, value) {if (!discardWrite) await objects.put(name, value)},
      get: async name => name === missingObject ? undefined : objects.get(name)},
    objectPrefix: 'scoped-invoice:',
    wallet: {
      protectArtifact: (scope, value) => wallet.protectArtifactBytes(scope, value),
      unprotectArtifact: (scope, value) => wallet.unprotectArtifactBytes(scope, value),
    },
  })
  const index = new InMemoryInvoiceDocumentIndexRepository()
  const payload = suffix => Buffer.from('%PDF-1.4\nScoped invoice ' + suffix + '\n%%EOF\n')
  const contentId = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const original = payload('new')
  const historical = payload('historical')
  const legacyId = contentId(historical)
  const unindexedId = contentId(payload('unindexed historical document'))
  let legacyAdmission = true
  await artifacts.put({artifactId: unindexedId, organizationReference: first.organizationReference,
    mediaType: 'application/pdf', fileName: 'historical-document.pdf', bytes: payload('unindexed historical document')})
  await artifacts.put({artifactId: legacyId, organizationReference: first.organizationReference,
    mediaType: 'application/pdf', fileName: 'historical.pdf', bytes: historical})
  await index.record(first, {artifactId: legacyId, origin: 'uploaded', classification: 'https://schema.org/Invoice',
    indexedAt: new Date().toISOString(), mediaType: 'application/pdf'})
  const runtime = await createConfiguredAntifraudServer({
    STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/run/synthetic-documents.mjs',
  }, {
    async openDocuments() {
      return {
        artifacts, authentication: auth, invoiceIndexRepository: index, resolveDisclosureRecipient: async () => accountant,
        authorizeLegacyOriginal: async (scope, artifactId) => legacyAdmission && scope.tenantId === first.tenantId
          && scope.organizationReference === first.organizationReference && artifactId === unindexedId,
        disclosureRepository: new InMemoryDocumentDisclosureRepository(),
        linkedDocuments: new LinkedDocumentManager({repository: new InMemoryLinkedDocumentRepository(),
          resolveProvider: async () => undefined}),
        async close() {},
      }
    },
  })
  t.after(() => runtime.close())
  runtime.server.listen(0, '127.0.0.1')
  await once(runtime.server, 'listening')
  const request = (credential, path, method = 'GET', body) => fetch('http://127.0.0.1:' + runtime.server.address().port + path, {
    method, headers: {authorization: 'Bearer ' + credential, ...(body ? {'content-type': 'application/json'} : {})},
    body: body && JSON.stringify(body),
  })
  const upload = (credential, fileName) => {
    const attachmentId = 'urn:attachment:scoped-test'
    const sourceDoc = {id: 'urn:synthetic:invoice', name: 'Invoice', additionalType: 'https://schema.org/Invoice', version: '1'}
    return request(credential, '/v1/confidential-artifacts', 'POST', {
      document: {manifest: sourceDoc, documents: [{...sourceDoc, id: 'urn:synthetic:original', attachment: {
        id: attachmentId, mediaType: 'application/pdf', contentSize: original.length,
        contentUrl: '/v1/confidential-artifacts/' + contentId(original),
        digestAlgorithm: 'sha3-384', digest: createHash('sha3-384').update(original).digest('base64'),
        contentId: contentId(original),
      }}]},
      attachment: buildDidCommInlineBinaryAttachment({id: attachmentId, mediaType: 'application/pdf', bytes: original}), fileName,
    })
  }
  const newId = contentId(original)
  const artifactRoute = id => '/v1/confidential-artifacts/' + id
  const invoiceRoute = id => '/v1/document-index/invoices/' + id + '/file'
  discardWrite = true
  assert.equal((await upload(own, 'first-tenant.pdf')).status, 404)
  assert.equal(await index.get(first, newId), undefined)
  discardWrite = false
  const uploaded = await upload(own, 'first-tenant.pdf')
  assert.equal(uploaded.status, 201, await uploaded.clone().text())
  const uploadedBody = await uploaded.json()
  assert.equal(Object.hasOwn(uploadedBody.indexEntry, 'tenantScopedUpload'), false)
  assert.deepEqual(uploadedBody.originalReadback, {artifactId: newId, byteCount: original.byteLength})
  assert.equal((await request(other, artifactRoute(newId))).status, 404)
  assert.equal((await request(other, invoiceRoute(newId))).status, 404)
  for (const route of [artifactRoute(legacyId), invoiceRoute(legacyId)]) {
    const access = await request(own, route)
    assert.equal(access.status, 200)
    assert.deepEqual(Buffer.from(await access.arrayBuffer()), historical)
    assert.equal((await request(other, route)).status, 404)
  }
  assert.equal((await request(other, artifactRoute(unindexedId))).status, 404)
  assert.equal((await request(own, artifactRoute(unindexedId))).status, 200)
  legacyAdmission = false
  assert.equal((await request(own, artifactRoute(unindexedId))).status, 404)
  const share = (credential, artifactId) => request(credential, '/v1/document-disclosures', 'POST', {
    artifactId, recipientReference: 'connection:bookkeeper', expiresAt: Date.now() + 120_000,
  })
  assert.equal((await share(other, newId)).status, 404)
  assert.equal((await share(other, legacyId)).status, 404)
  for (const [id, expected] of [[legacyId, historical], [newId, original]]) {
    const granted = await share(own, id)
    assert.equal(granted.status, 201)
    const {id: grantId} = await granted.json()
    const received = await request(erpToken, '/v1/document-disclosures/' + grantId + '/file')
    assert.equal(received.status, 200)
    assert.deepEqual(Buffer.from(await received.arrayBuffer()), expected)
  }
  const secondUpload = await upload(other, 'second-tenant.pdf')
  assert.equal(secondUpload.status, 201)
  assert.notEqual((await secondUpload.json()).artifact.objectName, uploadedBody.artifact.objectName)
  assert.match((await request(own, artifactRoute(newId))).headers.get('content-disposition'), /first-tenant.pdf/)
  assert.match((await request(other, artifactRoute(newId))).headers.get('content-disposition'), /second-tenant.pdf/)
  await artifacts.put({artifactId: newId, organizationReference: first.organizationReference,
    mediaType: 'application/pdf', fileName: 'unrelated-legacy-filename.pdf', bytes: original})
  missingObject = uploadedBody.artifact.objectName
  assert.equal((await request(own, artifactRoute(newId))).status, 404)
  assert.equal((await request(own, invoiceRoute(newId))).status, 404)
  assert.equal((await share(own, newId)).status, 404)
})

test('refuses an indexed agreement source without the governed section index', async () => {
  const {config} = fixture()
  const environment = {STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs'}
  let closed = false
  await assert.rejects(async () => {
    const runtime = await createConfiguredAntifraudServer(environment, {
      async openDocuments() {
        return {
          authentication: config, disclosureRepository: new InMemoryDocumentDisclosureRepository(),
          artifacts: {async get() {}, async put() {}},
          linkedDocuments: new LinkedDocumentManager({repository: new InMemoryLinkedDocumentRepository(),
            resolveProvider: async () => undefined}),
          agreementProofs() { assert.fail('An agreement source cannot open without a governed index.') },
          async resolveDisclosureRecipient() {},
          async close() { closed = true },
        }
      },
    })
    await runtime.close()
  }, /Indexed agreement proofs require governed document sections/u)
  assert.equal(closed, true)
})

test('requires explicit scanner configuration for hosted document processing', async () => {
  const {config} = fixture()
  const environment = {STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test-network', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'test-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs'}
  let closed = false
  await assert.rejects(async () => {
    const runtime = await createConfiguredAntifraudServer(environment, {
      async openDocuments() {
        const artifacts = {async get() {}, async put() {}}
        return {
          authentication: config, disclosureRepository: new InMemoryDocumentDisclosureRepository(),
          artifacts, artifactsForTenant: () => artifacts, async resolveDisclosureRecipient() {}, async close() {closed = true},
          linkedDocuments: new LinkedDocumentManager({repository: new InMemoryLinkedDocumentRepository(),
            resolveProvider: async () => undefined}),
        }
      },
    })
    await runtime.close()
  }, /Hosted document processing requires an explicitly configured scanner/u)
  assert.equal(closed, true)
})

test('requires a quota reservation before hosted document upload routes can open', async () => {
  const {config} = fixture()
  for (const networkKind of ['test-network', 'network']) {
    const environment = {STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: networkKind === 'production' || networkKind === 'network' ? 'network' : 'test-network', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: networkKind,
      ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_PRODUCTION_ENABLED: 'true',
      ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs',
      ANTIFRAUD_DOCUMENT_SCAN_SOCKET: '/trusted/scanner.sock'}
    const artifacts = {async get() {}, async put() {}}
    let closes = 0
    const open = reserveDocumentUpload => createConfiguredAntifraudServer(environment, {
      async openDocuments() {
        return {
          authentication: config, disclosureRepository: new InMemoryDocumentDisclosureRepository(),
          artifacts, artifactsForTenant: () => artifacts, async resolveDisclosureRecipient() {},
          async close() {closes++},
          linkedDocuments: new LinkedDocumentManager({repository: new InMemoryLinkedDocumentRepository(),
            resolveProvider: async () => undefined}),
          reserveDocumentUpload,
          async checkStorageReadiness() {assert.fail('Startup must not run the pod readiness probe.')},
        }
      },
    })
    await assert.rejects(async () => {
      const runtime = await open(undefined)
      await runtime.close()
    }, /Hosted document processing requires a configured upload quota/u)
    assert.equal(closes, 1)

    const runtime = await open(async () => assert.fail('Startup must not reserve document capacity.'))
    assert.equal(runtime.runtime, 'documents')
    await runtime.close()
    assert.equal(closes, 2)
  }
})

test('requires a scoped storage readiness check on hosted document authorities', async () => {
  const {config} = fixture()
  const artifacts = {async get() {}, async put() {}}
  for (const network of ['test-network', 'network']) {
    const environment = {
      STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: network, HOST_STORAGE_SCOPE: 'document-fixture',
      ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: network, ANTIFRAUD_TEST_NETWORK_ENABLED: 'true',
      ANTIFRAUD_PRODUCTION_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs',
      ANTIFRAUD_DOCUMENT_SCAN_SOCKET: '/trusted/scanner.sock',
    }
    let closes = 0
    const start = checkStorageReadiness => createConfiguredAntifraudServer(environment, {async openDocuments() {
      return {
        authentication: config, artifacts, artifactsForTenant: () => artifacts,
        reserveDocumentUpload: async () => assert.fail('Startup must not reserve upload capacity.'),
        disclosureRepository: new InMemoryDocumentDisclosureRepository(), async resolveDisclosureRecipient() {},
        linkedDocuments: new LinkedDocumentManager({repository: new InMemoryLinkedDocumentRepository(),
          resolveProvider: async () => undefined}),
        checkStorageReadiness,
        async close() {closes++},
      }
    }})
    for (const invalid of [undefined, true]) {
      await assert.rejects(async () => {
        const mistakenlyReady = await start(invalid)
        await mistakenlyReady.close()
      }, /Hosted document processing requires a scoped storage readiness check/u)
    }
    assert.equal(closes, 2)
    const started = await start(async () => assert.fail('Startup must not run the pod readiness probe.'))
    await started.close()
    assert.equal(closes, 3)
  }
})

test('fails closed when a hosted invoice, settlement, agreement, booklet, document section or ERP workload lacks registered custody', async () => {
  const {config} = fixture()
  const artifacts = {async get() {}, async put() {}}
  const environment = {STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test-network', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'test-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs',
    ANTIFRAUD_DOCUMENT_SCAN_SOCKET: '/trusted/clamd.sock'}
  const invoiceIndexRepository = new InMemoryInvoiceDocumentIndexRepository()
  const invoiceProofs = {async resolveEvidence() {}, async resolveTrustedIssuer() {}, async readOriginal() {}, async verify() {}}
  const invoiceCommunications = {
    jobs: {admit() {assert.fail('Startup must not touch committed storage.')},
      claim() {assert.fail('Startup must not touch committed storage.')},
      complete() {assert.fail('Startup must not touch committed storage.')},
      readReply() {assert.fail('Startup must not touch committed storage.')}},
    prefix: 'dev_test-network_document-fixture__',
    async resolveEnrollment() {assert.fail('Startup must not resolve a request enrollment.')},
  }
  let closed = 0
  const invoiceSettlements = {
    prefix: 'dev_test-network_document-fixture__',
    open() {assert.fail('An incomplete Communication profile must not open settlement storage.')},
  }
  const invoiceProfile = {
    invoiceIndexRepository,
    invoiceProofs,
    invoiceCommunications: {...invoiceCommunications, indexReads: true},
  }
  const agreementProofs = {async buildVerifiedOfflinePackage() {assert.fail('Startup must not prepare an agreement export.')}}
  const agreementSigning = {...invoiceProfile.invoiceCommunications, agreementSigning: true}
  const agreementOfflinePackages = {
    async prepare() {assert.fail('Startup must not prepare an export.')},
    async describe() {assert.fail('Startup must not read an export.')},
    async readChunk() {assert.fail('Startup must not read an export chunk.')},
  }
  const start = profile => createConfiguredAntifraudServer(environment, {async openDocuments() {
    return {
      authentication: config, artifacts, artifactsForTenant: () => artifacts,
      reserveDocumentUpload: async () => assert.fail('Startup must not reserve upload capacity.'),
      async checkStorageReadiness() {assert.fail('Startup must not run the pod readiness probe.')},
      disclosureRepository: new InMemoryDocumentDisclosureRepository(), async resolveDisclosureRecipient() {},
      linkedDocuments: new LinkedDocumentManager({repository: new InMemoryLinkedDocumentRepository(),
        resolveProvider: async () => undefined}),
      async close() {closed++},
      ...profile,
    }
  }})
  const educationBooklets = Object.fromEntries(['resolveHolder', 'list', 'authorize', 'readCredential', 'encodeIndex', 'verify']
    .map(method => [method, () => assert.fail('Startup and direct routes must not read booklet data.')]))
  const educationTransport = {...invoiceProfile.invoiceCommunications, educationBookletList: true, educationBookletAnnex: true,
    educationBookletPackages: agreementOfflinePackages}
  for (const [profile, failure] of [
    [{...invoiceProfile, educationBooklets}, /Hosted education booklets require registered/u],
    ...['educationBookletList', 'educationBookletAnnex', 'educationBookletPackages'].map(missing => [
      {...invoiceProfile, educationBooklets, invoiceCommunications: {...educationTransport, [missing]: undefined}},
      /Hosted education booklets require registered/u,
    ]),
    [{invoiceIndexRepository}, /Hosted invoice indices require registered/u],
    [{invoiceIndexRepository, invoiceProofs, invoiceCommunications}, /Hosted invoice indices require registered/u],
    [{...invoiceProfile, invoiceSettlements}, /Hosted invoice settlements require registered reads and receipt recording/u],
    [{...invoiceProfile, invoiceSettlements, invoiceCommunications: {...invoiceProfile.invoiceCommunications, settlements: true}},
      /Hosted invoice settlements require registered reads and receipt recording/u],
    [{...invoiceProfile, invoiceSettlements, invoiceCommunications: {...invoiceProfile.invoiceCommunications, receiptRecording: true}},
      /Hosted invoice settlements require registered reads and receipt recording/u],
    [{...invoiceProfile, agreementProofs}, /Hosted agreements require registered signing and invitations/u],
    [{...invoiceProfile, agreementProofs, invoiceCommunications: agreementSigning}, /Hosted agreement exports require registered downloads/u],
    [{sectionDocuments: {repository: {}, async resolvePolicy() {return []}}}, /Hosted document sections require registered/u],
    [{authentication: {...config, workload: config.recipient}}, /Hosted accounting workloads require registered/u],
  ]) {
    await assert.rejects(start(profile), failure)
  }
  assert.equal(closed, 13)
  const runtime = await start(invoiceProfile)
  assert.equal(runtime.runtime, 'documents')
  await runtime.close()
  const agreementRuntime = await start({...invoiceProfile, agreementProofs,
    invoiceCommunications: {...agreementSigning, agreementOfflinePackages}})
  assert.equal(agreementRuntime.runtime, 'documents')
  await agreementRuntime.close()
  assert.equal(closed, 15)
  const hostedIndex = await start({...invoiceProfile, authentication: {...config, async resolveSource() {
    return {...person, capabilities: [...person.capabilities, 'confidential-artifact:write']}
  }}})
  try {
    hostedIndex.server.listen(0, '127.0.0.1')
    await once(hostedIndex.server, 'listening')
    const origin = 'http://127.0.0.1:' + hostedIndex.server.address().port
    const bearer = 'Bearer ' + token({scope: 'document:read-own document:register'})
    for (const [method, path] of [
      ['POST', '/invoices'],
      ['GET', '/invoices/synthetic/offline-package?format=proof-annex'],
      ['GET', '/invoices/synthetic/offline-package'],
      ['GET', '/invoices/synthetic/disclosures'],
      ['GET', '/education-booklets'],
    ]) {
      const response = await fetch(origin + '/v1/document-index' + path, {method, headers: {authorization: bearer,
        ...(method === 'POST' && {'content-type': 'application/json'})}, ...(method === 'POST' && {body: '{}'})})
      assert.equal(response.status, 404, path)
      assert.equal(response.headers.get('cache-control'), 'no-store')
      assert.deepEqual(await response.json(), {error: 'Route not found.'})
    }
    const original = Buffer.from('%PDF-1.4\nSynthetic hosted invoice\n%%EOF')
    const digest = createHash('sha3-384').update(original).digest()
    const contentId = buildSha3_384EvidenceContentIdFromDigest(digest)
    const source = {id: 'urn:synthetic:hosted-invoice', version: '1', name: 'Invoice',
      additionalType: 'https://schema.org/Invoice'}
    const attachment = {id: 'urn:attachment:hosted-invoice', mediaType: 'application/pdf',
      contentSize: original.length, contentUrl: '/v1/confidential-artifacts/' + contentId,
      digestAlgorithm: 'sha3-384', digest: digest.toString('base64'), contentId}
    const rawUpload = await fetch(origin + '/v1/confidential-artifacts', {method: 'POST',
      headers: {authorization: bearer, 'content-type': 'application/json'}, body: JSON.stringify({
        document: {manifest: source, documents: [{...source, id: 'urn:synthetic:original', attachment}]},
        attachment: buildDidCommInlineBinaryAttachment({id: attachment.id, mediaType: attachment.mediaType, bytes: original}),
        fileName: 'invoice.pdf',
      })})
    assert.equal(rawUpload.status, 404)
    assert.equal(rawUpload.headers.get('cache-control'), 'no-store')
    await rawUpload.arrayBuffer()
  } finally {
    await hostedIndex.close()
  }
  const bookletRuntime = await start({...invoiceProfile, educationBooklets, invoiceCommunications: educationTransport,
    authentication: {...config, async resolveSource() {return {...person, capabilities: ['education:export-booklet']}}}})
  try {
    bookletRuntime.server.listen(0, '127.0.0.1')
    await once(bookletRuntime.server, 'listening')
    const endpoint = 'http://127.0.0.1:' + bookletRuntime.server.address().port + '/v1/document-index/education-booklets'
    for (const [suffix, method] of [['', 'GET'], ['', 'POST'], ['?format=proof-annex', 'POST']]) {
      const response = await fetch(endpoint + suffix, {method,
        headers: {authorization: 'Bearer ' + token({scope: 'education:export-booklet'}), 'content-type': 'application/json'},
        ...(method === 'POST' ? {body: '{}'} : {}),
      })
      assert.equal(response.status, 404)
      await response.arrayBuffer()
    }
  } finally {
    await bookletRuntime.close()
  }
  assert.equal(closed, 17)
})

test('scans exact education originals supplied by the configured source before export', async t => {
  const {config} = fixture()
  const original = Buffer.from('%PDF-1.4\nSynthetic education original\n%%EOF')
  const manifest = Buffer.from('synthetic education manifest')
  const index = Buffer.from('synthetic education index')
  const versionOf = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const version = versionOf(manifest)
  const work = await mkdtemp(join(tmpdir(), 'gudi-education-scan-'))
  const path = join(work, 'scan.sock')
  let reply = 'stream: Synthetic.QA FOUND\0'
  let verified = 0
  let storageUnavailable = false
  const received = []
  const service = createSocketServer(socket => {
    let data = Buffer.alloc(0)
    socket.on('data', chunk => {
      data = Buffer.concat([data, chunk])
      if (data.length < 14 || data.readUInt32BE(10) + 18 > data.length) return
      received.push(data.subarray(14, -4))
      socket.end(reply)
    })
  })
  service.listen(path)
  await once(service, 'listening')
  t.after(async () => {
    if (service.listening) await new Promise(resolve => service.close(resolve))
    await rm(work, {recursive: true, force: true})
  })
  const runtime = await createConfiguredAntifraudServer({
    STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs',
    ANTIFRAUD_DOCUMENT_SCAN_SOCKET: path,
  }, {
    async openDocuments() {
      return {
        authentication: {...config, async resolveSource() {return {...person, capabilities: ['education:export-booklet']}}},
        async checkStorageReadiness() {
          if (storageUnavailable) throw new Error('Sensitive Firestore diagnostic')
        },
        disclosureRepository: new InMemoryDocumentDisclosureRepository(),
        artifacts: {async get() {}, async put() {}}, async resolveDisclosureRecipient() {}, async close() {},
        linkedDocuments: new LinkedDocumentManager({repository: new InMemoryLinkedDocumentRepository(),
          resolveProvider: async () => undefined}),
        educationBooklets: {
          async resolveHolder() {return {...person, subjectReference: 'subject:holder'}},
          async list() {return {entries: []}},
          async authorize() {return true},
          async readCredential() {
            return {manifest, originals: [{contentId: versionOf(original), bytes: original}],
              qrParts: ['pqc:/1/2/1234567', 'pqc:/2/2/2345678'], snapshot: {bytes: index, proof: 'test-status'}}
          },
          encodeIndex: () => index,
          async verify() {
            verified++
            return {status: 'verified', bookletVersion: versionOf(index), entries: [{status: 'verified', credentialVersion: version}]}
          },
        },
      }
    },
  })
  runtime.server.listen(0, '127.0.0.1')
  await once(runtime.server, 'listening')
  t.after(() => runtime.close())
  const origin = 'http://127.0.0.1:' + runtime.server.address().port
  const download = (query = '') => fetch(origin + '/v1/document-index/education-booklets' + query, {
    method: 'POST', headers: {authorization: 'Bearer ' + token({scope: 'education:export-booklet'}),
      'content-type': 'application/json'}, body: JSON.stringify({credentialVersions: [version]}),
  })
  for (const query of ['', '?format=proof-annex']) {
    const refused = await download(query)
    assert.equal(refused.status, 404)
    assert.equal((await refused.text()).includes(original.toString('base64')), false)
  }
  assert.deepEqual(received, [original, original])
  assert.equal(verified, 0)
  reply = 'stream: OK\0'
  const clean = await download()
  assert.equal(clean.status, 200)
  assert.equal((await clean.json()).credentials[0].originals[0].bytes, original.toString('base64'))
  assert.equal(verified, 1)
  const beforeProbe = received.length
  const ready = await fetch(origin + '/readyz')
  assert.equal(ready.status, 200)
  assert.equal(ready.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await ready.json(), {status: 'ok'})
  assert.equal(received.length, beforeProbe + 1)
  assert.equal(received.at(-1).includes(original), false)

  storageUnavailable = true
  const unavailableStorage = await fetch(origin + '/readyz')
  assert.equal(unavailableStorage.status, 503)
  assert.equal(unavailableStorage.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await unavailableStorage.json(), {status: 'unavailable'})
  assert.equal((await fetch(origin + '/healthz')).status, 200)
  storageUnavailable = false
  assert.equal((await fetch(origin + '/readyz')).status, 200)

  reply = 'stream: Sensitive scanner diagnostic ERROR\0'
  const unavailable = await fetch(origin + '/readyz')
  assert.equal(unavailable.status, 503)
  assert.equal(unavailable.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await unavailable.json(), {status: 'unavailable'})

  await new Promise(resolve => service.close(resolve))
  assert.equal((await fetch(origin + '/healthz')).status, 200)
  assert.equal((await fetch(origin + '/readyz')).status, 503)
  assert.equal((await download()).status, 404)

  reply = 'stream: OK\0'
  service.listen(path)
  await once(service, 'listening')
  assert.equal((await fetch(origin + '/readyz')).status, 200)
  assert.equal((await download()).status, 200)
})

test('a named Personal deployment refuses jobs or settlement storage from another index profile', async () => {
  const {config} = fixture()
  const artifacts = {async get() {}, async put() {}}
  const environment = {STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test-network', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'test-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_INDEX_PROFILE: 'personal',
    ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/documents.mjs', ANTIFRAUD_DOCUMENT_SCAN_SOCKET: '/trusted/clamd.sock'}
  const prefix = 'dev_test-network_other-host__'
  let closed = 0
  for (const storage of [
    {invoiceCommunications: {prefix}},
    {invoiceSettlements: {prefix}},
  ]) {
    await assert.rejects(createConfiguredAntifraudServer(environment, {async openDocuments(path, network, persistence) {
      assert.equal(path, environment.ANTIFRAUD_DOCUMENT_SOURCE_MODULE)
      assert.equal(network, 'test-network')
      assert.equal(persistence.collectionPrefix, 'dev_test-network_document-fixture__')
      return {
        authentication: config, artifacts, artifactsForTenant: () => artifacts,
        reserveDocumentUpload: async () => assert.fail('Startup must not touch committed storage.'),
        disclosureRepository: new InMemoryDocumentDisclosureRepository(), async resolveDisclosureRecipient() {},
        linkedDocuments: new LinkedDocumentManager({repository: new InMemoryLinkedDocumentRepository(),
          resolveProvider: async () => undefined}),
        async close() {closed++},
        ...storage,
      }
    }}), /different document index profile/u)
  }
  assert.equal(closed, 2)
})

test('a named Firestore document runtime refuses another authority database before serving', async () => {
  const environment = {STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test-network', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME:'documents', ANTIFRAUD_NETWORK_KIND:'test-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED:'true', ANTIFRAUD_DOCUMENT_INDEX_PROFILE:'personal',
    ANTIFRAUD_DOCUMENT_SOURCE_MODULE:'/trusted/documents.mjs',
    ANTIFRAUD_DOCUMENT_FIRESTORE_PROJECT_ID:'test-documents-project',
    ANTIFRAUD_DOCUMENT_FIRESTORE_DATABASE_ID:'personal-documents-test'}
  let closed = 0
  await assert.rejects(createConfiguredAntifraudServer(environment, {async openDocuments(_path,_network,persistence) {
    assert.equal(persistence.documentFirestore.projectId, 'test-documents-project')
    return {documentStorageTarget:{projectId:'test-documents-project',databaseId:'professional-documents-test'}, async close(){ closed++ }}
  }}), /configured database/u)
  assert.equal(closed, 1)
})
