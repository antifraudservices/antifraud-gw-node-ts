// Flow contract: the authenticated source grants an exact original to a verified accounting assignment and installation. The same connection discovers and reads it until expiry, assignment suspension or owner revocation. A different source, employee, role or installation cannot discover or read it. In-flight discovery and reads are checked again before metadata or bytes leave. Grant creation rechecks both assignments after the original read and before persistence. Encrypted downloads check the exact signed grant and deny a different installation or an in-flight withdrawal. Compatibility file access checks the canonical source invoice index even for generic grants. Generic GET preserves ordinary files while withholding checkout evidence. A replayed registered job creates one grant, checks the exact replacement record, and cannot recreate its revoked grant.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {DocumentDisclosureManager, InMemoryDocumentDisclosureRepository} from '../dist/index.js'

const owner = {
  tenantId: 'tenant:farm', organizationReference: 'org:farm', employeeReference: 'employee:owner',
  active: true, groupReferences: ['group:billing'], capabilities: ['document-disclosure:manage'],
}
const recipient = {
  tenantId: 'tenant:accounting', organizationReference: 'org:accounting', employeeReference: 'employee:accountant',
  assignmentReference: 'assignment:accounting', roleReference: 'role:bookkeeper', installationReference: 'installation:erpnext',
}
const bytes = Buffer.from('synthetic original invoice')
const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())

function fixture({beforeRead = async () => {}, storedBytes = bytes, isIndexedInvoice} = {}) {
  let now = 100
  let enabled = true
  const repository = new InMemoryDocumentDisclosureRepository()
  const manager = new DocumentDisclosureManager({
    repository, isIndexedInvoice,
    resolveRecipient: async reference => enabled && reference === 'connection:erpnext' ? recipient : undefined,
    artifacts: {async get(id, organization) {
      assert.equal(id, artifactId)
      if (organization !== owner.organizationReference) throw new Error('Unavailable')
      await beforeRead()
      return {bytes: storedBytes, mediaType: 'application/pdf', fileName: 'invoice.pdf'}
    }},
    now: () => now,
  })
  return {
    manager, repository, expire: () => { now = 200 }, suspend: () => { enabled = false },
    create: () => manager.create(owner, {artifactId, recipientReference: 'connection:erpnext', expiresAt: 200}),
  }
}

test('binds the exact original to the verified recipient and rejects other principals', async () => {
  const {manager, create} = fixture()
  const entry = await create()
  assert.deepEqual(await manager.list(recipient), [entry])
  assert.deepEqual((await manager.read(recipient, entry.id)).bytes, bytes)
  for (const difference of [
    {tenantId: 'tenant:other'}, {organizationReference: 'org:other'},
    {employeeReference: 'employee:other'}, {assignmentReference: 'assignment:other'},
    {roleReference: 'role:other'}, {installationReference: 'installation:other'},
  ]) {
    const unrelated = {...recipient, ...difference}
    assert.deepEqual(await manager.list(unrelated), [])
    await assert.rejects(manager.read(unrelated, entry.id), {code: 'unavailable'})
  }
  const otherOwner = {...owner, organizationReference: 'org:other'}
  await assert.rejects(manager.revoke(otherOwner, entry.id), {code: 'unavailable'})
  await assert.rejects(manager.create(otherOwner, {
    artifactId, recipientReference: 'connection:erpnext', expiresAt: 200,
  }), {code: 'unavailable'})
  await assert.rejects(manager.create({...owner, capabilities: []}, {
    artifactId, recipientReference: 'connection:erpnext', expiresAt: 200,
  }), {code: 'forbidden'})
  await assert.rejects(manager.create(owner, {
    artifactId, recipientReference: 'connection:unknown', expiresAt: 200,
  }), {code: 'unavailable'})
  await assert.rejects(manager.create(owner, {
    artifactId, recipientReference: 'connection:erpnext', expiresAt: 100,
  }), {code: 'invalid'})
})

test('enforces expiry, recipient suspension and idempotent revocation on the same client', async () => {
  for (const withdraw of [
    ({expire}) => expire(),
    ({suspend}) => suspend(),
    async ({manager}, id) => {
      await manager.revoke(owner, id)
      await manager.revoke(owner, id)
    },
  ]) {
    const f = fixture()
    const {id} = await f.create()
    await withdraw(f, id)
    assert.deepEqual(await f.manager.list(recipient), [])
    await assert.rejects(f.manager.read(recipient, id), {code: 'unavailable'})
  }
})

test('does not persist a late share after the source assignment or recipient is withdrawn', async () => {
  for (const withdrawSource of [true, false]) {
    const duringRead = Promise.withResolvers()
    const resume = Promise.withResolvers()
    const {manager, repository, suspend} = fixture({async beforeRead() {
      duringRead.resolve()
      await resume.promise
    }})
    let sourceActive = true
    const command = {artifactId, recipientReference: 'connection:erpnext', expiresAt: 200}
    const share = assert.rejects(manager.createForInvoice(owner, command, 'uploaded', async () => sourceActive ? owner : undefined),
      {code: withdrawSource ? 'forbidden' : 'unavailable'})
    await duringRead.promise
    if (withdrawSource) sourceActive = false
    else suspend()
    resume.resolve()
    await share
    assert.deepEqual(await repository.listForInstallation(recipient.tenantId, recipient.installationReference), [])
  }
})

test('discovery omits the grant revoked while the same installation is reauthenticated', async () => {
  const {manager, create} = fixture()
  const withdrawn = await create()
  const retained = await create()
  const entries = await manager.list(recipient, async () => {
    await manager.revoke(owner, withdrawn.id)
    return recipient
  })
  assert.deepEqual(entries, [retained])
})

test('withdrawal during a pending storage read prevents delivery', async () => {
  const started = Promise.withResolvers()
  const finish = Promise.withResolvers()
  let gateRead = false
  const {manager, create} = fixture({async beforeRead() {
    if (!gateRead) return
    started.resolve()
    await finish.promise
  }})
  const {id} = await create()
  gateRead = true
  const read = assert.rejects(manager.read(recipient, id), {code: 'unavailable'})
  await started.promise
  await manager.revoke(owner, id)
  finish.resolve()
  await read
})

test('download withholds bytes when the grant is revoked during the final session check', async () => {
  const {manager, create} = fixture()
  const {id} = await create()
  let checks = 0
  await assert.rejects(manager.read(recipient, id, async () => {
    if (++checks === 2) await manager.revoke(owner, id)
    return recipient
  }), {code: 'unavailable'})
})

test('rejects a storage result whose bytes do not match the granted original', async () => {
  const {create} = fixture({storedBytes: Buffer.alloc(bytes.length)})
  await assert.rejects(create(), {code: 'unavailable'})
})


test('binds a delegated encrypted invoice chunk to the exact signed grant and live installation', async () => {
  let revokeOnRead = false
  const {manager} = fixture({async beforeRead() {
    if (revokeOnRead) await manager.revoke(owner, grant.id)
  }})
  const grant = await manager.createForInvoice(owner, {artifactId, recipientReference: 'connection:erpnext', expiresAt: 200},
    'uploaded', async () => owner)
  const manifestVersion = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('invoice-version').digest())
  const proof = {status: 'verified', artifactId, manifestVersion, representation: 'invoice-pdf',
    issuerReference: 'org:clinic', invoiceReference: 'invoice:synthetic'}
  const verify = {async checkForGrant() {return proof}}
  const operation = {type: 'DigitalDocument', id: artifactId, meta: {
    grantId: grant.id, manifestVersion, representation: 'invoice-pdf', offset: 0,
    request: {method: 'GET', operation: 'read-disclosed-invoice-chunk'},
  }}
  let live = recipient
  const execute = (job = operation) => manager.executeInvoiceCommunicationBatch(recipient, {
    messageId: 'synthetic-message', threadId: 'synthetic-thread',
    entries: [{communication: {id: 'download'}, attachments: [], operations: [job]}],
  }, async () => live, verify)
  const replied = await execute()
  assert.equal(replied.results[0].receipt.manifestVersion, manifestVersion)
  assert.deepEqual(Buffer.from(replied.attachments[0].data.base64, 'base64url'), bytes)
  assert.deepEqual(replied.body.data[0].relationships.attachments.data,
    [{type: 'Attachment', id: replied.attachments[0].id}])
  live = {...recipient, installationReference: 'installation:other'}
  await assert.rejects(execute, {code: 'unavailable'})
  live = recipient
  await assert.rejects(() => execute({...operation, id: manifestVersion}), {code: 'unavailable'})
  revokeOnRead = true
  await assert.rejects(execute, {code: 'unavailable'})
})

test('generic file grants retain ordinary JSON access but cannot serve checkout evidence', async () => {
  const receipt = {invoiceReference:'invoice:exact', receiptReference:'invoice:exact-payment-receipt',
    environment:'sandbox', currency:'CAD', amountTotalMinor:250, paymentStatus:'paid', verifiedAt:'2026-12-29T12:00:00Z'}
  for (const payload of [{purpose:'ordinary'}, receipt]) {
    const bytes = Buffer.from(JSON.stringify(payload))
    const id = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
    const manager = new DocumentDisclosureManager({
      repository: new InMemoryDocumentDisclosureRepository(),
      async resolveRecipient() {return recipient},
      async isIndexedInvoice() {return false},
      artifacts:{async get(){return {bytes, mediaType:'application/json',fileName:'document.json'}}},
      now: () => 100,
    })
    const grant = await manager.create(owner,{artifactId:id,recipientReference:'connection:erpnext',expiresAt:200})
    if (payload === receipt) await assert.rejects(manager.readUnindexed(recipient, grant.id), {code:'unavailable'})
    else assert.deepEqual((await manager.readUnindexed(recipient, grant.id)).bytes, bytes)
  }
})

test('direct file access keeps ordinary grants and denies invoice originals regardless of grant type', async () => {
  let indexed = false
  let indexedDuringRead = false
  const {manager, create} = fixture({
    async beforeRead() {if (indexedDuringRead) indexed = true},
    async isIndexedInvoice(scope, id) {
      assert.deepEqual(scope, {tenantId: owner.tenantId, organizationReference: owner.organizationReference})
      assert.equal(id, artifactId)
      return indexed
    },
  })
  const generic = await create()
  const tagged = await manager.createForInvoice(owner, {artifactId, recipientReference: 'connection:erpnext', expiresAt: 200}, 'uploaded')
  assert.deepEqual((await manager.readUnindexed(recipient, generic.id)).bytes, bytes)
  await assert.rejects(manager.readUnindexed(recipient, tagged.id), {code: 'unavailable'})
  indexed = true
  await assert.rejects(manager.readUnindexed(recipient, generic.id), {code: 'unavailable'})
  indexed = false
  indexedDuringRead = true
  await assert.rejects(manager.readUnindexed(recipient, generic.id), {code: 'unavailable'})
})


test('creates the same grant for a recovered registered job without recreating a revoked grant', async () => {
  const {manager} = fixture()
  const actor = {...owner, assignmentReference: 'assignment:owner'}
  const key = 'a2a1432e-1244-801a-9905-594729a359ee'
  const command = {artifactId, recipientReference: 'connection:erpnext', expiresAt: 200}
  const current = async () => actor
  const create = () => manager.createRegisteredInvoiceGrant(actor, key, command, 'uploaded', current)
  const [first, replay] = await Promise.all([create(), create()])
  assert.deepEqual(first, replay)
  assert.equal(first.id, key)
  assert.equal((await manager.listForInvoice(actor, artifactId)).entries.length, 1)
  await assert.rejects(manager.createRegisteredInvoiceGrant(actor, key, {...command, expiresAt: 201}, 'uploaded', current),
    {code: 'unavailable'})
  assert.deepEqual(await manager.confirmRegisteredInvoiceGrant(actor, key, command, current), first)
  await manager.revokeForInvoice(actor, artifactId, key, current)
  await manager.confirmInvoiceGrantRevocation(actor, artifactId, key)
  await assert.rejects(create(), {code:'unavailable'})
  await assert.rejects(manager.confirmRegisteredInvoiceGrant(actor, key, command, current), {code:'unavailable'})
})
