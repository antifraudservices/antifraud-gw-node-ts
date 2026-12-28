// Flow contract: 1. Bind independent source and ERP tokens to their exact assignments. 2. Authenticate them in a replacement Gateway from protected Firestore rows. 3. Deny another binding, a remapped assignment and a revoked token during a pending authority read. 4. Reopen again and check expiry and revocation. The separate workload admission survives withdrawal of the employee admission for the same binding tuple. 5. A supplier token binds one verified organization and one approved delivery service. Its operations cannot expand when the live service changes. Withdrawal during authority lookup persists across clients and prevents readmission. Persist neither bearer tokens nor clear workforce or supplier claims.
import assert from 'node:assert/strict'
import {generateKeyPairSync, randomBytes, randomUUID, sign} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import * as gateway from '../dist/index.js'

test('durably binds the signed token to current source and accounting authority', {timeout: 15_000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const prefix = 'antifraud_test_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const projectId = 'gudi-disclosures-emulator'
  const first = new Firestore({projectId})
  const second = new Firestore({projectId})
  t.after(async () => {await Promise.all([first.terminate(), second.terminate()])})
  const issuer = 'https://synthetic-document-issuer.example'
  const binding = {issuer, subject: 'subject:verified-user', clientId: 'client:portal', tokenId: 'token:opaque-source'}
  const recipientBinding = {...binding, clientId: 'client:accounting', tokenId: 'token:opaque-recipient'}
  const sourceIdentity = {tenantId:'tenant:owner', organizationReference:'org:owner', employeeReference:'employee:owner', assignmentReference:'assignment:owner'}
  const recipientIdentity = {tenantId:'tenant:accounting', organizationReference:'org:accounting', employeeReference:'employee:accountant',
    assignmentReference:'assignment:accountant', roleReference:'role:bookkeeping', installationReference:'installation:approved'}
  const recipientConnection = 'connection:accounting'
  const workloadConnection = 'connection:accounting-workload'
  const workloadIdentity = {principalType:'workload', tenantId:recipientIdentity.tenantId, organizationReference:recipientIdentity.organizationReference,
    installationReference:recipientIdentity.installationReference, assignmentReference:'assignment:service', serviceReference:'service:erp-workload',
    sourceTenantId:sourceIdentity.tenantId, sourceOrganizationReference:sourceIdentity.organizationReference, purpose:'invoice-accounting',
    operations:['discover','verify','download']}

  let source = {...sourceIdentity, active: true, groupReferences:['group:billing'],
    capabilities:['confidential-artifact:read','document-disclosure:manage']}
  let recipient = recipientIdentity
  let workload = workloadIdentity
  let now = 1800000000
  let pending
  let entered
  const dependencies = {
    now: () => now,
    async resolveSourceAssignment(expected) {
      assert.deepEqual(expected, sourceIdentity)
      return source
    },
    async resolveDisclosureRecipient(reference) {
      if (reference === workloadConnection) return workload
      assert.equal(reference, recipientConnection)
      if (pending) {
        entered()
        await pending
      }
      return recipient
    },
  }
  const writer = gateway.createFirestoreDocumentAccessAdmissions(first, prefix, keys, dependencies)
  const reader = gateway.createFirestoreDocumentAccessAdmissions(second, prefix, keys, dependencies)
  const expiry = now + 60
  const sourceAdmission = {binding, identity: sourceIdentity, expiresAt: expiry}
  assert.equal(await writer.admitSource(sourceAdmission), true)
  assert.equal(await writer.admitSource(sourceAdmission), true)
  assert.equal(await writer.admitSource({...sourceAdmission, identity:{...sourceIdentity, assignmentReference:'assignment:other'}}), false)
  assert.equal(await writer.admitRecipient({binding: recipientBinding, identity: recipientIdentity,
    connectionReference: recipientConnection, expiresAt: expiry}), true)
  assert.equal(await writer.admitWorkload({binding:recipientBinding,identity:workloadIdentity,
    connectionReference:workloadConnection,expiresAt:expiry}),true)
  assert.deepEqual(await reader.resolveWorkload(recipientBinding),workloadIdentity)
  workload = {...workloadIdentity,operations:['discover']}
  assert.deepEqual(await reader.resolveWorkload(recipientBinding),workload)
  workload = workloadIdentity

  await assert.rejects(async () => writer.admitWorkload({binding,identity:recipientIdentity,
    connectionReference:workloadConnection,expiresAt:expiry}), /Invalid recipient connection binding/)


  const {publicKey, privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
  const jwks = {keys: [{...publicKey.export({format: 'jwk'}), kid: 'synthetic-key', alg: 'RS256'}]}
  const auth = gateway.createDocumentAccessTokenResolvers({
    source: {issuer, audience:'urn:documents:source', clients:[binding.clientId], jwks},
    recipient: {issuer, audience:'urn:documents:recipient', clients:[recipientBinding.clientId], jwks},
    now: () => now, resolveSource: reader.resolveSource, resolveRecipient: reader.resolveRecipient,
  })
  const issue = (b, sourceToken) => {
    const claims = {iss:issuer, aud: sourceToken?'urn:documents:source':'urn:documents:recipient',
      iat:now, exp:expiry, sub:b.subject, jti:b.tokenId, client_id:b.clientId,
      scope:sourceToken?'document:read-own':'document:retrieve'}
    const input = [{alg:'RS256', typ:'at+jwt', kid:'synthetic-key'},claims]
      .map(value=>Buffer.from(JSON.stringify(value)).toString('base64url')).join('.')
    return input + '.' + sign('sha256',Buffer.from(input),privateKey).toString('base64url')
  }
  const sourceToken = issue(binding,true)
  const recipientToken = issue(recipientBinding,false)
  assert.deepEqual((await auth.resolveActor(sourceToken)).capabilities,['confidential-artifact:read'])
  assert.deepEqual(await auth.authenticateRecipient(recipientToken),recipientIdentity)
  assert.equal(await auth.resolveActor(issue({...binding, tokenId:'token:unregistered'},true)),undefined)
  assert.equal(await auth.resolveActor(issue({...binding, subject:'subject:another-user'},true)),undefined)
  await assert.rejects(writer.admitSource({...sourceAdmission, expiresAt:now+901}), /Invalid document token admission expiry/)
  source = {...source, employeeReference:'employee:other'}
  assert.equal(await auth.resolveActor(sourceToken),undefined)
  source = {...source, employeeReference:sourceIdentity.employeeReference}
  recipient = {...recipientIdentity, installationReference:'installation:other'}
  assert.equal(await auth.authenticateRecipient(recipientToken),undefined)
  recipient = recipientIdentity

  let release
  pending = new Promise(resolve=>{release=resolve})
  const started = new Promise(resolve=>{entered=resolve})
  const inFlight = auth.authenticateRecipient(recipientToken)
  try {
    await Promise.race([started, inFlight.then(() => {throw new Error('Recipient lookup did not reach the live authority.')})])
    await writer.revoke('recipient',recipientBinding)
  } finally {
    release()
    await inFlight
    pending = undefined
  }
  assert.equal(await inFlight,undefined)
  const replacement = gateway.createFirestoreDocumentAccessAdmissions(second,prefix,keys,dependencies)
  assert.equal(await replacement.resolveRecipient(recipientBinding),undefined)
  assert.deepEqual(await replacement.resolveWorkload(recipientBinding),workloadIdentity)
  await writer.revoke('workload',recipientBinding)
  assert.equal(await replacement.resolveWorkload(recipientBinding),undefined)

  assert.equal(await writer.admitRecipient({binding:recipientBinding,identity:recipientIdentity,
    connectionReference:recipientConnection,expiresAt:expiry}),false)
  now = expiry
  assert.equal(await replacement.resolveSource(binding),undefined)
  for (const name of ['document_token_admissions','document_token_revocations']) {
    const rows = await first.collection(prefix+name).get()
    assert.ok(rows.size > 0)
    assert.ok(rows.docs.every(row => Number.isSafeInteger(row.get('deleteAfter')?.seconds)))
    const raw = JSON.stringify(rows.docs.map(row => [row.id,row.data()]))
    for (const secret of [binding.tokenId,recipientBinding.tokenId,sourceIdentity.organizationReference,
      recipientIdentity.installationReference,recipientConnection,sourceToken,recipientToken]) assert.equal(raw.includes(secret),false)
  }
})

test('durably binds supplier delivery authority and denies a revoked token on another Firestore client', {timeout: 15_000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const first = new Firestore({projectId: 'gudi-disclosures-emulator'})
  const second = new Firestore({projectId: 'gudi-disclosures-emulator'})
  t.after(async () => {await Promise.all([first.terminate(), second.terminate()])})
  const prefix = 'antifraud_sender_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const binding = {issuer: 'https://identity.example.invalid', subject: 'supplier-service', clientId: 'sender-client', tokenId: 'sender-token'}
  const identity = {senderReference: 'did:example:supplier', serviceReference: 'service:invoice-delivery',
    capabilities: ['confidential-artifact:write']}
  let now = 1800000000
  let live = {...identity, capabilities: [...identity.capabilities, 'linked-document:register']}
  let pending
  let started
  const authority = {
    now: () => now,
    async resolveSourceAssignment() {},
    async resolveDisclosureRecipient() {},
    async resolveInvoiceSender(expected) {
      assert.deepEqual(expected, {senderReference: identity.senderReference, serviceReference: identity.serviceReference})
      if (pending) { started(); await pending }
      return live
    },
  }
  const writer = gateway.createFirestoreDocumentAccessAdmissions(first, prefix, keys, authority)
  const reader = gateway.createFirestoreDocumentAccessAdmissions(second, prefix, keys, authority)
  const admission = {binding, identity, expiresAt: now + 60}
  assert.equal(await writer.admitInvoiceSender(admission), true)
  assert.equal(await writer.admitInvoiceSender(admission), true)
  assert.equal(await writer.admitInvoiceSender({...admission, identity: {...identity, capabilities: live.capabilities}}), false)
  assert.deepEqual(await reader.resolveInvoiceSender(binding), {
    senderReference: identity.senderReference, serviceReference: identity.serviceReference, capabilities: identity.capabilities,
  })
  assert.equal(await reader.resolveSource(binding), undefined)
  await writer.revoke('source', binding)
  assert.ok(await reader.resolveInvoiceSender(binding))
  assert.equal(await reader.resolveInvoiceSender({...binding, clientId: 'another-client'}), undefined)
  live = {...live, serviceReference: 'service:replacement'}
  assert.equal(await reader.resolveInvoiceSender(binding), undefined)
  live = {...identity, senderReference: 'did:example:other-supplier'}
  assert.equal(await reader.resolveInvoiceSender(binding), undefined)
  live = {...identity, capabilities: ['linked-document:register']}
  assert.equal(await reader.resolveInvoiceSender(binding), undefined)
  live = identity

  let release
  pending = new Promise(resolve => { release = resolve })
  const lookupEntered = new Promise(resolve => { started = resolve })
  const inFlight = reader.resolveInvoiceSender(binding)
  try {
    await Promise.race([lookupEntered, inFlight.then(() => { throw new Error('Supplier lookup did not reach live authority.') })])
    await writer.revoke('invoice-sender', binding)
  } finally {
    release()
    await inFlight
    pending = undefined
  }
  assert.equal(await inFlight, undefined)
  assert.equal(await writer.admitInvoiceSender(admission), false)
  const replacement = gateway.createFirestoreDocumentAccessAdmissions(second, prefix, keys, authority)
  assert.equal(await replacement.resolveInvoiceSender(binding), undefined)
  const renewed = {...admission, binding: {...binding, tokenId: 'sender-renewed'}}
  assert.equal(await writer.admitInvoiceSender(renewed), true)
  assert.deepEqual(await replacement.resolveInvoiceSender(renewed.binding), {
    senderReference: identity.senderReference, serviceReference: identity.serviceReference, capabilities: identity.capabilities,
  })
  now = renewed.expiresAt
  assert.equal(await replacement.resolveInvoiceSender(renewed.binding), undefined)
  for (const name of ['document_token_admissions', 'document_token_revocations']) {
    const rows = await second.collection(prefix + name).get()
    assert.ok(rows.size > 0)
    assert.ok(rows.docs.every(row => Number.isSafeInteger(row.get('deleteAfter')?.seconds)))
    const raw = JSON.stringify(rows.docs.map(row => [row.id, row.data()]))
    for (const secret of [binding.tokenId, binding.subject, identity.senderReference, identity.serviceReference]) {
      assert.equal(raw.includes(secret), false)
    }
  }
})
