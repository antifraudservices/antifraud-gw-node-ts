// Flow contract: a separate Node worker loads the mounted invoice authority. Only enrolled methods cross private process IPC. Payment credentials remain in the parent, binary signing input survives, an opt-in private handoff contains only the confirmed Order fields, and withdrawing enrollment withholds a second operation. The ERP process mounts only seal and verify operations over a separate owner-only socket.
import assert from 'node:assert/strict'
import {access, mkdtemp, readFile, rm, stat, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import test from 'node:test'

test('mounts the invoice authority in a separate worker and preserves scoped custody', {timeout: 15_000}, async t => {
  const previous = process.env.ANTIFRAUD_TEST_STRIPE_SANDBOX_KEY
  process.env.ANTIFRAUD_TEST_STRIPE_SANDBOX_KEY = 'rk_test_parent_fixture'
  t.after(() => {
    if (previous === undefined) delete process.env.ANTIFRAUD_TEST_STRIPE_SANDBOX_KEY
    else process.env.ANTIFRAUD_TEST_STRIPE_SANDBOX_KEY = previous
  })
  const {startProfessionalLicenceAuthorityChild} = await import('./helpers/professional-licence-authority-process.mjs')
  const root = await mkdtemp(join(tmpdir(), 'licensed-authority-'))
  t.after(() => rm(root, {recursive: true, force: true}))
  const worker = join(root, 'worker.cjs')
  await writeFile(worker, `
    const authority = require(process.env.PROFESSIONAL_STRIPE_INVOICE_AUTHORITY_MODULE)
    exports.validateInvoiceDeliveryConfiguration = () => {
      if (process.env.ANTIFRAUD_TEST_STRIPE_SANDBOX_KEY) throw new Error('Payment secret reached worker')
    }
    exports.checkInvoiceDeliveryReadiness = async input => {
      const lease = await authority.resolveLicenseInvoiceDeliveryReadiness(input)
      return lease && await lease.isCurrent() ? lease.destination : false
    }
    exports.deliverConfirmedLicenseInvoice = async input => {
      const lease = await authority.resolveLicenseInvoiceDelivery(input)
      if (!lease || !await lease.isCurrent() || !await lease.prepareInvoiceIssuance(input)) throw new Error('Denied invoice')
      const proof = await lease.getOrSignInvoiceProof({payload: new Uint8Array([7, 4])})
      return {pid: process.pid, proof}
    }
  `, {mode: 0o600})
  let enrolled = true
  const destination = {recipientReference: 'did:web:buyer.example', serviceReference: 'https://buyer.example/v1/didcomm/invoice-intake'}
  const parent = await startProfessionalLicenceAuthorityChild({
    directory: root, worker, authority: {
      async resolveLicenseInvoiceDeliveryReadiness(input) {
        if (input.buyer === 'approved') return {destination, isCurrent: async () => enrolled}
      },
      async resolveLicenseInvoiceDelivery(input) {
        if (input.buyer !== 'approved') return
        return {destination, isCurrent: async () => enrolled,
          async prepareInvoiceIssuance() {return enrolled},
          async getOrSignInvoiceProof({payload}) {
            assert.deepEqual(payload, new Uint8Array([7, 4]))
            return 'registered-proof'
          },
        }
      },
    },
  })
  t.after(() => parent.close())
  await parent.call('validateInvoiceDeliveryConfiguration')
  assert.deepEqual(await parent.call('checkInvoiceDeliveryReadiness', {buyer: 'approved'}), destination)
  assert.equal(await parent.call('checkInvoiceDeliveryReadiness', {buyer: 'different'}), false)
  const receipt = await parent.call('deliverConfirmedLicenseInvoice', {buyer: 'approved'})
  assert.notEqual(receipt.pid, process.pid)
  assert.equal(receipt.proof, 'registered-proof')
  enrolled = false
  await assert.rejects(parent.call('deliverConfirmedLicenseInvoice', {buyer: 'approved'}), /denied invoice/i)
})


test('a separate portal process calls only the mounted invoicing actions through a private local socket', async t => {
  const {startProfessionalLicencePortalBridge} = await import('./helpers/professional-licence-portal-bridge.mjs')
  const directory = await mkdtemp(join(tmpdir(), 'licensed-portal-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const calls = []
  const bridge = await startProfessionalLicencePortalBridge({directory, async call(operation, input) {
    calls.push({operation, input})
    if (operation === 'deliverConfirmedLicenseInvoice') throw new Error('internal fixture detail')
    if (operation === 'checkInvoiceDeliveryReadiness') return {recipientIndexReference: 'urn:org:enrolled'}
  }})
  t.after(() => bridge.close())
  assert.equal((await stat(bridge.directory)).mode & 0o777, 0o700)
  const run = code => promisify(execFile)(process.execPath, ['-e', code, bridge.modulePath])
  assert.deepEqual(JSON.parse((await run(
    "require(process.argv[1]).checkInvoiceDeliveryReadiness({offerId:'new-offer'}).then(x=>console.log(JSON.stringify(x)))",
  )).stdout), {recipientIndexReference: 'urn:org:enrolled'})
  await assert.rejects(run(
    "require(process.argv[1]).deliverConfirmedLicenseInvoice({offerId:'denied'}).catch(x=>{console.error(x.message);process.exitCode=1})",
  ), {stderr: 'The enrolled invoice service withheld the operation.\n'})
  assert.deepEqual(calls, [
    {operation: 'checkInvoiceDeliveryReadiness', input: {offerId: 'new-offer'}},
    {operation: 'deliverConfirmedLicenseInvoice', input: {offerId: 'denied'}},
  ])
  await bridge.close()
  await assert.rejects(access(bridge.modulePath), {code: 'ENOENT'})
  await assert.rejects(access(bridge.directory), {code: 'ENOENT'})
})

test('gives an isolated ERPNext process only encrypted accounting custody and closes the mount', async t => {
  const {startProfessionalLicenceAccountingBridge} = await import('./helpers/professional-licence-portal-bridge.mjs')
  const calls = []
  const bridge = await startProfessionalLicenceAccountingBridge({
    async seal(message) {
      calls.push(message)
      return 'protected-request'
    },
    async openVerifiedReply(message) {
      if (message !== 'protected-reply') throw new Error('private diagnostic')
      return {status: 'verified'}
    },
  })
  t.after(() => bridge.close())
  assert.equal((await stat(bridge.directory)).mode & 0o777, 0o700)
  assert.equal((await stat(bridge.modulePath)).mode & 0o777, 0o600)
  const run = code => promisify(execFile)(process.execPath, ['--input-type=module', '-e', code, bridge.modulePath])
  const receipt = await run(`
    const module = await import(process.argv[1])
    const custody = await module.openRegisteredInvoiceCommunication()
    const sealed = await custody.seal({id: 'accounting-request'})
    const reply = await custody.openVerifiedReply('protected-reply')
    console.log(JSON.stringify({sealed, reply, actions: Object.keys(custody).sort()}))
  `)
  assert.deepEqual(JSON.parse(receipt.stdout), {sealed: 'protected-request', reply: {status: 'verified'},
    actions: ['openVerifiedReply', 'seal']})
  assert.deepEqual(calls, [{id: 'accounting-request'}])
  await assert.rejects(run(`
    const module = await import(process.argv[1])
    const custody = await module.openRegisteredInvoiceCommunication()
    try { await custody.openVerifiedReply('wrong') }
    catch (error) { console.error(error.message); process.exitCode = 1 }
  `), {stderr: 'The enrolled invoice service withheld the operation.\n'})
  await bridge.close()
  await assert.rejects(access(bridge.modulePath), {code: 'ENOENT'})
  await assert.rejects(access(bridge.directory), {code: 'ENOENT'})
})


test('captures the exact BFF Order across the private bridge without serializing credentials', async t => {
  const {startProfessionalLicencePortalBridge} = await import('./helpers/professional-licence-portal-bridge.mjs')
  const directory = await mkdtemp(join(tmpdir(), 'licensed-portal-handoff-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const orderPath = join(directory, 'confirmed-order.json')
  const bridge = await startProfessionalLicencePortalBridge({directory, captureOrderPath: orderPath,
    async call() {return {status: 'registered'}}})
  t.after(() => bridge.close())
  const request = {
    gatewayBaseUrl: 'https://127.0.0.1:24443', tenantId: 'buyer', checkoutSessionId: 'cs_test_confirmed',
    invoiceDeliveryTarget: {recipientIndexReference: 'urn:tenant:buyer', recipientScopeDigest: 'a'.repeat(64),
      serviceReference: 'https://127.0.0.1:24444/v1/didcomm/invoice-intake'},
    order: {offerId: 'offer', receipt: {claims: {}}, result: {poll: {body: {data: ['fixture-original']}},
      submit: {body: 'synthetic-irrelevant-metadata'}}},
    bearerCredential: 'synthetic-private-credential',
  }
  const call = async input => promisify(execFile)(process.execPath, ['-e',
    "require(process.argv[1]).deliverConfirmedLicenseInvoice(JSON.parse(process.argv[2])).then(x=>console.log(JSON.stringify(x))).catch(()=>process.exitCode=1)",
    bridge.modulePath, JSON.stringify(input)])
  await call(request)
  const retained = JSON.parse(await readFile(orderPath, 'utf8'))
  assert.equal((await stat(orderPath)).mode & 0o777, 0o600)
  assert.deepEqual(retained, {gatewayBaseUrl: request.gatewayBaseUrl, tenantId: request.tenantId,
    checkoutSessionId: request.checkoutSessionId, invoiceDeliveryTarget: request.invoiceDeliveryTarget,
    order: {offerId: request.order.offerId, receipt: request.order.receipt, result: {poll: request.order.result.poll}}})
  await call(request)
  await assert.rejects(call({...request, checkoutSessionId: 'cs_test_other'}))
  assert.deepEqual(JSON.parse(await readFile(orderPath, 'utf8')), retained)
})
