// Flow contract: a separate Node worker loads the mounted invoice authority. Only enrolled methods cross private process IPC. Payment credentials remain in the parent, binary signing input survives, and withdrawing enrollment withholds a second operation.
import assert from 'node:assert/strict'
import {mkdtemp, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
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
