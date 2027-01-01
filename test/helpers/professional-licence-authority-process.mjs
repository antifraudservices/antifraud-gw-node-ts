// Flow contract: use private parent-child IPC to exercise the deployed-shaped authority module in a separate worker.
// Checkout, signer and Stripe credential custody stay with the explicitly configured test authority.
import {fork} from 'node:child_process'
import {randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {rm, writeFile} from 'node:fs/promises'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'

const childPath = fileURLToPath(new URL('./professional-licence-authority-child.cjs', import.meta.url))
const enrollmentMethods = new Set(['resolveLicenseInvoiceDeliveryReadiness', 'resolveLicenseInvoiceDelivery'])
const custodyMethods = {
  isCurrent: ['isCurrent'],
  readSellerCredential: ['readSellerCredential'],
  readBuyerCredential: ['readBuyerCredential'],
  readDeliveryCredential: ['readDeliveryCredential'],
  prepareInvoiceIssuance: ['prepareInvoiceIssuance'],
  getOrSignInvoiceProof: ['getOrSignInvoiceProof'],
  'seller-seal': ['sellerInvoiceCommunication', 'seal'],
  'seller-open': ['sellerInvoiceCommunication', 'openVerifiedReply'],
  'buyer-seal': ['buyerInvoiceCommunication', 'seal'],
  'buyer-open': ['buyerInvoiceCommunication', 'openVerifiedReply'],
  'delivery-seal': ['deliveryInvoiceCommunication', 'seal'],
  'delivery-open': ['deliveryInvoiceCommunication', 'openVerifiedReply'],
}

export async function startProfessionalLicenceAuthorityChild({directory, worker, authority, certificate}) {
  const modulePath = join(directory, 'mounted-invoice-authority-' + randomUUID() + '.cjs')
  await writeFile(modulePath, 'module.exports = require(' + JSON.stringify(childPath) + ').authority\n',
    {mode: 0o600, flag: 'wx'})
  const child = fork(childPath, [worker], {
    cwd: directory, execArgv: [], serialization: 'advanced', stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
    env: {NODE_ENV: 'test', PATH: process.env.PATH, NODE_EXTRA_CA_CERTS: certificate,
      PROFESSIONAL_STRIPE_INVOICE_AUTHORITY_MODULE: modulePath},
  })
  const enrollments = new Map()
  const exited = once(child, 'exit')
  let active
  let sequence = 0
  const finish = (error, result) => {
    const request = active
    if (!request) return
    active = undefined
    clearTimeout(request.timer)
    enrollments.clear()
    if (error) request.reject(error)
    else request.resolve(result)
  }
  child.on('error', error => finish(error))
  child.once('exit', () => finish(new Error('The invoice acceptance worker exited.')))
  child.on('message', async message => {
    if (message.type === 'worker-result' && message.id === active?.id) {
      finish(message.error ? new Error(message.error) : undefined, message.result)
    }
    if (message.type !== 'authority-call' || !active) return
    try {
      const result = await callAuthority(message)
      if (child.connected) child.send({type: 'authority-result', id: message.id, result})
    } catch {
      if (child.connected) child.send({type: 'authority-result', id: message.id, error: 'The enrolled authority rejected the operation.'})
    }
  })

  async function callAuthority({operation, input, handle}) {
    if (enrollmentMethods.has(operation) && handle === undefined) {
      const approved = await authority[operation](input)
      if (!approved) return
      const {issuerReference, recipientReference, recipientIndexReference, recipientScopeDigest, destination, sellerGatewayOrigin} = approved
      const key = randomUUID()
      enrollments.set(key, {permission: operation, approved})
      return {handle: key, properties: {issuerReference, recipientReference, recipientIndexReference, recipientScopeDigest, destination, sellerGatewayOrigin}}
    }
    const enrolled = enrollments.get(handle)
    const path = Object.hasOwn(custodyMethods, operation) && custodyMethods[operation]
    if (!enrolled || !path || (operation !== 'isCurrent' && enrolled.permission !== 'resolveLicenseInvoiceDelivery')) {
      throw new Error('Unknown authority lease or operation.')
    }
    const [first, second] = path
    const owner = second ? enrolled.approved[first] : enrolled.approved
    return owner[second || first](input)
  }

  return {
    call(operation, input) {
      if (active || !child.connected) throw new Error('The invoice acceptance worker is unavailable.')
      const id = ++sequence
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          finish(new Error('The invoice acceptance worker timed out.'))
          child.kill()
        }, 60_000)
        active = {id, resolve, reject, timer}
        child.send({type: 'worker-call', operation, input, id}, error => {if (error) finish(error)})
      })
    },
    async close() {
      if (child.connected) child.disconnect()
      await exited
      await rm(modulePath, {force: true})
    },
  }
}
