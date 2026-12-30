// Mounted acceptance adapter. The worker receives only the methods exposed by the owned parent process.
const pending = new Map()
let sequence = 0

function remote(operation, input, handle) {
  const id = ++sequence
  return new Promise((resolve, reject) => {
    pending.set(id, {resolve, reject})
    process.send({type: 'authority-call', id, operation, input, handle})
  })
}

async function enroll(operation, input) {
  const selected = await remote(operation, input)
  if (!selected) return
  const {handle, properties} = selected
  const call = name => value => remote(name, value, handle)
  const communication = label => ({
    seal: call(label + '-seal'), openVerifiedReply: call(label + '-open'),
  })
  return {
    ...properties, isCurrent: call('isCurrent'),
    ...(operation === 'resolveLicenseInvoiceDelivery' ? {
      readSellerCredential: call('readSellerCredential'),
      readBuyerCredential: call('readBuyerCredential'),
      readDeliveryCredential: call('readDeliveryCredential'),
      prepareInvoiceIssuance: call('prepareInvoiceIssuance'),
      getOrSignInvoiceProof: call('getOrSignInvoiceProof'),
      sellerInvoiceCommunication: communication('seller'),
      buyerInvoiceCommunication: communication('buyer'),
      deliveryInvoiceCommunication: communication('delivery'),
    } : {}),
  }
}

module.exports.authority = {
  resolveLicenseInvoiceDeliveryReadiness: input => enroll('resolveLicenseInvoiceDeliveryReadiness', input),
  resolveLicenseInvoiceDelivery: input => enroll('resolveLicenseInvoiceDelivery', input),
}

if (require.main === module) {
  const worker = require(process.argv[2])
  const actions = new Set(['validateInvoiceDeliveryConfiguration', 'checkInvoiceDeliveryReadiness', 'deliverConfirmedLicenseInvoice'])
  process.on('message', async message => {
    if (message.type === 'authority-result') {
      const call = pending.get(message.id)
      pending.delete(message.id)
      if (message.error) call?.reject(new Error(message.error))
      else call?.resolve(message.result)
    }
    if (message.type === 'worker-call' && actions.has(message.operation)) {
      try {
        const result = await worker[message.operation](message.input)
        process.send({type: 'worker-result', id: message.id, result})
      } catch (error) {
        process.send({type: 'worker-result', id: message.id, error: error.message})
      }
    }
  })
  process.once('disconnect', () => process.exit(0))
}
