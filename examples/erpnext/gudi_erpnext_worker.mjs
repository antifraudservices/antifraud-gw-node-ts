// Runs the mapped ERPNext draft importer under a live source authorization.
import {spawn} from 'node:child_process'
import {once} from 'node:events'
import {readFile} from 'node:fs/promises'
import {createInterface} from 'node:readline'
import {isAbsolute} from 'node:path'
import {fileURLToPath, pathToFileURL} from 'node:url'
import * as sdk from 'antifraud-sdk-node-ts'

const destination = fileURLToPath(new URL('./gudi_erpnext_worker.py', import.meta.url))
const steps = new Set(['draft', 'attachment', 'ubl-attachment', 'checkout-receipt-attachment'])

function exactCheckoutReceipt(original, invoice) {
  if (!original?.bytes?.byteLength || original.bytes.byteLength > 4096) {
    throw new Error('A verified checkout receipt is required for this installation.')
  }
  const bytes = Buffer.from(original.bytes)
  const payload = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes))
  const amount = /^(\d+)(?:\.(\d{1,2}))?$/u.exec(invoice.payableAmount)
  const total = amount && BigInt(amount[1] + (amount[2] ?? '').padEnd(2, '0'))
  if (!payload || payload.environment !== 'sandbox' || payload.invoiceReference !== invoice.invoiceId
    || payload.currency !== invoice.currency || !Number.isSafeInteger(payload.amountTotalMinor) || payload.amountTotalMinor < 0
    || BigInt(payload.amountTotalMinor) !== total
    || payload.paymentStatus !== (payload.amountTotalMinor === 0 ? 'no-payment-required' : 'paid')) {
    throw new Error('The checkout receipt does not match the authorized invoice.')
  }
  return bytes
}

export async function importAuthorizedInvoice({read, profile, erpnextOrigin, credential, caFile, allowLoopbackTest = false}) {
  const {sourceOrganizationReference, manifestVersion, invoice, pdf: originalPdf, ubl: originalUbl, checkoutReceipt: originalReceipt} = await read()
  const pdf = Buffer.from(originalPdf.bytes)
  const ubl = Buffer.from(originalUbl.bytes)
  const checkoutReceipt = profile.require_checkout_receipt === true ? exactCheckoutReceipt(originalReceipt, invoice) : undefined
  async function requireCurrentInvoice() {
    const current = await read()
    if (current.manifestVersion !== manifestVersion || current.sourceOrganizationReference !== sourceOrganizationReference
      || !pdf.equals(current.pdf.bytes) || !ubl.equals(current.ubl.bytes)
      || (checkoutReceipt && !checkoutReceipt.equals(exactCheckoutReceipt(current.checkoutReceipt, current.invoice)))) {
      throw new Error('The verified invoice changed during ERPNext reconciliation.')
    }
  }
  const request = JSON.stringify({
    profile, erpnextOrigin, credential, caFile, allowLoopbackTest,
    sourceOrganizationReference, manifestVersion, invoice, pdf: pdf.toString('base64'), ubl: ubl.toString('base64'),
    ...(checkoutReceipt ? {checkoutReceipt: checkoutReceipt.toString('base64')} : {}),
  })
  const child = spawn('python3', ['-u', '-B', destination], {
    stdio: ['pipe', 'pipe', 'ignore'],
    env: {PATH: process.env.PATH, PYTHONNOUSERSITE: '1'},
    signal: AbortSignal.timeout(180_000),
  })
  child.stdin.on('error', () => {})
  const closed = once(child, 'close').then(([code]) => code, () => undefined)
  let result
  try {
    child.stdin.write(request + '\n')
    for await (const line of createInterface({input: child.stdout, crlfDelay: Infinity})) {
      const reply = JSON.parse(line)
      if (reply.draftReference && typeof reply.draftReference === 'string' && !result) {
        result = {draftReference: reply.draftReference}
        child.stdin.end()
        continue
      }
      if (result || !steps.has(reply.check)) throw new Error('Invalid ERPNext worker response.')
      await requireCurrentInvoice()
      child.stdin.write('approved\n')
    }
    if (await closed !== 0 || !result) throw new Error('ERPNext could not confirm the draft.')
    await requireCurrentInvoice()
    return result
  } finally {
    child.stdin.end()
    if (child.exitCode === null && child.signalCode === null) child.kill()
    await closed
  }
}

export async function importDisclosedInvoices({discover, readInvoice, manifestVersion, ...destination}) {
  if (!destination.profile?.source_organization_reference?.trim()) {
    throw new Error('The ERPNext installation requires an approved source organization.')
  }
  const pairs = (await discover()).filter(
    pair => pair.sourceOrganizationReference === destination.profile.source_organization_reference,
  )
  const importPair = pair => {
    const {sourceOrganizationReference, manifestVersion} = pair
    return importAuthorizedInvoice({...destination, async read() {
      const current = await readInvoice(pair)
      if (current.sourceOrganizationReference !== sourceOrganizationReference || current.manifestVersion !== manifestVersion) {
        throw new Error('The verified invoice does not match the selected source and version.')
      }
      return current
    }})
  }
  if (manifestVersion !== undefined) {
    const pair = pairs.find(candidate => candidate.manifestVersion === manifestVersion)
    if (!pair) throw new Error('No verified invoice matches the selected source and version.')
    return importPair(pair)
  }

  const result = {confirmed: 0, unconfirmed: 0}
  for (const pair of pairs) {
    try {
      await importPair(pair)
      result.confirmed++
    } catch {
      result.unconfirmed++
    }
  }
  return result
}

export function createDisclosedInvoiceSource(invoiceSdk, client, requireCheckoutReceipt) {
  return {
    discover: () => invoiceSdk.discoverDisclosedInvoicePairs(client),
    async readInvoice(pair) {
      const invoice = await invoiceSdk.readDisclosedInvoiceForDraft(client, pair)
      if (!requireCheckoutReceipt) return invoice
      if (typeof client.readDisclosedCheckoutReceipt !== 'function') {
        throw new Error('Install the approved SDK with scoped checkout receipt downloads.')
      }
      return {...invoice, checkoutReceipt: await client.readDisclosedCheckoutReceipt(pair.pdf.id, pair.ubl.id,
        {pdfArtifactId: pair.pdf.artifactId, manifestVersion: pair.manifestVersion})}
    },
  }
}

async function checkDestination(config, credential) {
  if (!credential) throw new Error('Supply the ERPNext worker credential.')
  const child = spawn('python3', ['-u', '-B', destination], {
    stdio: ['pipe', 'pipe', 'ignore'],
    env: {PATH: process.env.PATH, PYTHONNOUSERSITE: '1'},
    signal: AbortSignal.timeout(45_000),
  })
  const closed = once(child, 'close').then(([code]) => code, () => undefined)
  child.stdin.on('error', () => {})
  child.stdin.end(JSON.stringify({checkDestination: true, credential, erpnextOrigin: config.erpnextOrigin,
    caFile: config.erpnextCaFile, allowLoopbackTest: config.allowLoopbackTest === true}) + '\n')
  let output = ''
  for await (const chunk of child.stdout) output += chunk.toString('utf8')
  if (await closed !== 0 || JSON.parse(output)?.erpnextDestinationReady !== true) {
    throw new Error('ERPNext did not confirm accounting read access.')
  }
  return {erpnextDestinationReady: true}
}

async function run(configPath, manifestVersion) {
  if (!configPath || manifestVersion === '') throw new Error('Select the worker configuration and optionally an invoice version.')
  const config = JSON.parse(await readFile(configPath, 'utf8'))
  const bearer = process.env.ANTIFRAUD_ACCOUNTING_BEARER
  const credential = process.env.ERPNEXT_ACCOUNTING_CREDENTIAL
  if (manifestVersion === '--check-destination') return checkDestination(config, credential)
  if (!bearer || !credential) throw new Error('Supply the Gateway and ERPNext worker credentials.')
  if (!sdk.discoverDisclosedInvoicePairs || !sdk.readDisclosedInvoiceForDraft) {
    throw new Error('Install the approved SDK with invoice discovery and draft readback.')
  }
  const custodyPath = process.env.ANTIFRAUD_ACCOUNTING_COMMUNICATION_MODULE
  if (!custodyPath || !isAbsolute(custodyPath) || !/\.m?js$/u.test(custodyPath)
    || typeof sdk.AntifraudGatewayClient.prototype.prepareDisclosedInvoiceVerification !== 'function') {
    throw new Error('Encrypted accounting requires an approved custody module and compatible SDK.')
  }
  const {openRegisteredInvoiceCommunication} = await import(pathToFileURL(custodyPath).href)
  if (typeof openRegisteredInvoiceCommunication !== 'function') throw new Error('Missing registered accounting custody.')
  const invoiceCommunication = await openRegisteredInvoiceCommunication()
  if (typeof invoiceCommunication?.seal !== 'function' || typeof invoiceCommunication?.openVerifiedReply !== 'function') {
    throw new Error('Missing registered accounting custody.')
  }
  const client = new sdk.AntifraudGatewayClient({
    baseUrl: config.gatewayOrigin,
    bearerCredential: async () => bearer,
    allowLocalTestEndpoint: config.allowLoopbackTest === true,
    invoiceCommunication,
  })
  return importDisclosedInvoices({
    ...createDisclosedInvoiceSource(sdk, client, config.profile?.require_checkout_receipt === true),
    manifestVersion,
    profile: config.profile, erpnextOrigin: config.erpnextOrigin, caFile: config.erpnextCaFile,
    allowLoopbackTest: config.allowLoopbackTest === true, credential,
  })
}

if (import.meta.main) {
  try {
    const result = await run(...process.argv.slice(2))
    console.log(JSON.stringify(result))
    if (result.unconfirmed) process.exitCode = 1
  } catch {
    console.error('The ERPNext invoice import could not be completed.')
    process.exitCode = 1
  }
}
