// Runs the mapped ERPNext draft importer under a live source authorization.
import {spawn} from 'node:child_process'
import {once} from 'node:events'
import {readFile} from 'node:fs/promises'
import {createInterface} from 'node:readline'
import {fileURLToPath, pathToFileURL} from 'node:url'
import * as sdk from 'antifraud-sdk-node-ts'

const destination = fileURLToPath(new URL('./gudi_erpnext_worker.py', import.meta.url))
const steps = new Set(['draft', 'attachment', 'ubl-attachment'])

export async function importAuthorizedInvoice({read, profile, erpnextOrigin, credential, caFile, allowLoopbackTest = false}) {
  const {sourceOrganizationReference, manifestVersion, invoice, pdf: originalPdf, ubl: originalUbl} = await read()
  const pdf = Buffer.from(originalPdf.bytes)
  const ubl = Buffer.from(originalUbl.bytes)
  const request = JSON.stringify({
    profile, erpnextOrigin, credential, caFile, allowLoopbackTest,
    sourceOrganizationReference, manifestVersion, invoice, pdf: pdf.toString('base64'), ubl: ubl.toString('base64'),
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
      const current = await read()
      if (current.manifestVersion !== manifestVersion || current.sourceOrganizationReference !== sourceOrganizationReference
        || !pdf.equals(current.pdf.bytes) || !ubl.equals(current.ubl.bytes)) {
        throw new Error('The verified invoice changed before the ERPNext write.')
      }
      child.stdin.write('approved\n')
    }
    if (await closed !== 0 || !result) throw new Error('ERPNext could not confirm the draft.')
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
  const importPair = pair => importAuthorizedInvoice({...destination, read: () => readInvoice(pair)})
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

async function run(configPath, manifestVersion) {
  if (!configPath || manifestVersion === '') throw new Error('Select the worker configuration and optionally an invoice version.')
  const config = JSON.parse(await readFile(configPath, 'utf8'))
  const bearer = process.env.ANTIFRAUD_ACCOUNTING_BEARER
  const credential = process.env.ERPNEXT_ACCOUNTING_CREDENTIAL
  if (!bearer || !credential) throw new Error('Supply the Gateway and ERPNext worker credentials.')
  if (!sdk.discoverDisclosedInvoicePairs || !sdk.readDisclosedInvoiceForDraft) {
    throw new Error('Install the approved SDK with invoice discovery and draft readback.')
  }
  const client = new sdk.AntifraudGatewayClient({
    baseUrl: config.gatewayOrigin,
    bearerCredential: async () => bearer,
    allowLocalTestEndpoint: config.allowLoopbackTest === true,
  })
  return importDisclosedInvoices({
    discover: () => sdk.discoverDisclosedInvoicePairs(client),
    readInvoice: pair => sdk.readDisclosedInvoiceForDraft(client, pair),
    manifestVersion,
    profile: config.profile, erpnextOrigin: config.erpnextOrigin, caFile: config.erpnextCaFile,
    allowLoopbackTest: config.allowLoopbackTest === true, credential,
  })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const result = await run(...process.argv.slice(2))
    console.log(JSON.stringify(result))
    if (result.unconfirmed) process.exitCode = 1
  } catch {
    console.error('The ERPNext invoice import could not be completed.')
    process.exitCode = 1
  }
}
