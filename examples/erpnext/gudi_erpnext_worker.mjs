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

async function run(configPath, manifestVersion) {
  if (!configPath || !manifestVersion) throw new Error('Select the worker configuration and invoice version.')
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
  const pairs = await sdk.discoverDisclosedInvoicePairs(client)
  const pair = pairs.find(candidate => candidate.manifestVersion === manifestVersion
    && candidate.sourceOrganizationReference === config.profile.source_organization_reference)
  if (!pair) throw new Error('No verified invoice matches the selected source and version.')
  return importAuthorizedInvoice({
    read: () => sdk.readDisclosedInvoiceForDraft(client, pair),
    profile: config.profile, erpnextOrigin: config.erpnextOrigin, caFile: config.erpnextCaFile,
    allowLoopbackTest: config.allowLoopbackTest === true, credential,
  })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    console.log(JSON.stringify(await run(...process.argv.slice(2))))
  } catch {
    console.error('The selected invoice could not be confirmed as an ERPNext draft.')
    process.exitCode = 1
  }
}
