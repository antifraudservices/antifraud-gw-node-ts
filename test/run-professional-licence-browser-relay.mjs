// Flow contract: the unpublished local relay verifies the open Stripe Sandbox quote and completes the exact browser Order through the registered PostgreSQL Vault and real ERPNext worker. It emits the mount path and exposes success only after the acceptance process confirms the original documents, replay and revocation.
import {execFile, spawn} from 'node:child_process'
import {once} from 'node:events'
import {readFile, writeFile} from 'node:fs/promises'
import {createRequire} from 'node:module'
import {isAbsolute, join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {promisify} from 'node:util'
import {canonicalRequestDigest} from 'antifraud-data-utils-ts/clearing-house'
import {verifyOpenStripeCheckout} from '../dist/stripe-sandbox-licence-payment.js'
import {captureConfirmedOrder, startProfessionalLicencePortalBridge} from './helpers/professional-licence-portal-bridge.mjs'
import {createProfessionalLicenceBrowserRelay, paidBrowserBuyerScope} from './helpers/professional-licence-browser-relay.mjs'

function requiredLocalOrigin(name) {
  const value = process.env[name] ?? ''
  const url = URL.parse(value)
  if (!url || url.origin !== value || url.protocol !== 'https:' || url.hostname !== '127.0.0.1' || !url.port) {
    throw new Error(name + ' requires an exact loopback HTTPS origin.')
  }
  return value
}
const gatewayBaseUrl = requiredLocalOrigin('ANTIFRAUD_TEST_PAID_CHECKOUT_ISSUER_ORIGIN')
const intakeOrigin = requiredLocalOrigin('ANTIFRAUD_TEST_PAID_BROWSER_INTAKE_ORIGIN')
const tenantId = process.env.ANTIFRAUD_TEST_PAID_BROWSER_TENANT_ID ?? ''
const stripeKey = process.env.ANTIFRAUD_TEST_STRIPE_SANDBOX_KEY ?? ''
if (!/^[-A-Za-z0-9]+$/u.test(tenantId) || tenantId === 'host' || !/^(rk|sk)_test_[A-Za-z0-9_]+$/u.test(stripeKey)) {
  throw new Error('Select the synthetic buyer and restricted Stripe Sandbox credential.')
}
for (const key of ['ANTIFRAUD_TEST_COMMUNICATION_CANDIDATE', 'ANTIFRAUD_TEST_NODE_SDK_CANDIDATE',
  'ANTIFRAUD_TEST_CH_PERSONAL_ROOT', 'ANTIFRAUD_TEST_CH_TLS_KEY', 'NODE_EXTRA_CA_CERTS',
  'ANTIFRAUD_TEST_REGISTERED_LICENCE_WORKER', 'ANTIFRAUD_TEST_REGISTERED_LICENCE_PACKAGES', 'ANTIFRAUD_TEST_SOS_POSTGRES_MODULE']) {
  if (!isAbsolute(process.env[key] ?? '')) throw new Error(key + ' is required for the paid browser fixture.')
}
const load = createRequire(join(process.env.ANTIFRAUD_TEST_REGISTERED_LICENCE_PACKAGES, 'package.json'))
const {AntifraudGatewayClient} = load('antifraud-sdk-node-ts')
if (AntifraudGatewayClient?.supportsRegisteredInvoiceIssuance !== true
  || typeof load('sos-sdk-node-ts').readConfirmedSandboxLicenseOrder !== 'function'
  || typeof load('fhir-data-utils-ts').readIssuedInvoiceCollection !== 'function') {
  throw new Error('Install the approved registered invoice worker packages before opening Checkout.')
}
const firestoreEmulator = process.env.FIRESTORE_EMULATOR_HOST ?? ''
const postgres = URL.parse(process.env.ANTIFRAUD_TEST_POSTGRES_URL ?? '')
if (!/^127\.0\.0\.1:[0-9]+$/u.test(firestoreEmulator) || postgres?.protocol !== 'postgresql:' || postgres.hostname !== '127.0.0.1') {
  throw new Error('The relay requires the isolated Firestore emulator and PostgreSQL Vault.')
}
const recipientIndexReference = 'urn:tenant:' + tenantId
const target = {
  recipientIndexReference, serviceReference: intakeOrigin + '/v1/didcomm/invoice-intake',
  recipientScopeDigest: canonicalRequestDigest([paidBrowserBuyerScope.tenantId, paidBrowserBuyerScope.organizationReference]),
}
const fixture = fileURLToPath(new URL('./firestore-invoice-communication-http.emulator.mjs', import.meta.url))
const cwd = fileURLToPath(new URL('../', import.meta.url))
const stop = new AbortController()
const relay = createProfessionalLicenceBrowserRelay({
  async checkReadiness(input) {
    if (input?.tenantId !== tenantId || input.gatewayBaseUrl !== gatewayBaseUrl || input.checkout?.currency !== 'CAD') return false
    await verifyOpenStripeCheckout({...input.checkout, offerId: input.offerId, tenantId}, stripeKey)
    return target
  },
  async runAcceptance(input) {
    const handoff = join(bridge.directory, 'confirmed-order.json')
    const outcome = join(bridge.directory, 'accepted-order.json')
    await captureConfirmedOrder(handoff, input)
    const env = {...process.env, ANTIFRAUD_TEST_PAID_CHECKOUT_PORTAL_HANDOFF: handoff,
      ANTIFRAUD_TEST_PAID_CHECKOUT_PORTAL_RESULT: outcome, ANTIFRAUD_TEST_REAL_ERPNEXT: 'true',
      ANTIFRAUD_TEST_VAULT_ERPNEXT: 'true', ANTIFRAUD_TEST_REGISTERED_INVOICE_GRANTS: 'true',
      ANTIFRAUD_TEST_REGISTERED_INVOICE_ISSUANCE: 'true'}
    for (const key of ['ANTIFRAUD_TEST_PAID_CHECKOUT_INVOICE_BUNDLE', 'ANTIFRAUD_TEST_PAID_CHECKOUT_SESSION_ID',
      'ANTIFRAUD_TEST_ZERO_SANDBOX_CHECKOUT', 'ANTIFRAUD_TEST_ARCHIVED_ERP_DRAFT_CONFLICT']) delete env[key]
    const child = spawn(process.execPath, ['--test', fixture], {cwd, env, signal: stop.signal, stdio: ['ignore', 'inherit', 'inherit']})
    const [code] = await once(child, 'close')
    if (code !== 0) throw new Error('The registered paid licence fixture failed.')
    return JSON.parse(await readFile(outcome, 'utf8'))
  },
})
const bridge = await startProfessionalLicencePortalBridge({call: relay})
try {
  const run = promisify(execFile)
  const {stdout} = await run('docker', ['exec', 'gudi-erpnext-sandbox-backend-1', 'cat',
    '/home/frappe/frappe-bench/sites/.gudi-probe-credentials'], {timeout: 15_000})
  const {allowed} = JSON.parse(stdout)
  const worker = fileURLToPath(new URL('../examples/erpnext/gudi_erpnext_worker.mjs', import.meta.url))
  const configPath = join(bridge.directory, 'erpnext-preflight.json')
  await writeFile(configPath, JSON.stringify({erpnextOrigin: 'http://127.0.0.1:18084', allowLoopbackTest: true}), {mode: 0o600})
  const readiness = await run(process.execPath, [worker, configPath, '--check-destination'], {
    env: {PATH: process.env.PATH, ERPNEXT_ACCOUNTING_CREDENTIAL: allowed}, timeout: 50_000,
  })
  if (JSON.parse(readiness.stdout)?.erpnextDestinationReady !== true) throw new Error('ERPNext is unavailable.')
  console.log(JSON.stringify({localStripeInvoiceDeliveryModule: bridge.modulePath,
    localStripeRelayResultFile: join(bridge.directory, 'accepted-order.json')}))
  await new Promise(resolve => {
    process.once('SIGTERM', resolve)
    process.once('SIGINT', resolve)
  })
} catch {
  console.error('The local licence relay could not confirm the configured ERPNext destination.')
  process.exitCode = 1
} finally {
  stop.abort()
  await bridge.close()
}
