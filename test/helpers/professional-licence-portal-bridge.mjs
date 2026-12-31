// Local portal and accounting workers call enrolled operations without receiving signing or Stripe credentials.
import {once} from 'node:events'
import {mkdtemp, rm, writeFile} from 'node:fs/promises'
import {createServer} from 'node:http'
import {join} from 'node:path'
import {randomUUID} from 'node:crypto'

const invoicingActions = ['validateInvoiceDeliveryConfiguration', 'checkInvoiceDeliveryReadiness', 'deliverConfirmedLicenseInvoice']
const maximumRequestBytes = 16 * 1024 * 1024

export function startProfessionalLicencePortalBridge({directory, call}) {
  return startBridge({packageDirectory: directory, extension: 'cjs', actions: invoicingActions, call,
    renderModule(socketPath) {
      return renderClient(socketPath, 'const {request} = require("node:http")', 16_384) + `
for (const operation of ${JSON.stringify(invoicingActions)}) exports[operation] = input => invoke(operation, input)
`
    },
  })
}

export function startProfessionalLicenceAccountingBridge(custody) {
  const actions = ['seal', 'openVerifiedReply']
  return startBridge({extension: 'mjs', actions, call: (operation, input) => custody[operation](input),
    renderModule(socketPath) {
      return renderClient(socketPath, 'import {request} from "node:http"', maximumRequestBytes) + `
export async function openRegisteredInvoiceCommunication() {
  return {seal: input => invoke('seal', input), openVerifiedReply: input => invoke('openVerifiedReply', input)}
}
`
    },
  })
}

async function startBridge({packageDirectory, extension, actions, call, renderModule}) {
  // A short, owner-only temporary directory also fits Unix socket path limits on macOS.
  const directory = await mkdtemp('/tmp/af-licence-')
  const socketPath = join(directory, 'worker.sock')
  const modulePath = join(packageDirectory ?? directory, 'invoice-bridge-' + randomUUID() + '.' + extension)
  const server = createServer(async (request, response) => {
    const reply = (status, body) => response.writeHead(status, {'content-type': 'application/json',
      'cache-control': 'no-store', connection: 'close'}).end(JSON.stringify(body))
    const operation = request.url?.slice(1)
    if (request.method !== 'POST' || !actions.includes(operation) || request.headers['content-type'] !== 'application/json') {
      return reply(404, {})
    }
    try {
      const chunks = []
      let received = 0
      for await (const chunk of request) {
        received += chunk.length
        if (received > maximumRequestBytes) return reply(413, {})
        chunks.push(chunk)
      }
      const input = JSON.parse(Buffer.concat(chunks, received).toString('utf8'))
      return reply(200, {result: await call(operation, input ?? undefined)})
    } catch {
      return reply(503, {})
    }
  })
  server.requestTimeout = 65_000
  let closing
  const close = () => closing ??= (async () => {
    if (server.listening) {
      const closed = once(server, 'close')
      server.close()
      server.closeAllConnections()
      await closed
    }
    await Promise.all([rm(modulePath, {force: true}), rm(directory, {recursive: true, force: true})])
  })()
  try {
    const ready = once(server, 'listening')
    server.listen(socketPath)
    await ready
    await writeFile(modulePath, renderModule(socketPath), {mode: 0o600, flag: 'wx'})
    return {modulePath, directory, close}
  } catch (error) {
    await close()
    throw error
  }
}

function renderClient(socketPath, importStatement, maximumResponseBytes) {
  return `
${importStatement}
const socketPath = ${JSON.stringify(socketPath)}

function invoke(operation, input) {
  return new Promise((resolve, reject) => {
    const unavailable = () => new Error('The enrolled invoice service withheld the operation.')
    const body = JSON.stringify(input ?? null)
    const requestHandle = request({socketPath, method: 'POST', path: '/' + operation,
      headers: {'content-type': 'application/json', 'content-length': Buffer.byteLength(body)}, agent: false}, response => {
      if (response.statusCode !== 200) {
        response.resume()
        reject(unavailable())
        return
      }
      const chunks = []
      let received = 0
      response.on('data', chunk => {
        received += chunk.length
        if (received > ${maximumResponseBytes}) response.destroy(unavailable())
        else chunks.push(chunk)
      })
      response.on('error', () => reject(unavailable()))
      response.on('end', () => {
        try {resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')).result)}
        catch {reject(unavailable())}
      })
    })
    requestHandle.setTimeout(65000, () => requestHandle.destroy(unavailable()))
    requestHandle.on('error', () => reject(unavailable()))
    requestHandle.end(body)
  })
}

`
}
