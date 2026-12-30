// The local portal calls the real invoice worker without receiving its authority or Stripe credentials.
import {once} from 'node:events'
import {mkdtemp, rm, writeFile} from 'node:fs/promises'
import {createServer} from 'node:http'
import {join} from 'node:path'
import {randomUUID} from 'node:crypto'

const actions = ['validateInvoiceDeliveryConfiguration', 'checkInvoiceDeliveryReadiness', 'deliverConfirmedLicenseInvoice']
const maximumRequestBytes = 16 * 1024 * 1024

export async function startProfessionalLicencePortalBridge({directory: packageDirectory, call}) {
  // A short, owner-only temporary directory also fits Unix socket path limits on macOS.
  const directory = await mkdtemp('/tmp/af-licence-')
  const socketPath = join(directory, 'worker.sock')
  const modulePath = join(packageDirectory, 'portal-invoice-bridge-' + randomUUID() + '.cjs')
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
    await writeFile(modulePath, renderPortalModule(socketPath), {mode: 0o600, flag: 'wx'})
    return {modulePath, directory, close}
  } catch (error) {
    await close()
    throw error
  }
}

function renderPortalModule(socketPath) {
  return `
const {request} = require('node:http')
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
        if (received > 16384) response.destroy(unavailable())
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

for (const operation of ${JSON.stringify(actions)}) exports[operation] = input => invoke(operation, input)
`
}
