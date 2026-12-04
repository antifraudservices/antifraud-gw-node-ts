import { createConfiguredAntifraudServer } from './configured-server.js'

const port = readPort(process.env.PORT)
const { server, runtime, close } = await createConfiguredAntifraudServer(process.env)

server.listen(port, '0.0.0.0', () => {
  process.stdout.write(`Antifraud gateway listening on ${port} (${runtime}).\n`)
})

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => void close().then(() => process.exit(0), () => process.exit(1)))
}

function readPort(value: string | undefined): number {
  const port = Number.parseInt(value ?? '8080', 10)
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new Error('PORT must be an integer from 1 through 65535.')
  }
  return port
}
