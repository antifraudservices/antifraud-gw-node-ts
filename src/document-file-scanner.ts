import {createConnection} from 'node:net'
import {isAbsolute} from 'node:path'
import type {ConfidentialArtifactRepository} from './index.js'

export type DocumentFileScanner = (bytes: Uint8Array) => Promise<'clean' | 'infected'>

export class DocumentFileScanError extends Error {
  constructor(readonly code: 'rejected' | 'unavailable') {
    super(code === 'rejected' ? 'The file did not pass the safety check.' : 'The file safety check is unavailable.')
  }
}

const maxBytes = 8 * 1024 * 1024
const maxReplyBytes = 1024

/** Sends file bytes to a local ClamAV daemon without passing filenames, paths or identity metadata. */
export function createClamdDocumentScanner(
  {socketPath, timeoutMs = 5000}: Readonly<{socketPath: string; timeoutMs?: number}>,
): DocumentFileScanner {
  if (!isAbsolute(socketPath) || socketPath.includes('\0')
    || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30000) {
    throw new TypeError('Invalid local document scanner configuration.')
  }
  return async bytes => {
    if (!(bytes instanceof Uint8Array) || !bytes.byteLength || bytes.byteLength > maxBytes) {
      throw new DocumentFileScanError('unavailable')
    }
    return new Promise<'clean' | 'infected'>((resolve, reject) => {
      const socket = createConnection({path: socketPath})
      const timer = setTimeout(unavailable, timeoutMs)
      let reply = Buffer.alloc(0)

      function unavailable() {
        clearTimeout(timer)
        socket.destroy()
        reject(new DocumentFileScanError('unavailable'))
      }

      socket.once('error', unavailable)
      socket.once('close', unavailable)
      socket.once('connect', () => {
        const size = Buffer.alloc(4)
        size.writeUInt32BE(bytes.byteLength)
        socket.cork()
        socket.write('zINSTREAM\0')
        socket.write(size)
        socket.write(bytes)
        socket.write(Buffer.alloc(4))
        socket.uncork()
      })
      socket.on('data', chunk => {
        if (reply.byteLength + chunk.byteLength > maxReplyBytes) return unavailable()
        reply = Buffer.concat([reply, chunk])
        const terminator = reply.indexOf(0)
        if (terminator < 0) return
        if (terminator !== reply.length - 1) return unavailable()
        const response = reply.subarray(0, terminator).toString('latin1')
        const verdict = response === 'stream: OK' ? 'clean'
          : /^stream: [^\r\n]+ FOUND$/u.test(response) ? 'infected' : undefined
        if (!verdict) return unavailable()
        clearTimeout(timer)
        socket.removeListener('close', unavailable)
        resolve(verdict)
        socket.destroy()
      })
    })
  }
}

export async function requireCleanDocument(scan: DocumentFileScanner, bytes: Uint8Array): Promise<void> {
  let result
  try {
    result = await scan(new Uint8Array(bytes))
  } catch {
    throw new DocumentFileScanError('unavailable')
  }
  if (result !== 'clean') throw new DocumentFileScanError(result === 'infected' ? 'rejected' : 'unavailable')
}

export function withDocumentFileScan(
  repository: ConfidentialArtifactRepository, scan: DocumentFileScanner, scanWrites = true,
): ConfidentialArtifactRepository {
  return {
    async put(input) {
      const bytes = new Uint8Array(input.bytes)
      if (scanWrites) await requireCleanDocument(scan, bytes)
      return repository.put({...input, bytes})
    },
    async get(artifactId, organizationReference) {
      const original = await repository.get(artifactId, organizationReference)
      const bytes = new Uint8Array(original.bytes)
      await requireCleanDocument(scan, bytes)
      return {...original, bytes}
    },
  }
}
