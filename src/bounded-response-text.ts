/** Read and strictly decode a bounded response from an enrolled external service. */
export async function readBoundedResponseText(response: Response, maximumBytes: number, description: string): Promise<string> {
  const reader = response.body?.getReader()
  if (!reader) throw new Error(description + ' body is missing.')
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    for (;;) {
      const item = await reader.read()
      if (item.done) break
      total += item.value.byteLength
      if (total > maximumBytes) {
        await reader.cancel()
        throw new Error(description + ' exceeds the accepted size.')
      }
      chunks.push(item.value)
    }
  } finally {
    reader.releaseLock()
  }
  return new TextDecoder('utf-8', {fatal: true}).decode(Buffer.concat(chunks, total))
}
