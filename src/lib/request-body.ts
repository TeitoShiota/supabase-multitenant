/**
 * Read a request body with a hard byte cap, counting what actually arrives rather than trusting
 * `Content-Length`. Used for archive uploads, where the body is binary and can be tens of MiB.
 *
 * Refuses (never truncates): a declared length over the cap (before reading anything), a stream
 * that goes over the cap, and a body shorter than its declared length. The last one matters because
 * Next.js silently cuts a body it clones for middleware at its own limit.
 */
export class BodyError extends Error {
  constructor(
    message: string,
    readonly status: number
  ) {
    super(message)
    this.name = 'BodyError'
  }
}

export async function readLimitedBody(request: Request, maxBytes: number): Promise<Buffer> {
  const declaredRaw = request.headers.get('content-length')
  let declared: number | null = null
  if (declaredRaw !== null) {
    if (!/^[0-9]{1,15}$/.test(declaredRaw.trim())) throw new BodyError('Invalid Content-Length', 400)
    declared = Number(declaredRaw.trim())
    if (declared > maxBytes) throw new BodyError(`Upload is larger than ${Math.floor(maxBytes / 1024)} KiB`, 413)
  }
  if (!request.body) throw new BodyError('The request has no body', 400)

  const reader = request.body.getReader()
  const chunks: Buffer[] = []
  let received = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    received += value.byteLength
    if (received > maxBytes) {
      await reader.cancel().catch(() => undefined)
      throw new BodyError(`Upload is larger than ${Math.floor(maxBytes / 1024)} KiB`, 413)
    }
    chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength))
  }
  if (declared !== null && received !== declared) {
    throw new BodyError(`The upload was cut off: ${received} of ${declared} bytes arrived`, 400)
  }
  return Buffer.concat(chunks, received)
}
