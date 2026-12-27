// Each internal HTTP/2 stream carries one exec. Framing keeps arbitrary bytes
// intact even when HTTP/2 splits a record or coalesces adjacent writes.
export const enum Tag {
  Start,
  Input,
  Output,
  Error,
  Exit,
  Resize,
}
export type Input = Uint8Array | { cols: number; rows: number }
export interface Launch {
  main?: boolean
  providerSnapshot?: string
  login: boolean
  command: string[]
  environment: Record<string, string>
  workdir: string
  tty: boolean
  cols: number
  rows: number
}
export function frame(tag: Tag, data: Uint8Array | string) {
  const bytes = typeof data === 'string' ? Buffer.from(data) : data
  const header = Buffer.alloc(5)
  header[0] = tag
  header.writeUInt32BE(bytes.length, 1)
  return Buffer.concat([header, bytes])
}
export async function* records(input: AsyncIterable<Buffer>) {
  let header = Buffer.alloc(5),
    offset = 0
  let body: Buffer | undefined
  for await (const chunk of input) {
    let pos = 0
    while (pos < chunk.length) {
      const dest = body ?? header
      const copied = chunk.copy(dest, offset, pos)
      pos += copied
      offset += copied
      if (offset < dest.length) continue
      offset = 0
      if (!body) {
        const size = header.readUInt32BE(1)
        if (size > 8 * 1024 * 1024) throw new Error('Oversized sandbox frame')
        body = Buffer.alloc(size)
        if (size) continue
      }
      yield { tag: header[0]!, data: body }
      body = undefined
    }
  }
  if (offset || body) throw new Error('Truncated sandbox frame')
}
