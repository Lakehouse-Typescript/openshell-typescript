import test from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtemp, rm, writeFile, readFile, readdir } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { startLocalSandbox, uploadFile, downloadFile } from '../dist/index.js'

test(
  'binary transfers are streamed, paths stay literal and existing files are preserved',
  { timeout: 10000 },
  async (t) => {
    const dir = await mkdtemp(join(tmpdir(), 'openshell-files-'))
    t.after(() => rm(dir, { recursive: true, force: true }))
    const {
      client,
      sandbox: { name },
      close,
    } = await startLocalSandbox()
    t.after(close)
    const src = join(dir, 'source'),
      dest = join(dir, 'download')
    const remote = "/sandbox/a 'file' $HOME"
    const data = randomBytes(9 * 1024 * 1024 + 99)
    await writeFile(src, data)
    assert.equal(await uploadFile(client, name, src, remote), data.length)
    await writeFile(src, 'abc')
    await assert.rejects(uploadFile(client, name, src, remote), /Upload failed/)
    assert.equal(await downloadFile(client, name, remote, dest), data.length)
    assert.deepEqual(await readFile(dest), data)
    await assert.rejects(downloadFile(client, name, remote, src), { code: 'EEXIST' })
    await assert.rejects(
      downloadFile(client, name, '/sandbox/absent', join(dir, 'missing')),
      /Download failed/,
    )
    assert.equal(await readFile(src, 'utf8'), 'abc')
    assert.deepEqual((await readdir(dir)).sort(), ['download', 'source'])
  },
)
