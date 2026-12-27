import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { mkdtemp, writeFile, copyFile, symlink, mkdir, rm, readdir, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { gzipSync } from 'node:zlib'
import { createClient, Code } from '@connectrpc/connect'
import { importImage, listImages, startGateway, OpenShellClient, runLocal } from '../dist/index.js'
import { SandboxUpdates } from '../dist/raw.js'

const run = promisify(execFile)
const image = 'example.local/test:1'
async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'osts-image-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const base = join(root, 'fs')
  const imageDir = join(root, 'images')
  const stateDir = join(root, 'state')
  const tar = join(root, 'rootfs.tar')
  const layout = join(root, 'oci')
  const ref = layout + ':latest'
  await mkdir(join(base, 'bin'), { recursive: true })
  await copyFile('/usr/bin/busybox', join(base, 'bin/busybox'))
  for (const name of ['sh', 'cat', 'echo', 'stty', 'touch', 'ls', 'sleep'])
    await symlink('busybox', join(base, 'bin', name))
  await writeFile(join(base, 'release'), 'offline')
  await run('tar', ['-cf', tar, '-C', base, '.'])
  await run('umoci', ['init', '--layout', layout])
  await run('umoci', ['new', '--image', ref])
  await run('umoci', ['raw', 'add-layer', '--image', ref, tar])
  await run('umoci', ['config', '--image', ref, '--config.env', 'FROM_IMAGE=provided'])
  const options = {
    name: image,
    imageDir,
    source: 'oci:' + ref,
    policy: process.env.OPENSHELL_TEST_SIGNATURE_POLICY,
  }
  const info = await importImage(options)
  const open = async () => {
    const gateway = await startGateway({ imageDir, stateDir, allowRootfs: true })
    t.after(gateway.close)
    const client = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: gateway.token })
    return {
      gateway,
      api: client.sandbox,
      raw: client.raw,
      templates: client.sandboxTemplates,
      updates: createClient(SandboxUpdates, client.transport),
    }
  }
  return { root, options, imageDir, stateDir, info, open, tar, base }
}
test('offline OCI import, launch, image environment, command streams, PTY and policy', async (t) => {
  const { options, imageDir, info, open } = await fixture(t)
  assert.deepEqual(await listImages(imageDir), [info])
  assert.match(info.digest, /^sha256:[0-9a-f]{64}$/)
  await assert.rejects(importImage(options), { code: Code.AlreadyExists })
  const run = await runLocal(
    ['sh', '-ec', 'cat /release; echo "$FROM_IMAGE"; touch /tmp/test; test ! -e /usr/bin/bash'],
    { imageDir, image },
  )
  assert.equal(run.exitCode, 0, run.stderr.toString())
  assert.equal(run.stdout.toString(), 'offlineprovided\n')
  const { api } = await open()
  const { name } = await api.create({ image, environment: { FROM_IMAGE: 'sandbox' } })
  const result = await api.exec(name, ['sh', '-c', 'echo "$FROM_IMAGE"; touch /release'])
  assert.equal(result.stdout.toString(), 'sandbox\n')
  assert.notEqual(result.exitCode, 0)
  const session = await api.execInteractive(name, ['stty', 'size'], {
    tty: true,
    rows: 28,
    cols: 76,
    timeoutSecs: 3,
  })
  session.closeInput()
  const chunks = []
  for await (const event of session.output) if (!('type' in event)) chunks.push(event.data)
  assert.equal(await session.done, 0, Buffer.concat(chunks).toString())
  assert.equal(Buffer.concat(chunks).toString().trim(), '28 76')
  const other = await api.create({ image, policy: { version: 1, filesystem: { readOnly: ['/sandbox'] } } })
  assert.notEqual((await api.exec(other.name, ['touch', '/sandbox/note'])).exitCode, 0)
})
test('image updates are versioned, preserve files and recover offline', async (t) => {
  const { open } = await fixture(t)
  const first = await open()
  const { name } = await first.api.create({})
  await first.api.exec(name, ['sh', '-c', 'echo saved > note'])
  const stopped = await first.raw.stopSandbox({ name })
  const expectedResourceVersion = stopped.sandbox.metadata.resourceVersion
  await assert.rejects(first.updates.updateSandbox({ name, image: 'missing', expectedResourceVersion }), {
    code: Code.NotFound,
  })
  await first.updates.updateSandbox({ name, image, expectedResourceVersion })
  await first.gateway.close()
  const { api, raw, templates } = await open()
  await raw.startSandbox({ name })
  assert.equal((await api.exec(name, ['cat', '/release', 'note'])).stdout.toString(), 'offlinesaved\n')
  await templates.create({
    metadata: { name: 'portable' },
    spec: { workload: { image, environment: { FROM_IMAGE: 'template' } } },
  })
  const sample = await api.createFromTemplate({ workloadTemplate: 'portable' })
  assert.equal(
    (await api.exec(sample.name, ['sh', '-c', 'echo "$FROM_IMAGE"'])).stdout.toString(),
    'template\n',
  )
})
test('rootfs tar and gzip, CLI stage, single-use token, recovery and cleanup', async (t) => {
  const { root, tar, stateDir, open } = await fixture(t)
  const first = await open()
  const bytes = gzipSync(await readFile(tar))
  const slot = await first.raw.beginRootfsTarStaging({
    fileName: 'rootfs.tar.gz',
    sizeBytes: BigInt(bytes.length),
  })
  await writeFile(slot.uploadPath, bytes)
  const req = {
    name: 'archive',
    spec: { template: { driverConfig: { vm: { rootfs_tar_staging_token: slot.stagingToken } } } },
  }
  const { sandbox } = await first.raw.createSandbox(req)
  assert.equal(sandbox.spec.template.driverConfig, undefined)
  await assert.rejects(first.raw.createSandbox({ ...req, name: 'other' }), { code: Code.PermissionDenied })
  const cli = await run(
    process.execPath,
    [
      resolve('dist/cli.js'),
      '--gateway',
      first.gateway.url,
      'sandbox',
      'create',
      '--name',
      'cli',
      '--rootfs',
      tar,
    ],
    { env: { ...process.env, OPENSHELL_TOKEN: first.gateway.token } },
  )
  assert.equal(JSON.parse(cli.stdout).phase, 'ready')
  assert.equal((await first.api.exec('cli', ['cat', '/release'])).stdout.toString(), 'offline')
  await first.api.delete('cli')
  await first.gateway.close()
  const { raw, api } = await open()
  await raw.startSandbox({ name: req.name })
  assert.equal((await api.exec(req.name, ['cat', '/release'])).stdout.toString(), 'offline')
  await api.delete(req.name)
  assert.deepEqual(await readdir(join(stateDir, 'sandboxes')), [])
})
test('restored workloads require an explicit update when an approved name changes digest', async (t) => {
  const { open, imageDir, info } = await fixture(t)
  const first = await open()
  const { name } = await first.api.create({ image })
  const key = 'internal.openshell.ai/image-digest'
  assert.equal((await first.raw.getSandbox({ name })).sandbox.metadata.annotations[key], info.digest)
  await first.gateway.close()
  const record = join(imageDir, (await readdir(imageDir))[0], 'image.json')
  const data = JSON.parse(await readFile(record, 'utf8'))
  data.digest = 'sha256:' + 'a'.repeat(64)
  await writeFile(record, JSON.stringify(data))
  const second = await open()
  await assert.rejects(second.raw.startSandbox({ name }), { code: Code.FailedPrecondition })
  const stopped = await second.raw.stopSandbox({ name })
  const updated = await second.updates.updateSandbox({
    name,
    image,
    expectedResourceVersion: stopped.sandbox.metadata.resourceVersion,
  })
  assert.equal(updated.sandbox.metadata.annotations[key], data.digest)
  await second.raw.startSandbox({ name })
  assert.equal((await second.api.exec(name, ['cat', '/release'])).stdout.toString(), 'offline')
})
test('closing a durable gateway during an accepted rootfs upload leaves a recoverable sandbox', async (t) => {
  const { open, tar, stateDir } = await fixture(t)
  const first = await open()
  const payload = await readFile(tar)
  const slot = await first.raw.beginRootfsTarStaging({
    fileName: 'pending.tar',
    sizeBytes: BigInt(payload.length),
  })
  await writeFile(slot.uploadPath, payload)
  const name = 'in-flight'
  const creating = first.raw.createSandbox({
    name,
    spec: { template: { driverConfig: { bubblewrap: { rootfs_tar_staging_token: slot.stagingToken } } } },
  })
  const settled = Promise.allSettled([creating])
  for (let i = 0; i < 100; i++) {
    if ((await first.raw.listSandboxes({})).sandboxes.length) break
    await new Promise((resolve) => setTimeout(resolve, 5))
  }
  assert.equal((await first.raw.listSandboxes({})).sandboxes.length, 1)
  await first.gateway.close()
  await settled
  const second = await open()
  assert.equal((await second.api.get(name)).phase, 'stopped')
  await second.raw.startSandbox({ name })
  assert.equal((await second.api.exec(name, ['cat', '/release'])).stdout.toString(), 'offline')
  await second.api.delete(name)
  assert.deepEqual(await readdir(join(stateDir, 'sandboxes')), [])
})
test('shutdown waits for a failed rootfs launch to roll back', async (t) => {
  const { open, stateDir } = await fixture(t)
  const first = await open()
  const bytes = Buffer.alloc(2 * 1024 * 1024, 1)
  const slot = await first.raw.beginRootfsTarStaging({
    fileName: 'invalid.tar',
    sizeBytes: BigInt(bytes.length),
  })
  await writeFile(slot.uploadPath, bytes)
  const creating = first.raw.createSandbox({
    name: 'invalid',
    spec: { template: { driverConfig: { bubblewrap: { rootfs_tar_staging_token: slot.stagingToken } } } },
  })
  const result = Promise.allSettled([creating])
  for (let i = 0; i < 100; i++) {
    if ((await first.raw.listSandboxes({})).sandboxes.length) break
    await new Promise((resolve) => setTimeout(resolve, 5))
  }
  await first.gateway.close()
  await result
  const second = await open()
  assert.deepEqual(await second.api.listAll(), [])
  assert.deepEqual(await readdir(join(stateDir, 'sandboxes')), [])
})
