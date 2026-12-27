import { startLocalSandbox } from 'openshell-typescript'

const local = await startLocalSandbox({ name: 'demo' })
try {
  const { client, sandbox } = local
  const result = await client.sandbox.exec(sandbox.name, ['sh', '-c', 'pwd; cat'], {
    stdin: Buffer.from('Hello from a private workspace\n'),
    timeoutSecs: 5,
  })
  process.stdout.write(result.stdout)
  process.stderr.write(result.stderr)
  process.exitCode = result.exitCode
} finally {
  await local.close()
}
