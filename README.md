# OpenShell TypeScript — Linux sandboxes and a local gRPC gateway

Run a command in a disposable Linux sandbox or keep a workspace across several tasks. This independent CLI and gateway use the [OpenShell TypeScript SDK](https://github.com/ai-openshell/sdk-typescript) for client calls and protobuf definitions.

Node.js 22.15+ · [Quick start](#quick-start) · [Features](https://github.com/Lakehouse-Typescript/openshell-typescript/blob/main/FEATURES.md) · [Guide](https://github.com/Lakehouse-Typescript/openshell-typescript/blob/main/GUIDE.md) · [Ecosystem](https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs) · [Apache 2.0](LICENSE) · [Notice](NOTICE)

## Quick start

Local execution targets unprivileged users on Linux with a merged `/usr`, Bubblewrap with user namespaces and `--disable-userns`, Bash, coreutils and util-linux. The examples were verified on Ubuntu with Bubblewrap 0.11.1. Connections to existing gateways use Node.js alone.

```sh
npm ci
npm run build
node dist/cli.js run -- sh -c 'pwd; echo hello'
printf 'one\ntwo\n' | node dist/cli.js run -i -- wc -l
node examples/basic.mjs
```

The first `run` prints `/sandbox` and `hello` on separate lines. The second
prints `2`. The `-i` flag forwards both lines and closes stdin at the end of
the pipe so `wc` can finish.

Each `run` invocation creates a private gateway, streams output, returns the process exit status and removes its workspace. Use `--timeout 10` to bound execution to ten seconds. Timeout returns 124.

## Use TypeScript

Save this as `notes.mjs` in the built checkout and run `node notes.mjs`. The first command prints `hello`. The next two share a workspace and read back `saved`.

```ts
import { runLocal, startLocalSandbox } from 'openshell-typescript'

const result = await runLocal(['printf', '%s', 'hello'], { timeoutSecs: 5 })
console.log(result.stdout.toString())

const local = await startLocalSandbox({ name: 'notes' })
try {
  const { client, sandbox } = local
  const write = await client.sandbox.exec(sandbox.name, ['sh', '-c', 'echo saved > note'])
  if (write.exitCode !== 0) throw new Error(write.stderr.toString())
  const read = await client.sandbox.exec(sandbox.name, ['cat', 'note'])
  if (read.exitCode !== 0) throw new Error(read.stderr.toString())
  console.log(read.stdout.toString().trimEnd())
} finally {
  await local.close()
}
```

[Local gateway](GUIDE.md#start-a-local-gateway) · [Workspace storage](GUIDE.md#keep-workspaces-across-restarts) · [Existing gateways](GUIDE.md#connect-to-an-existing-gateway) · [Operating model](GUIDE.md#operating-model)
