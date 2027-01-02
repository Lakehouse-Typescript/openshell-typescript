# OpenShell TypeScript - Run commands in isolated Linux sandboxes

Run a single command in a temporary Linux sandbox or keep a workspace open so several commands can share files. This independent CLI and gRPC gateway use the [OpenShell TypeScript SDK](https://github.com/ai-openshell/sdk-typescript) for client calls and protobuf definitions.

Node.js 22.15+ · [Quick start](#quick-start) · [Install from source](#install-from-source) · [CLI](#command-line) · [Features](https://github.com/Lakehouse-Typescript/openshell-typescript/blob/main/FEATURES.md) · [Guide](https://github.com/Lakehouse-Typescript/openshell-typescript/blob/main/GUIDE.md) · [Ecosystem](https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs) · [Apache 2.0](LICENSE) · [Notice](NOTICE)

## Quick start

Run a command in a private workspace and check its working directory. Use an unprivileged Linux account with the following tools.

- A merged `/usr`, Bash, coreutils and util-linux
- Bubblewrap with user namespaces and support for `--disable-userns`

The examples were verified on Ubuntu with Bubblewrap 0.11.1. For an existing gateway, Node.js is enough.

Try a shell command and a pipe from the repository root.

```sh
npm ci
npm run build
node dist/cli.js run -- sh -c 'pwd; echo hello'
printf 'one\ntwo\n' | node dist/cli.js run -i -- wc -l
node examples/basic.mjs
```

- The shell prints `/sandbox` and `hello` on separate lines.
- `wc -l` prints `2`. The `-i` flag forwards both lines, then closes stdin so `wc` can finish.
- The [library example](examples/basic.mjs) prints `/sandbox` and `Hello from a private workspace`.

Each `run` starts a private gateway, streams output and removes the workspace on exit. The CLI returns the command’s exit status. With `--timeout 10`, it returns `124` if the command reaches the ten-second limit.

## Use TypeScript

Save this as `notes.mjs` in the repository root and run `node notes.mjs`. `runLocal` prints `hello`. The next two commands share a sandbox, so the second can read `saved` from the file the first created.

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

## Command line

After `npm run build`, use `node dist/cli.js --help` for options or `node dist/cli.js --version` to check the version. The installed command is `openshell-ts`.

Use `node dist/cli.js image list` to see available images. For commands with their own flags, place `--` before the program name so those arguments go to the program.

[Local gateway](GUIDE.md#start-a-local-gateway) · [Workspace storage](GUIDE.md#keep-workspaces-across-restarts) · [Existing gateways](GUIDE.md#connect-to-an-existing-gateway) · [Operating model](GUIDE.md#operating-model)

## Install from source

### Run the local CLI

After `npm install` and `npm run build` in the repository root, use these commands to see the options and version for `openshell-ts`.

```sh
npm run --silent cli -- --help
npm run --silent cli -- --version
```

### Test the npm archive

Pack the checkout and install the archive in a temporary project. The final command prints the version of `openshell-ts` from that project.

```sh
npm install
app=$(mktemp -d)
npm pack --silent --pack-destination "$app"
npm --prefix "$app" install "$app"/*.tgz
"$app/node_modules/.bin/openshell-ts" --version
```
