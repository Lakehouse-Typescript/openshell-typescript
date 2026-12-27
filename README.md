# OpenShell TypeScript — Linux sandboxes and workspaces

Run a command in a disposable Linux sandbox, keep a workspace across several commands, or connect to an existing [OpenShell gateway](https://github.com/ai-openshell/openshell). This independent project implements a local gateway, supervisor and CLI in TypeScript. It uses the [official TypeScript SDK](https://github.com/ai-openshell/sdk-typescript) for the public client and protobuf definitions.

Node.js 22.15+ · [Quick start](#quick-start) · [Local gateway](#start-a-local-gateway) · [Storage](#keep-workspaces-across-restarts) · [Features](FEATURES.md) · [Local sandbox example](examples/basic.mjs) · [Development](#development) · [License](#license)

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

Use `runLocal` for a single command and `startLocalSandbox` when commands
share files. The two calls to `exec` below share a workspace. The script
prints `hello` and `saved`.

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

Use `client.sandbox.execStream()` for large outputs and `execInteractive()` for bidirectional input, EOF, terminal resizing and cancellation. The gateway and local sandbox handles also support `await using` in TypeScript.

## Run checks from Codex TypeScript

Use `createOpenShellExecutor` with a build of [codex-typescript](https://github.com/Lakehouse-Typescript/codex-typescript) that supports `commandExecutor`. The two packages install independently.

```ts
import { Codex } from 'codex-typescript'
import { createOpenShellExecutor } from 'openshell-typescript'

const thread = new Codex().startThread({
  allowCommands: true,
  approve: (request) => request.type === 'command' && request.command === 'node --check src/app.js',
  commandExecutor: createOpenShellExecutor({ files: ['src/app.js'] }),
})
await thread.run('Run node --check src/app.js and explain the result.')
```

Each approved command starts a fresh local sandbox. `files` selects exact relative paths and defaults to an empty list. The adapter reads the latest text through Codex's workspace reader and copies it into `/sandbox` with the executable flag preserved. An unreadable or missing input stops the check. Staging needs a writable `/sandbox`, a POSIX shell and basic file utilities.

The command runs with `/bin/sh -c`. The adapter returns the exit code and combined stdout and stderr, retaining up to 32,768 characters plus a truncation marker. Codex applies its own 24,000-character limit. Output goes to the model, so select only files suitable for the conversation. Sandbox writes disappear when the command ends.

## Start a local gateway

Generate a random token once and keep it in the current shell. The CLI binds to IPv4 loopback. The example uses a background process so every command inherits the same environment.

```sh
export OPENSHELL_TOKEN="$(openssl rand -hex 32)"
export OPENSHELL_GATEWAY_ENDPOINT=http://127.0.0.1:8080
node dist/cli.js gateway start --port 8080 &
gateway_pid=$!
# Wait for the gateway URL before making requests.
node dist/cli.js health
node dist/cli.js sandbox create --name demo --label app=notes
node dist/cli.js sandbox exec demo -- sh -c 'echo saved > note'
node dist/cli.js sandbox stop demo
node dist/cli.js sandbox start demo
node dist/cli.js sandbox exec demo -- cat note
node dist/cli.js sandbox logs demo --tail 5
node dist/cli.js sandbox delete demo
kill "$gateway_pid"
wait "$gateway_pid"
unset OPENSHELL_TOKEN OPENSHELL_GATEWAY_ENDPOINT
```

The `cat note` command reads `saved` from the workspace after the restart.
Use `sandbox logs demo --tail 5` to inspect the latest five log lines. A sandbox
retains up to 1,024 log and event records together. When watching in TypeScript,
save the last cursor and pass it as `resumeAfterCursor` to continue after that
record. Start with a fresh tail when the cursor expires.

For mutual TLS, supply `gateway start --ca clients.crt --cert server.crt --key server.key`. The programmatic equivalent is `startGateway({ mtls: { ca, cert, key } })` with PEM buffers. A programmatic gateway defaults to a random port and a fresh bearer token. Pass its `url` and `token` to `OpenShellClient.connect({ gateway: url, oidcToken: token })`.

## Run a Linux image

The gateway operator prepares trusted images in a private directory with mode `0700`. Install Skopeo and umoci for preparation. Execution uses Bubblewrap and the glibc host loader with `ldd`. The examples use a native-architecture Alpine image.

```sh
images="$HOME/.local/share/openshell-ts/images"
image=docker.io/library/alpine:3.22
node dist/cli.js image import "$image" --image-dir "$images"
node dist/cli.js image list --image-dir "$images"
node dist/cli.js run --image-dir "$images" --image "$image" -- cat /etc/alpine-release
```

`image import` follows Skopeo's signature policy. Supply `--policy FILE` to select another policy. For offline imports add `--source oci:/absolute/path:tag`, `--source oci-archive:/absolute/path.tar` or `--source docker-archive:/absolute/path.tar`. The importer verifies the manifest and configuration descriptors, unpacks layers rootlessly and publishes the prepared bundle atomically. Give each new import a distinct name.

```ts
import { importImage, runLocal } from 'openshell-typescript'

const imageDir = '/path/to/private/images'
const image = 'docker.io/library/alpine:3.22'
const info = await importImage({ imageDir, name: image })
const result = await runLocal(['cat', '/etc/alpine-release'], { imageDir, image })
console.log(info.digest, result.stdout.toString())
```

Pass `--image-dir "$images"` to `gateway start` to load the approved catalog at startup. Workspace users can select an image with `sandbox create --image "$image"` or a workload template. Use `sandbox update NAME --image "$image"` while stopped to switch images and retain workspace files. Each sandbox records the approved manifest digest. A changed digest requires an explicit image update before restart. Include the image directory in the operator's backups.

The image supplies the read-only Linux filesystem and environment defaults. Sandbox and command environment overrides take precedence. The workload starts in `/sandbox` and runs the explicit command. Omitting the command keeps the sandbox ready for exec. For login shell execution include Bash or a POSIX shell in the image. Interactive terminals use the image's `/bin/sh` and `stty`. For minimal images, use `--no-login-shell` and an absolute executable path.

### Stage a local filesystem archive

For a local operator sharing the gateway filesystem, start the gateway with `--allow-rootfs` and umoci on its PATH. Then run `sandbox create --name demo --rootfs /path/to/linux.tar.gz`. The native CLI also accepts this file through `sandbox create --from`. The upload uses a private single-use slot scoped to the caller and workspace. The slot expires in five minutes. The gateway accepts `.tar`, `.tgz` and `.tar.gz` with a 512 MiB limit on both uploaded and decompressed archive bytes. Plan disk capacity for the unpacked filesystem as well.

## Keep workspaces across restarts

Use a dedicated state directory owned by the gateway user with mode `0700`. Start one gateway per directory. The equivalent programmatic option is `startGateway({ stateDir })`.

```sh
export OPENSHELL_TOKEN="$(openssl rand -hex 32)"
node dist/cli.js gateway start --state-dir "$HOME/.local/state/openshell-ts" --port 8080
```

The gateway stores protobuf records in SQLite alongside private workspace directories. After a restart, previously running or suspended workloads return **stopped**. Use `sandbox start NAME` to run the saved command again. Stopping preserves `/sandbox` and recreates `/tmp` on the next start. Deleting a sandbox removes its files and routes. For a consistent backup, close the gateway and copy the entire state directory. Protect the backup like the original, including saved environment variables.

For durable retries, supply a nonzero UUID as `requestId` to the corresponding raw mutation. Reuse the same request and ID for a retry. The gateway remembers successful results for 24 hours, marks replays with `openshell-replayed: true`, and keeps uncertain outcomes reserved. Reconcile uncertain outcomes by inspecting the sandbox and its files. Exec retries return a status so the command runs at most once per admission.

## Give a user workspace access

With bearer authentication, pass `--users /path/to/users.json` or the programmatic `users` option. Use a private JSON file mapping each subject to its own random token of at least 24 characters. Keep this file outside the state directory. The operator token belongs to `local`. With mutual TLS, each verified client has operator access.

```sh
node dist/cli.js whoami
node dist/cli.js workspace create research
node dist/cli.js -w research workspace member add alice --role user
node dist/cli.js -w research workspace member list
node dist/cli.js -w research workspace member remove alice
```

A user can manage workloads and services in their workspace. Workspace admins also manage templates, configuration and membership. The operator creates workspaces, assigns admins and manages global policy. Membership follows the subject across token changes. Removing membership ends active workspace streams.

## Manage workspace secrets and providers

A temporary gateway generates a fresh key on startup. For a persistent gateway, create a private 32-byte key once and keep it outside the state and image directories. Back up the key separately. Reuse it each time the gateway starts.

```sh
key="$HOME/.config/openshell-ts/vault.key"
mkdir -p "$(dirname "$key")"
(umask 077 && set -C && openssl rand 32 > "$key")
export OPENSHELL_TOKEN="$(openssl rand -hex 32)"
node dist/cli.js gateway start --state-dir "$HOME/.local/state/openshell-ts" --vault-key-file "$key"
```

The TypeScript equivalent is `startGateway({ stateDir, vaultKey })` with the key as a 32-byte `Uint8Array`. The gateway encrypts secret values and provider credentials with AES-256-GCM. It authenticates the resource identity and public metadata and derives separate keys for storage and request retries. Keep descriptions, labels, annotations, profile documents and provider configuration suitable for workspace readers. Sandbox environment variables and files are regular workspace data.

Workspace admins can create and rotate secrets. Members can read metadata. With a running gateway and the same operator token in the client shell, try a disposable value.

```sh
openssl rand -hex 32 | node dist/cli.js secret create demo --value-file - --label app=demo
node dist/cli.js secret list --selector app=demo
node dist/cli.js secret update demo --description "Example secret"
node dist/cli.js secret get demo
node dist/cli.js secret delete demo
```

Use `--value-file PATH` to preserve UTF-8 contents including the final newline, or `--value-env NAME` for an environment variable. Updates pin the current resource version by default. Supply `--version-pin VERSION` to use an earlier read.

### Static provider profiles

The catalog starts empty. Import a profile to declare the provider's credential keys and metadata. The example uses a synthetic value. The gateway keeps credentials separate from sandbox environments. The gateway also supports renewable OAuth credentials.

```sh
node dist/cli.js provider profile lint -f examples/static-provider.yaml
node dist/cli.js provider profile import -f examples/static-provider.yaml
export SAMPLE_API_KEY="$(openssl rand -hex 32)"
node dist/cli.js provider create demo --type sample-api --credential SAMPLE_API_KEY
node dist/cli.js provider get demo
node dist/cli.js provider update demo --config MODE=trial
node dist/cli.js provider delete demo
node dist/cli.js provider profile delete sample-api
unset SAMPLE_API_KEY
```

Workspace profile commands use the selected workspace. The operator can import with `--global` and select that profile on provider creation with `--global-profile`. Profile updates require a version in the file or `--version-pin`. Local lint checks credential and refresh declarations, binary paths, endpoint structure and supported fields. The local runtime keeps its network isolated.

### Automatic OAuth renewal

The gateway supports OAuth 2.0 client credentials and refresh token grants. Use [oauth-provider.yaml](examples/oauth-provider.yaml) and [refresh-routes.json](examples/refresh-routes.json) as templates. Replace the example URLs with your issuer and API. Configure the same exact HTTPS token URL in the profile, operator route and workspace secret. The optional `ca` field on a route accepts a PEM certificate for a private issuer.

Start the gateway with `--refresh-routes examples/refresh-routes.json` or use `startGateway({ refreshRoutes })`. For persistent storage, supply the [vault key](#manage-workspace-secrets-and-providers) and a state directory. Use a separate provider route to authorize sandbox access to the resource API. The gateway sends the client secret to the issuer and gives the sandbox an opaque placeholder for the access token.

With your application's secret in `CLIENT_SECRET` and its public identifier in `CLIENT_ID`, run the following commands from the workspace admin account.

```sh
node dist/cli.js provider profile import -f examples/oauth-provider.yaml
node dist/cli.js provider create renewable --type renewable-api
node dist/cli.js secret create app-secret --value-env CLIENT_SECRET \
  --allowed-endpoint https://auth.example.org/token
node dist/cli.js provider refresh configure renewable --credential-key SAMPLE_ACCESS_TOKEN \
  --strategy oauth2-client-credentials --material "client_id=$CLIENT_ID" \
  --material-secret client_secret=app-secret
node dist/cli.js provider refresh status renewable
```

Credentials with an unspecified expiry refresh immediately. With an existing credential, use `--credential-expires-at` to supply its current expiration. A new token's lifetime is capped at the profile maximum, which defaults to an hour. The default renewal window is five minutes, capped at half the issued lifetime.

- Use `provider refresh rotate renewable --credential-key SAMPLE_ACCESS_TOKEN` to renew on demand. Concurrent requests for the same credential share one exchange.
- The gateway reads the current workspace secret and checks its endpoint permission on every exchange. Use `provider refresh inline-secrets renewable --credential-key SAMPLE_ACCESS_TOKEN` to copy the current value into encrypted provider storage and release the workspace reference. The copy stays bound to the same token endpoint.
- For a refresh token grant, set the profile strategy to `oauth2_refresh_token`, declare the required `refresh_token` material, and configure with `--strategy oauth2-refresh-token --secret-material-env refresh_token=REFRESH_TOKEN`. The gateway owns the rotating value and commits a replacement together with the access token.
- `status` reports the latest result, expiration and next scheduled renewal. Transient failures retry after 30 seconds. For `reauthorization_required`, obtain a fresh grant. For `investigation_required`, reconcile the last exchange with the issuer before reconfiguring. Startup preserves this protection after an interrupted rotating exchange.
- Use `provider refresh delete renewable --credential-key SAMPLE_ACCESS_TOKEN` to stop renewal and remove its material. The current access token retains its expiration. The provider can then be updated or deleted separately.

### Use a provider from a sandbox

The gateway accepts explicit HTTPS routes from the operator. Each route grants one workspace provider access to a trusted origin through a specific executable, credential key, method set and exact path list. A profile further restricts those choices. The gateway retains the real key and supplies a session-bound placeholder to each new process. The sandbox keeps its private network.

Start a fresh gateway for the following example using `gateway start --provider-routes examples/provider-routes.json` with your operator token. The equivalent programmatic option is `startGateway({ providerRoutes })`. The sample uses a reserved example domain. You can verify installation and revocation entirely offline.

```sh
node dist/cli.js provider profile import -f examples/static-provider.yaml
SAMPLE_API_KEY="$(openssl rand -hex 32)" node dist/cli.js provider create demo --type sample-api --credential SAMPLE_API_KEY
node dist/cli.js sandbox create --name work
node dist/cli.js sandbox provider attach work demo --wait
node dist/cli.js sandbox provider list work
node dist/cli.js sandbox provider status work demo
node dist/cli.js sandbox provider detach work demo --wait
node dist/cli.js sandbox delete work
node dist/cli.js provider delete demo
node dist/cli.js provider profile delete sample-api
```

You can also pass `--provider demo` at sandbox creation, or use `client.sandbox.create({ providers: ['demo'] })`. For a live request, configure your trusted HTTPS origin in both files and supply the matching provider credential. Run this command while the provider is attached.

```sh
node dist/cli.js sandbox exec work -- sh -ec '
  curl -fsS -H "Authorization: Bearer $SAMPLE_API_KEY" "$OPENSHELL_PROVIDER_DEMO_URL/v1/models"
'
```

The URL variable follows `OPENSHELL_PROVIDER_<NAME>_URL` with uppercase letters and underscores for hyphens. The supervisor identifies the caller through Linux process and socket metadata. The gateway checks the attachment, placeholder, executable and request against the route before making a separate HTTPS request. Use trusted images and trusted endpoints. An approved endpoint receives the real credential and controls its response.

- Local routes support a single static, renewable or workload-bound bearer credential, REST with enforcement enabled, and exact HTTPS destinations. Methods include GET, HEAD and JSON POST when the profile permits writes. Supply a private CA as a PEM string in the route's optional `ca` field.
- Requests have a 1 MiB body limit, an 8 MiB response limit, a 30-second deadline and a maximum of 16 simultaneous requests per sandbox. The gateway builds fresh upstream headers and returns the response status and body. Queries, redirects, compressed responses and literal credential echoes are blocked.
- `READY` confirms local installation. Reachability and upstream authentication are evaluated on each request. `WITHHELD` means the gateway is keeping the credential private, for example when a route needs configuration, a global filesystem policy is active or the key has expired. A stopped sandbox reports `PENDING`.
- OAuth renewal preserves the placeholder for the current grant. Reconfiguring the grant or detaching the provider revokes the previous placeholder. Static credentials use a new placeholder on each provider revision by default. Set `stable_placeholder: true` on a static credential to keep the same identity across value changes. Start a new process after a placeholder change. `--wait` waits for the supervisor's acknowledgement. Use `status work demo --receipt ID` to compare current readiness with the operation's durable outcome.

### Use a SPIFFE workload identity

Use [workload-routes.json](examples/workload-routes.json) with [workload-provider.yaml](examples/workload-provider.yaml). Set the API origin, token URL, identity audience, resource audience, scopes and workload socket for your environment. The gateway process needs permission to obtain the configured sandbox identity from the [SPIFFE Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md). The gateway replaces `{sandboxId}` with the sandbox UUID. For an existing identity broker, pass a `WorkloadIdentitySource` as `grant.identity` in place of `grant.workloadSocket`.

Start the gateway with `--provider-routes examples/workload-routes.json`. From the client shell, create the provider and attach it to a sandbox.

```sh
node dist/cli.js provider profile import -f examples/workload-provider.yaml
node dist/cli.js provider create workload --type workload-api
node dist/cli.js sandbox create --name inference --provider workload
node dist/cli.js sandbox exec inference -- sh -ec '
  curl -fsS -H "Authorization: Bearer $SAMPLE_WORKLOAD_TOKEN" "$OPENSHELL_PROVIDER_WORKLOAD_URL/v1/models"
'
```

The first approved request triggers the grant. The gateway verifies the signed identity and obtains a bearer token for the requested audience. The process receives an opaque placeholder. Concurrent requests share one exchange. Set `cache_ttl_seconds: 0` for a fresh exchange on each subsequent request.

For [OAuth token exchange](https://www.rfc-editor.org/rfc/rfc8693), add a second profile credential with `name: subject_token` and `required: true`. Keep it private by omitting environment variables and delivery fields. Set `token_grant.grant_type` to `token_exchange` and `token_grant.subject_token` to `{source: provider_credential, credential: subject_token}`. Set the operator route's `grant.subjectCredential` to `subject_token` and supply the value through `--credential subject_token` at creation. The gateway uses its own identity for the intermediate grant and the sandbox identity for the resource grant.

### Operator access

Use direct mutual TLS for privileged operations. Every client certificate trusted by the configured CA has operator privileges. Use a dedicated CA for this purpose.

| Operation | Gateway setting |
| --- | --- |
| Read selected runtime credentials with `client.raw.getProviderCredentials` | Direct mutual TLS and an explicit workspace |
| Read a secret with `client.raw.revealSecret` | Direct mutual TLS and `--enable-secret-reveal` |
| Edit allowed endpoints with `secret update-endpoints NAME --add URL`, `--remove URL` or `--clear` | Direct mutual TLS and `--enable-secret-endpoint-updates` |

Select 1 to 32 declared provider keys per request. Every key must meet the requested remaining lifetime, which defaults to five minutes. The gateway can renew managed credentials during this check. Secret endpoint edits compare the resource ID and version. Credential writes and privileged reads emit value-free JSON audit events on stderr. Pass `onCredentialAudit` to route those events to an application.

## Expose an HTTP service

Run `node examples/service.mjs` for a complete example. It waits for the application to listen, sends an authenticated request through the gateway and closes the sandbox.

```sh
node dist/cli.js sandbox create --name web --expose hello=8080 --restart-policy on-failure -- \
  node -e "require('http').createServer((q,r)=>r.end('hello')).listen(8080,'127.0.0.1')"
node dist/cli.js service get web hello
node dist/cli.js service list web
node dist/cli.js service delete web hello
node dist/cli.js sandbox delete web
```

For an existing sandbox use `service expose NAME PORT [SERVICE]`. Omit the service name for the default endpoint. Send the operator or workspace token as `Authorization: Bearer …` to the returned URL. The gateway removes cookies and gateway credentials and connects to loopback inside the sandbox. For application bearer tokens choose `--authorization-mode bearer-passthrough`, authenticate the gateway via `X-OpenShell-Authorization`, and put the application bearer in `Authorization`. Use `--backend-http-version 2` for a cleartext HTTP/2 backend.

The service listener uses a separate loopback port. Persistent gateways reuse that port. Choose `--service-port PORT` to pin it or `--service-port 0` to allocate a new one. After moving a listener, use `service get` for the current URL. Request receipts retain their original URLs.

## Control workload state and settings

- Choose `--restart-policy never`, `on-failure` or `always` at creation. Automatic retries back off to three minutes. Explicit stop and delete cancel pending retries.
- With delegated Linux cgroup v2, use `sandbox suspend NAME` and `sandbox resume NAME` to pause and continue a live workload in memory.
- Use `sandbox stop NAME`, `sandbox update NAME --env COLOR=blue -- printenv COLOR` and `sandbox start NAME` to replace the environment overrides and main command. The update checks the current resource version.
- Use `settings get NAME`, `settings set --global --key ocsf_json_enabled --value true` and `settings delete --global --key ocsf_json_enabled` to inspect and manage configuration. Global keys take priority. Clearing a key restores the sandbox value.
- With all sandboxes stopped, use `policy set-global examples/readonly.yaml` to apply filesystem mounts at the next start. Use `policy clear-global` to restore individual policies.

## Connect to an existing gateway

```ts
import { gatewayProfile, OpenShellClient } from 'openshell-typescript'

const client = await OpenShellClient.connect(gatewayProfile('dev'))
const health = await client.health()
console.log(health.status, health.version)
```

The CLI accepts `--gateway dev` or `--gateway https://gateway.example.com`. Named profiles use the per-user OpenShell registry under `$XDG_CONFIG_HOME/openshell/gateways` or `~/.config/openshell/gateways`. URL connections accept `OPENSHELL_TOKEN` for bearer authentication or `OPENSHELL_CA`, `OPENSHELL_CERT` and `OPENSHELL_KEY` for PEM file paths. Select a workspace with `-w` or `OPENSHELL_WORKSPACE`.

For the full gateway protocol, use `client.raw` and import generated schemas from `openshell-typescript/raw`. The [feature matrix](FEATURES.md) describes the local implementation and the features available through upstream gateways.

## Files and policies

```sh
node dist/cli.js policy validate examples/readonly.yaml
node dist/cli.js run --policy examples/readonly.yaml -- sh -ec 'touch /tmp/check; pwd'
```

With a running gateway and a writable sandbox named `demo`, use `sandbox upload demo ./README.md /sandbox/readme` and `sandbox download demo /sandbox/readme ./copy.md`. Both commands stream one regular file to a new path and preserve existing files. The TypeScript helpers are `uploadFile(client, name, local, remote)` and `downloadFile(client, name, remote, local)`.

## Review HTTPS access

The operator chooses which destinations each workspace can reach. Each entry in [network-routes.json](examples/network-routes.json) names an HTTPS origin, an executable, methods and exact paths. The sandbox policy controls access within those limits. Requests use a private loopback URL inside the sandbox. The gateway opens the TLS connection and builds fresh request headers.

Start a gateway with the example route and the token from the gateway setup above. The first request returns HTTP 403 and creates a proposal for one GET request.

```sh
node dist/cli.js gateway start --port 8080 --network-routes examples/network-routes.json &
gateway_pid=$!
# Wait for the gateway URL.
node dist/cli.js sandbox create --name review
node dist/cli.js sandbox exec review -- sh -ec '
  curl -sS -w "%{http_code}\n" "$OPENSHELL_NETWORK_URL/example.org/"
'
node dist/cli.js policy draft list review --status pending > review.json
cat review.json
```

Compare `currentEffectivePolicy` with `candidateEffectivePolicy`. Check the executable, destination, method, path and security notes. A workspace admin can approve all reviewed entries in the saved file or select one with `policy draft approve review CHUNK_ID --token REVIEW_TOKEN`. The gateway checks each token against the latest configuration and applies compatible entries together.

```sh
node dist/cli.js policy draft approve-all review review.json
node dist/cli.js sandbox exec review -- sh -ec '
  curl -fsS "$OPENSHELL_NETWORK_URL/example.org/"
'
node dist/cli.js policy list review
node dist/cli.js policy draft history review
```

Use `policy draft undo review CHUNK_ID` to return an unchanged approved rule to review. Use `edit` with a JSON network rule, `reject` with an optional reason, or `clear` to remove pending proposals. List drafts again after an edit or a configuration change. Each new review includes the current policy and a fresh token for the candidate.

To apply an authored policy directly, use `policy set review examples/network.yaml`. Keep its filesystem section consistent with the mounts selected at creation. The `policy update review FILE` command accepts a JSON array of protobuf merge operations such as `[{"removeRule":{"ruleName":"homepage"}}]`. Use `client.raw.updateConfig` for the same operations from TypeScript.

The `networkRoutes` option works with `startGateway`, `startLocalSandbox` and `runLocal`. A disposable run accepts both files directly.

```sh
node dist/cli.js run --network-routes examples/network-routes.json --policy examples/network.yaml -- \
  sh -ec 'curl -fsS "$OPENSHELL_NETWORK_URL/example.org/"'
node dist/cli.js sandbox delete review
kill "$gateway_pid"
```

Manual review is the default. Setting `proposal_approval_mode` to `auto` enables automatic approval for newly observed, eligible GET and HEAD requests. Retry the request after the first denial. JSON POST and manually submitted proposals always use explicit review. Bulk approval includes flagged proposals only with `--include-security-flagged`.

## Inspect a running sandbox

Use `node dist/cli.js sandbox status review` to see the process instance, accepted configuration revision, policy hash and most recent HTTPS endpoint results. In TypeScript, read `(await client.raw.getSandbox({ name: 'review' })).sandbox?.status`.

The local gateway waits for the supervisor to acknowledge its initial configuration before declaring the sandbox ready. Each endpoint result describes an observed exchange with a configured destination. A policy change or restart starts a fresh observation window. The status includes the configured host, ports and path selector. Request URLs, headers and bodies stay private.

## Connect trusted gateway peers

Each gateway owns its local sandboxes. Enable a dedicated loopback listener for another trusted gateway to send reports, query provider status, request configuration delivery or relay TCP to a sandbox. The peer has access to every local workspace. Give peers their own certificate authority and pin each allowed client certificate by SHA-256 fingerprint.

```sh
openssl x509 -in replica-a.crt -noout -fingerprint -sha256
```

Save a JSON object mapping each replica ID to the colon-separated fingerprint after the equals sign. Start the owner with its server certificate and key.

```sh
node dist/cli.js gateway start --peer-port 9443 --peer-ca peers-ca.crt \
  --peer-cert owner.crt --peer-key owner.key --peer-replicas replicas.json
```

In TypeScript, pass `peers: { ca, cert, key, replicas, port }` to `startGateway` using PEM buffers. The returned `peerUrl` identifies the peer listener. Connect with `OpenShellClient.connect({ gateway: peerUrl, caCert, clientCert, clientKey })` and call the five `client.raw.peer…` methods. Set `requesterReplicaId` on the initial relay frame to the ID pinned to the calling certificate. The caller selects the owner directly and can check `staleOwner` after a targeted configuration notification.

## Operating model

The local gateway targets trusted development teams on Linux. Each sandbox shares the host kernel and receives a private mount tree, process namespace, loopback network, workspace and temporary filesystem. Use a dedicated development machine or VM and host resource limits. Choose an upstream deployment for automatic replica discovery, transparent network interception and distributed compute.

By default the gateway uses temporary storage and cleans up on graceful shutdown. After abrupt shutdown, the operator can reclaim private `openshell-ts-*` temporary directories. Use `--state-dir` for persistent workspaces.

## Handle errors

Import `isSdkError` from `openshell-typescript` or
`openshell-typescript/errors`. `isSdkError(error, 'not_found')` narrows
`error.code` to `'not_found'`. Pass several values to match any of them, or
just `error` to match the class. Read `fieldViolations` for individual input
problems.

## Development

```sh
npm run typecheck
npm test
npm run test:package
npm run format:check
```

The network and provider tests use OpenSSL, curl and a local HTTPS fixture with synthetic credentials. The OAuth tests cover scheduled renewal, interruption recovery, endpoint grants, credential redaction and request replay. The separate `npm run test:images` suite builds an offline OCI fixture using static BusyBox at `/usr/bin/busybox`, tar, Skopeo and umoci. Set `OPENSHELL_TEST_SIGNATURE_POLICY` to select a Skopeo policy file for the fixture.

The optional Rust check compiles the upstream core library from a local OpenShell checkout. It compares both session JWT profiles, the provider grant owner and the dynamic credential key.

```sh
npm run test:sessions -- /path/to/openshell-source
```

For independent interoperability checks, prepare the official SDK checkout with `npm ci` and supply its directory. The optional second argument runs the official CLI against the same temporary mutual-TLS gateway.

```sh
npm run test:upstream -- /path/to/sdk-typescript /path/to/openshell
```

Set `OPENSHELL_TEST_NVIDIA_PROFILE` to the upstream `providers/nvidia.yaml` file to exercise native profile import. Set `OPENSHELL_TEST_FREEZER=1` to include native suspend and resume on a delegated cgroup v2 host. Set `OPENSHELL_TEST_IMAGE_DIR` and `OPENSHELL_TEST_IMAGE` to test a prepared Alpine image. Set `OPENSHELL_TEST_ROOTFS` to an Alpine root filesystem tar to test local staging. The harness uses OpenSSL to generate one-day test certificates, registers a temporary profile, runs the original upstream test files and removes the profile on exit.

### Check a binary transfer

The file transfer fixture streams binary data through a local gateway. It
checks literal paths and verifies the contents of existing files after the
transfer.

```sh
npm run build
node --test test/files.test.mjs
```

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
