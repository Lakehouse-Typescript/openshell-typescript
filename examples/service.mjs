import { OpenShellClient, startGateway } from 'openshell-typescript'

const gateway = await startGateway()
try {
  const client = await OpenShellClient.connect({ gateway: gateway.url, oidcToken: gateway.token })
  const app = await client.sandbox.create({
    name: 'web',
    command: [
      'node',
      '-e',
      `require('http').createServer((req,res)=>res.end('Hello from '+req.url+'\\n')).listen(8080,'127.0.0.1',()=>console.log('listening'))`,
    ],
    serviceExposures: [{ service: 'hello', targetPort: 8080 }],
  })
  const signal = AbortSignal.timeout(5000)
  for await (const event of client.sandbox.watchLogs(app.name, { logTailLines: 10, signal })) {
    if (event.kind === 'log' && event.line.source === 'sandbox' && event.line.message.includes('listening'))
      break
  }
  const response = await fetch(app.serviceUrls.hello + 'sandbox', {
    headers: { authorization: 'Bearer ' + gateway.token },
    signal,
  })
  if (!response.ok) throw new Error('Service returned ' + response.status)
  process.stdout.write(await response.text())
} finally {
  await gateway.close()
}
