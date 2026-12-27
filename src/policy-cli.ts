import { readFileSync } from 'node:fs'
import { fromJson, toJson } from '@bufbuild/protobuf'
import type { Command } from 'commander'
import type { OpenShellClient } from '@ai-openshell/sdk'
import { GetDraftPolicyResponseSchema, NetworkPolicyRuleSchema, PolicyMergeOperationSchema } from './raw.js'
import { parsePolicy } from './policy.js'

export function policyCommands(
  policy: Command,
  connect: () => Promise<OpenShellClient>,
  workspace: () => string,
  print: (data: unknown) => void,
) {
  const select = (sandbox: string) => ({
    sandbox,
    workspaceScope: { selection: { case: 'workspace' as const, value: workspace() } },
  })
  const json = (file: string) => JSON.parse(readFileSync(file, 'utf8'))
  policy
    .command('set <sandbox> <file>')
    .description('Apply a YAML or JSON policy to a sandbox')
    .action(async (sandbox, file) => {
      print(
        await (
          await connect()
        ).raw.updateConfig({ ...select(sandbox), policy: parsePolicy(readFileSync(file, 'utf8')) }),
      )
    })
  policy
    .command('update <sandbox> <file>')
    .description('Apply a JSON array of policy merge operations together')
    .action(async (sandbox, file) => {
      const ops = json(file)
      if (!Array.isArray(ops) || !ops.length) throw new Error('Provide one or more policy operations')
      print(
        await (
          await connect()
        ).raw.updateConfig({
          ...select(sandbox),
          mergeOperations: ops.map((op) => fromJson(PolicyMergeOperationSchema, op)),
        }),
      )
    })
  policy
    .command('list <sandbox>')
    .description('Show policy revision history')
    .action(async (sandbox) => {
      const client = await connect(),
        revisions = []
      let pageToken = ''
      do {
        const page = await client.raw.listSandboxPolicies({ ...select(sandbox), pageToken })
        for (const { policy, ...revision } of page.revisions) revisions.push(revision)
        pageToken = page.nextPageToken
      } while (pageToken)
      print(revisions)
    })
  const draft = policy.command('draft').description('Review proposed HTTPS rules')
  draft
    .command('list <sandbox>')
    .option('--status <status>', 'pending, approved or rejected')
    .action(async (sandbox, opts) => {
      const response = await (
        await connect()
      ).raw.getDraftPolicy({ ...select(sandbox), statusFilter: opts.status })
      print(toJson(GetDraftPolicyResponseSchema, response))
    })
  draft
    .command('history <sandbox>')
    .action(async (sandbox) => print(await (await connect()).raw.getDraftHistory(select(sandbox))))
  draft
    .command('approve <sandbox> <chunk>')
    .requiredOption('--token <token>', 'reviewToken from the reviewed candidate')
    .action(async (sandbox, chunkId, opts) => {
      print(
        await (
          await connect()
        ).raw.approveDraftChunk({ ...select(sandbox), chunkId, reviewToken: opts.token }),
      )
    })
  draft
    .command('approve-all <sandbox> <file>')
    .description('Approve pending candidates from saved draft list output')
    .option('--include-security-flagged')
    .action(async (sandbox, file, opts) => {
      const { chunks } = fromJson(GetDraftPolicyResponseSchema, json(file))
      const approvals = chunks
        .filter((c) => c.status === 'pending')
        .map((c) => ({ chunkId: c.id, reviewToken: c.reviewToken }))
      if (!approvals.length) throw new Error('Choose a review with pending proposals')
      print(
        await (
          await connect()
        ).raw.approveAllDraftChunks({
          ...select(sandbox),
          approvals,
          includeSecurityFlagged: opts.includeSecurityFlagged,
        }),
      )
    })
  draft
    .command('edit <sandbox> <chunk> <file>')
    .description('Replace the proposed rule with a JSON network rule')
    .action(async (sandbox, chunkId, file) => {
      await (
        await connect()
      ).raw.editDraftChunk({
        ...select(sandbox),
        chunkId,
        proposedRule: fromJson(NetworkPolicyRuleSchema, json(file)),
      })
      print({ edited: chunkId })
    })
  draft
    .command('reject <sandbox> <chunk>')
    .option('--reason <reason>')
    .action(async (sandbox, chunkId, opts) => {
      await (await connect()).raw.rejectDraftChunk({ ...select(sandbox), chunkId, reason: opts.reason })
      print({ rejected: chunkId })
    })
  draft
    .command('undo <sandbox> <chunk>')
    .action(async (sandbox, chunkId) =>
      print(await (await connect()).raw.undoDraftChunk({ ...select(sandbox), chunkId })),
    )
  draft
    .command('clear <sandbox>')
    .description('Remove all pending proposals')
    .action(async (sandbox) => print(await (await connect()).raw.clearDraftChunks(select(sandbox))))
}
