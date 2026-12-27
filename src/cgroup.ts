import { access, constants, mkdir, readFile, rmdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { Code, ConnectError } from '@connectrpc/connect'

// A child joins its own cgroup before Bubblewrap forks. All descendants,
// including detached commands, inherit the same freezer boundary.
export class Freezer {
  private constructor(readonly directory: string) {}
  private static async location(id: string) {
    const group = (await readFile('/proc/self/cgroup', 'utf8'))
      .split('\n')
      .find((line) => line.startsWith('0::'))
      ?.slice(3)
    if (!group?.startsWith('/') || group.split('/').includes('..') || !/^[0-9a-f-]{36}$/.test(id)) return
    return join('/sys/fs/cgroup', group, 'openshell-' + id)
  }
  static async reclaim(id: string) {
    const dir = await Freezer.location(id).catch(() => undefined)
    if (dir) await rmdir(dir).catch(() => {})
  }
  static async create(id: string) {
    let dir: string | undefined
    try {
      const target = await Freezer.location(id)
      if (!target) return
      await access(join(target, '..', 'cgroup.procs'), constants.W_OK)
      await mkdir(target)
      dir = target
      for (const file of ['cgroup.procs', 'cgroup.freeze']) await access(join(dir, file), constants.W_OK)
      return new Freezer(dir)
    } catch {
      if (dir) await rmdir(dir).catch(() => {})
      return
    }
  }
  async freeze(enabled: boolean) {
    await writeFile(join(this.directory, 'cgroup.freeze'), enabled ? '1' : '0')
    const deadline = Date.now() + 2000
    do {
      const state = await readFile(join(this.directory, 'cgroup.events'), 'utf8')
      if (state.split('\n').includes('frozen ' + Number(enabled))) return
      await delay(10)
    } while (Date.now() < deadline)
    throw new ConnectError('Kernel freezer transition timed out', Code.DeadlineExceeded)
  }
  async remove() {
    for (let i = 0; i < 100; i++) {
      try {
        await rmdir(this.directory)
        return
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EBUSY') return
        await delay(10)
      }
    }
  }
}
