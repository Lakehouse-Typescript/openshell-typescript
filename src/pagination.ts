/** Load CLI results in order and stop a gateway that cycles through the same pages. */
export async function collectPages<Page extends { nextPageToken: string }, Item>(
  load: (pageToken: string) => Promise<Page>,
  select: (page: Page) => readonly Item[],
): Promise<Item[]> {
  const seen = new Set<string>()
  const items: Item[] = []
  let token = ''
  do {
    const page = await load(token)
    token = page.nextPageToken
    if (token && seen.has(token)) throw new Error('Gateway returned a repeated page token')
    if (token) seen.add(token)
    for (const item of select(page)) items.push(item)
  } while (token)
  return items
}
