import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')
const read = (f: string): string => readFileSync(resolve(repoRoot, f), 'utf8')

// No TERMS.md on purpose: the project adds no terms on top of MIT, so there is nothing for it to say
// that LICENSE and ACCEPTABLE-USE.md do not. Re-adding one means re-adding the counsel review it needs.
const REQUIRED = ['LICENSE', 'AUTHORIZATION.md', 'ACCEPTABLE-USE.md', 'SECURITY.md', 'NOTICE']

test.each(REQUIRED)('%s exists and is non-trivial', (f) => {
  expect(read(f).length).toBeGreaterThan(200)
})

test('LICENSE is MIT', () => {
  expect(read('LICENSE')).toContain('MIT License')
})

test('AUTHORIZATION.md states the mechanical scope limit', () => {
  const t = read('AUTHORIZATION.md')
  expect(t).toMatch(/local (filesystem )?path/i)
  expect(t).toMatch(/refus/i)
})

test.each(REQUIRED.filter((f) => f !== 'LICENSE'))('%s opens with the not-legal-advice notice', (f) => {
  expect(read(f).slice(0, 400)).toMatch(/not legal advice/i)
})

// The docs must not promise a response window or re-introduce liability language: both are what
// would need a lawyer, and neither can be honoured by a single-maintainer project.
test('no document claims a pending counsel review or a response deadline', () => {
  for (const f of REQUIRED) {
    expect(read(f)).not.toMatch(/pending review by qualified counsel/i)
    expect(read(f)).not.toMatch(/PLACEHOLDER/)
  }
  expect(read('SECURITY.md')).toMatch(/best effort and on no fixed timetable/i)
})
