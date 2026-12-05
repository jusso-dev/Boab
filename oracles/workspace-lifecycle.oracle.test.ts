/*
 * This oracle owns Boab's workspace inventory and transition-plan lifecycle on
 * the Rust CLI, checked on `.boab/inventory.json` and `.boab/plans/*.json`
 * after each `boab scan`, `boab inventory edit`, `boab plan generate`, and
 * `boab plan regenerate` command. It owns `src/dedup.rs`,
 * `src/observations.rs`, and `src/plan.rs`.
 *
 * ```sh
 * boab scan certs dir && boab scan certs dir                 # → same count and UUIDs (including .jks/.jceks)
 * boab inventory edit id --notes "x" && boab scan kms f.json # → user fields preserved; KMS spec refreshes
 * boab scan codebase dir --include "*.py"                    # → positive evidence only; active assets stay
 * boab scan codebase dir                                     # → vanished occurrences retire; reappearance restores UUID and notes
 * boab plan generate --milestone 2026                        # → includes assets targeting <= 2026, sorted by priority desc / difficulty asc / name asc
 * boab plan regenerate plan_id                               # → keeps plan id, item ids, and all user edits including target_date: null
 * ```
 *
 * Why does a second scan of an unchanged directory sometimes grow the
 * inventory, or a plan regeneration silently bring back a deleted target date?
 * Every finding enters the inventory through a deduplication key that must
 * round-trip through the stored asset's key, and every plan regeneration must
 * treat an absent user-edited field as a deliberate choice rather than an
 * unedited default.
 *
 * Three moving parts govern this lifecycle: the canonical identity (the key
 * uniting repeated observations of the same occurrence or keystore), the
 * observation ledger (which separates unfiltered target coverage from filtered
 * positive-only scans and keeps retired assets in archive for reappearance),
 * and the plan projection (which filters active inventory by effective
 * milestone and carries forward user-owned plan fields across regenerations).
 *
 * For every unchanged target scanned repeatedly with `boab scan codebase`,
 * `boab scan certs` (including unparseable `.jks`/`.jceks` keystores), or
 * `boab scan kms`, rerunning the scan exits 0, adds zero duplicates, and keeps
 * every existing asset's UUID (`README.md`, "What Boab does, end to end").
 * For every asset annotated via `boab inventory edit`, subsequent rescans
 * preserve every user-set field verbatim while refreshing scanner-owned fields
 * when a KMS key specification changes on the same identity
 * (`docs/workflows.md`, "Triage and annotate assets"). For every sequence of
 * codebase scans across one or more targets, a filtered scan never retires
 * active assets, a successful unfiltered scan retires exactly the vanished
 * occurrences of its own target without affecting other targets, and
 * reappearing occurrences return with their original UUID and annotations
 * (`docs/workflows.md`, "Triage and annotate assets"). For every inventory and
 * milestone (`2026`, `2028`, or `2030`), `boab plan generate --milestone <m>`
 * includes exactly the assets whose effective milestone (`asset.target_milestone`
 * when set, otherwise the tier default: `2028` for Tiers 1–2 and `2030` for
 * Tiers 3–4) is `<= m`, assigns front-loaded target dates, and orders items by
 * priority descending, migration difficulty ascending, then name ascending
 * (`docs/usage.md`, "Generate transition plans"; Decision by jusso-dev,
 * 2026-12-05). For every generated plan and every user edit to `target_action`,
 * `target_date` (including `null`), `assignee`, `notes`, or `status` on an
 * unchanged asset, `boab plan regenerate <id>` exits 0, preserves the plan ID,
 * preserves each item's ID, and preserves all five edited fields across
 * repeated regenerations (`docs/usage.md`, "Generate transition plans";
 * Decision by jusso-dev, 2026-12-05).
 *
 * The model maintains an independent in-memory map of canonical assets,
 * archived occurrences, user annotations, LATICE scores (computed from
 * `docs/scoring.md`), and edited plan items without invoking Boab. The driver
 * executes the compiled `boab` binary in an isolated temporary workspace per
 * history, normalises random UUIDs into first-seen creation labels (`asset#0`,
 * `plan#0`, `item#0`) so runs stay deterministic while still catching newly
 * minted or duplicated IDs, and records observations at each command
 * checkpoint. The check compares observed exit codes, inventory entries, and
 * plan items against the model with `differs`.
 *
 * Limits: `boab plan generate` behaviour on assets marked `--status migrated`
 * or `--status not_applicable` is not judged (inclusion vs exclusion is
 * currently left open). Re-linking behaviour after `--clear-system` followed
 * by a scan passing `--system` is not judged. Cross-port workspace sharing
 * with PowerShell and .NET belongs to a separate interoperability oracle.
 */

import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import fc from 'fast-check'
import { differs, oracleProperty, pass } from '@tanstack/oracles'
import type { Observation, Verdict } from '@tanstack/oracles'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(HERE, '..')
const BOAB_BIN = path.join(REPO_ROOT, 'target/release/boab')
const FIXTURE_PEM = path.join(REPO_ROOT, 'tests/fixtures/certs/rsa2048-selfsigned.pem')

// ---------------------------------------------------------------------------
// Shared CLI driver helpers (never imported by the model)
// ---------------------------------------------------------------------------

interface CliResult {
  code: number
  stdout: string
  stderr: string
}

function runBoab(ws: string, args: ReadonlyArray<string>): CliResult {
  try {
    const stdout = execFileSync(BOAB_BIN, ['--workspace', ws, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    return { code: 0, stdout, stderr: '' }
  } catch (err: unknown) {
    const e = err as { status?: number; stdout?: Buffer | string; stderr?: Buffer | string }
    return {
      code: e.status ?? 1,
      stdout: e.stdout ? e.stdout.toString() : '',
      stderr: e.stderr ? e.stderr.toString() : '',
    }
  }
}

function readJson<T>(filePath: string): T {
  return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T
}

function withTempWorkspace<T>(fn: (ws: string) => T): T {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'boab-oracle-'))
  try {
    const init = runBoab(ws, ['init'])
    if (init.code !== 0) {
      throw new Error(`boab init failed (${init.code}): ${init.stderr}`)
    }
    return fn(ws)
  } finally {
    fs.rmSync(ws, { recursive: true, force: true })
  }
}

class IdNormalizer {
  private readonly map = new Map<string, string>()
  constructor(private readonly prefix: string) {}
  label(rawId: string): string {
    const existing = this.map.get(rawId)
    if (existing !== undefined) return existing
    const next = `${this.prefix}#${this.map.size}`
    this.map.set(rawId, next)
    return next
  }
}

interface RawAsset {
  id: string
  asset_type: string
  algorithm_name: string
  name: string
  pqc_status: string
  migration_status: string
  migration_difficulty: string
  data_classification: string | null
  data_retention_horizon_year: number | null
  target_milestone: string | null
  system_id: string | null
  notes: string | null
  tags: Array<string>
  parameter_set: Record<string, unknown>
}

interface RawPlanItem {
  id: string
  crypto_asset_id: string
  asset_name: string
  algorithm_name: string
  triage_tier: number
  priority: number
  target_action: string
  target_date: string | null
  assignee: string | null
  notes: string | null
  status: string
}

interface RawPlan {
  id: string
  name: string
  milestone: string
  items: Array<RawPlanItem>
}

function loadInventory(ws: string): Array<RawAsset> {
  return readJson<Array<RawAsset>>(path.join(ws, '.boab/inventory.json'))
}

function loadPlanFile(ws: string, planId: string): RawPlan {
  return readJson<RawPlan>(path.join(ws, `.boab/plans/${planId}.json`))
}

function savePlanFile(ws: string, plan: RawPlan): void {
  fs.writeFileSync(
    path.join(ws, `.boab/plans/${plan.id}.json`),
    JSON.stringify(plan, null, 2),
  )
}

function extractPlanId(stdout: string): string {
  const m = /plan\s+([0-9a-f-]{36})\s+generated/i.exec(stdout)
  if (!m?.[1]) throw new Error(`could not parse plan id from stdout: ${stdout}`)
  return m[1]
}

// ---------------------------------------------------------------------------
// Independent reference scoring model (from docs/scoring.md, no Boab imports)
// ---------------------------------------------------------------------------

type AlgoToken = 'MD5' | 'SHA-1' | 'RSA-2048' | 'RSA-4096' | 'AES-256'
type Difficulty = 'trivial' | 'low' | 'medium' | 'high' | 'hardware_locked'
type MilestoneYear = 2026 | 2028 | 2030
type MigrationStatus = 'not_started' | 'in_progress' | 'migrated' | 'not_applicable'
type Classification = 'unofficial' | 'official' | 'official_sensitive' | 'protected' | 'secret' | 'top_secret'
type PlanItemStatus = 'pending' | 'in_progress' | 'complete' | 'deferred' | 'not_applicable'

const ALGO_META: Record<
  AlgoToken,
  { snippet: string; algoName: string; keyBits: number | null; algoVuln: number; defaultDifficulty: Difficulty }
> = {
  MD5: { snippet: '# MD5', algoName: 'MD5', keyBits: null, algoVuln: 10, defaultDifficulty: 'medium' },
  'SHA-1': { snippet: '# SHA-1', algoName: 'SHA-1', keyBits: null, algoVuln: 10, defaultDifficulty: 'medium' },
  'RSA-2048': { snippet: '# RSA-2048', algoName: 'RSA', keyBits: 2048, algoVuln: 9, defaultDifficulty: 'medium' },
  'RSA-4096': { snippet: '# RSA-4096', algoName: 'RSA', keyBits: 4096, algoVuln: 8, defaultDifficulty: 'medium' },
  'AES-256': { snippet: '# AES-256', algoName: 'AES-256', keyBits: 256, algoVuln: 0, defaultDifficulty: 'trivial' },
}

const DIFFICULTY_SCORE: Record<Difficulty, number> = {
  trivial: 1,
  low: 3,
  medium: 6,
  high: 8,
  hardware_locked: 10,
}

function modelScoreAsset(token: AlgoToken, difficulty: Difficulty): {
  priority: number
  tier: number
  migDiffScore: number
} {
  const algoVuln = ALGO_META[token].algoVuln
  // Unlinked asset with no retention horizon or classification:
  // hndl=5, data_sens=0, sys_crit=4 (docs/scoring.md).
  const hndl = 5
  const dataSens = 0
  const sysCrit = 4
  const migDiff = DIFFICULTY_SCORE[difficulty]
  const raw = algoVuln * 0.3 + hndl * 0.3 + dataSens * 0.15 + sysCrit * 0.15 + migDiff * 0.1
  const priority = Math.round(raw * 10) / 10

  let tier: number
  if ((priority >= 7.0 || algoVuln === 10) && migDiff <= 6) {
    tier = 1
  } else if (priority >= 6.0 || (migDiff >= 7 && algoVuln >= 8)) {
    tier = 2
  } else if (algoVuln >= 7) {
    tier = 3
  } else {
    tier = 4
  }
  return { priority, tier, migDiffScore: migDiff }
}

function modelDefaultMilestoneForTier(tier: number): MilestoneYear {
  return tier <= 2 ? 2028 : 2030
}

function modelFrontLoadedDatePrefix(milestone: MilestoneYear, tier: number): string {
  const month = tier === 1 ? '03' : tier === 2 ? '06' : tier === 3 ? '09' : '12'
  return `${milestone}-${month}-01`
}

function normalizeDatePrefix(iso: string | null): string | null {
  if (iso === null) return null
  // Rust time::serde::iso8601 emits "+002028-03-01T00:00:00.000000000Z"
  const m = /(\d{4}-\d{2}-\d{2})/.exec(iso)
  return m?.[1] ?? iso
}

function getObs<T>(trace: ReadonlyArray<Observation>, checkpoint: string): T | undefined {
  for (let i = trace.length - 1; i >= 0; i -= 1) {
    if (trace[i]?.checkpoint === checkpoint) return trace[i]!.value as T
  }
  return undefined
}

function getAllObs<T>(trace: ReadonlyArray<Observation>, checkpoint: string): Array<T> {
  return trace.filter((o) => o.checkpoint === checkpoint).map((o) => o.value as T)
}

// ===========================================================================
// LAW 1: Rescan idempotency (no duplicates, stable UUIDs)
// ===========================================================================

type RescanKind = 'codebase' | 'certs' | 'kms'

interface RescanHistory {
  kind: RescanKind
  repeats: number
  codeTokens: Array<AlgoToken>
  certFiles: Array<'pem' | 'jks' | 'jceks'>
  kmsKeyCount: number
}

const algoTokenArb: fc.Arbitrary<AlgoToken> = fc.constantFrom(
  'MD5',
  'SHA-1',
  'RSA-2048',
  'RSA-4096',
  'AES-256',
)

const rescanHistoryArb: fc.Arbitrary<RescanHistory> = fc.record({
  kind: fc.constantFrom<RescanKind>('codebase', 'certs', 'kms'),
  repeats: fc.integer({ min: 2, max: 4 }),
  codeTokens: fc.array(algoTokenArb, { minLength: 1, maxLength: 4 }),
  certFiles: fc.array(fc.constantFrom<'pem' | 'jks' | 'jceks'>('pem', 'jks', 'jceks'), {
    minLength: 1,
    maxLength: 3,
  }),
  kmsKeyCount: fc.integer({ min: 1, max: 3 }),
})

interface RescanStepObs {
  run: number
  exitCode: number
  count: number
  ids: Array<string>
}

oracleProperty({
  id: 'boab.rescan-idempotency',
  owns: [
    'src/dedup.rs#promote_findings',
    'src/dedup.rs#finding_dedup_key',
    'src/dedup.rs#asset_dedup_key',
    'src/observations.rs#commit',
  ],
  law: {
    statement:
      'For every unchanged target scanned repeatedly with `boab scan codebase`, `boab scan certs` (including unparseable `.jks`/`.jceks` keystores), or `boab scan kms`, rerunning the scan exits 0, adds zero duplicate inventory entries, and preserves every existing asset UUID.',
    authority:
      'README.md:125-126 ("Rerunning a scan does not introduce duplicates and preserves user annotations"); Decision by jusso-dev, 2026-12-05 (unparseable .jks/.jceks must deduplicate on rescan).',
    limits:
      'Covers codebase, cert-store (PEM, unparseable JKS/JCEKS), and AWS KMS JSON scans on the Rust CLI; TLS live handshakes and cross-port .NET rescans are outside this property.',
  },
  histories: {
    arbitrary: rescanHistoryArb,
    runs: 15,
    fixedSeeds: [42],
    bases: 2,
    states: ['codebase-rescan', 'certs-pem-rescan', 'certs-jks-placeholder-rescan', 'kms-rescan'],
    constructed: [
      {
        name: 'codebase rescan stays idempotent',
        enters: ['codebase-rescan'],
        build: (base): RescanHistory => ({
          ...base,
          kind: 'codebase',
          repeats: 3,
          codeTokens: base.codeTokens.length > 0 ? base.codeTokens : ['MD5', 'RSA-2048'],
        }),
      },
      {
        name: 'certs PEM rescan stays idempotent',
        enters: ['certs-pem-rescan'],
        build: (base): RescanHistory => ({
          ...base,
          kind: 'certs',
          repeats: 3,
          certFiles: ['pem'],
        }),
      },
      {
        name: 'certs unparseable jks and jceks rescan stays idempotent',
        enters: ['certs-jks-placeholder-rescan'],
        build: (base): RescanHistory => ({
          ...base,
          kind: 'certs',
          repeats: 3,
          certFiles: ['jks', 'jceks'],
        }),
      },
      {
        name: 'kms rescan stays idempotent',
        enters: ['kms-rescan'],
        build: (base): RescanHistory => ({
          ...base,
          kind: 'kms',
          repeats: 3,
          kmsKeyCount: Math.max(1, base.kmsKeyCount),
        }),
      },
    ],
  },
  model: (plan) => {
    let expectedCount = 0
    if (plan.kind === 'codebase') {
      expectedCount = new Set(plan.codeTokens).size
    } else if (plan.kind === 'certs') {
      // Identical PEM fixture copies share one SHA-256 fingerprint, while each
      // distinct keystore file path is its own unresolved store entry.
      const hasPem = plan.certFiles.includes('pem')
      const storeCount = plan.certFiles.filter((f) => f !== 'pem').length
      expectedCount = (hasPem ? 1 : 0) + storeCount
    } else {
      expectedCount = plan.kmsKeyCount
    }
    const expectedIds = Array.from({ length: expectedCount }, (_, i) => `asset#${i}`)
    return {
      steps: Array.from({ length: plan.repeats }, (_, i) => ({
        run: i + 1,
        exitCode: 0,
        count: expectedCount,
        ids: expectedIds,
      })),
    }
  },
  driver: (plan, observe) => {
    withTempWorkspace((ws) => {
      const targetDir = path.join(ws, 'target')
      fs.mkdirSync(path.join(targetDir, 'pkg'), { recursive: true })
      let scanArgs: Array<string> = []

      if (plan.kind === 'codebase') {
        const content = plan.codeTokens.map((t) => ALGO_META[t].snippet).join('\n') + '\n'
        fs.writeFileSync(path.join(targetDir, 'pkg', 'app.py'), content)
        scanArgs = ['scan', 'codebase', targetDir]
        observe('reach', 'codebase-rescan')
      } else if (plan.kind === 'certs') {
        plan.certFiles.forEach((ext, idx) => {
          if (ext === 'pem') {
            fs.copyFileSync(FIXTURE_PEM, path.join(targetDir, `cert-${idx}.pem`))
          } else {
            fs.writeFileSync(
              path.join(targetDir, `store-${idx}.${ext}`),
              Buffer.from(`placeholder-${ext}-${idx}`),
            )
          }
        })
        scanArgs = ['scan', 'certs', targetDir]
        if (plan.certFiles.some((f) => f === 'jks' || f === 'jceks')) {
          observe('reach', 'certs-jks-placeholder-rescan')
        }
        if (plan.certFiles.every((f) => f === 'pem')) {
          observe('reach', 'certs-pem-rescan')
        }
      } else {
        const kmsPath = path.join(ws, 'aws-kms.json')
        const keys = Array.from({ length: plan.kmsKeyCount }, (_, idx) => ({
          KeyId: `11111111-1111-1111-1111-11111111110${idx}`,
          Arn: `arn:aws:kms:ap-southeast-2:123456789012:key/11111111-1111-1111-1111-11111111110${idx}`,
          KeySpec: 'RSA_2048',
          KeyUsage: 'SIGN_VERIFY',
          KeyState: 'Enabled',
        }))
        fs.writeFileSync(kmsPath, JSON.stringify({ Keys: keys }))
        scanArgs = ['scan', 'kms', kmsPath]
        observe('reach', 'kms-rescan')
      }

      const idNorm = new IdNormalizer('asset')
      for (let run = 1; run <= plan.repeats; run += 1) {
        const res = runBoab(ws, scanArgs)
        const inv = loadInventory(ws)
        // Sort deterministically by identity fields and preserve that exact
        // per-occurrence order (no trailing sort on labels) so swapping UUIDs
        // between two assets is caught immediately.
        const sorted = [...inv].sort((a, b) =>
          `${a.asset_type}|${a.algorithm_name}|${a.parameter_set.key_size_bits ?? ''}|${a.name}`.localeCompare(
            `${b.asset_type}|${b.algorithm_name}|${b.parameter_set.key_size_bits ?? ''}|${b.name}`,
          ),
        )
        const ids = sorted.map((a) => idNorm.label(a.id))
        observe('rescan-step', {
          run,
          exitCode: res.code,
          count: inv.length,
          ids,
        } satisfies RescanStepObs)
      }
    })
  },
  check: (_plan, observations, expected): Verdict => {
    const actualSteps = getAllObs<RescanStepObs>(observations, 'rescan-step')
    for (let i = 0; i < expected.steps.length; i += 1) {
      const exp = expected.steps[i]!
      const act = actualSteps[i]
      const v = differs(
        `rescan-step-${exp.run}`,
        'rescan-idempotency',
        act,
        exp,
        `rescan #${exp.run} must preserve asset count and UUIDs without duplicating entries`,
      )
      if (v) return v
    }
    return pass
  },
  calibrations: [
    {
      name: 'detects duplicate entry added on second scan',
      law: 'rescan-idempotency',
      history: { constructed: 'codebase rescan stays idempotent' },
      corrupt: (trace) => {
        let seen = 0
        return trace.map((obs) => {
          if (obs.checkpoint !== 'rescan-step') return obs
          seen += 1
          if (seen !== 2) return obs
          const step = obs.value as RescanStepObs
          return {
            ...obs,
            value: { ...step, count: step.count + 1, ids: [...step.ids, 'asset#99'] },
          }
        })
      },
    },
  ],
})

// ===========================================================================
// LAW 2: User annotations survive rescans and KMS scanner fields refresh
// ===========================================================================

interface AnnotationHistory {
  mode: 'codebase' | 'kms-refresh'
  status: MigrationStatus
  difficulty: Difficulty
  classification: Classification
  milestone: MilestoneYear
  retentionYear: number
  notes: string
  tags: Array<string>
  rescanWithOtherSystem: boolean
  kmsInitialSpec: 'RSA_2048' | 'ECC_NIST_P256'
  kmsUpdatedSpec: 'RSA_4096' | 'RSA_3072'
}

const safeNoteArb = fc.constantFrom(
  'Owned by Payments',
  'Waiting on HSM upgrade',
  'Reviewed 2026-Q4 (UTF-8: café)',
  'Decommission Q2',
)

const safeTagArb = fc.constantFrom('sprint-14', 'pci', 'soci-scope', 'tier1-focus')

const annotationHistoryArb: fc.Arbitrary<AnnotationHistory> = fc.record({
  mode: fc.constantFrom<'codebase' | 'kms-refresh'>('codebase', 'kms-refresh'),
  status: fc.constantFrom<MigrationStatus>('not_started', 'in_progress', 'migrated', 'not_applicable'),
  difficulty: fc.constantFrom<Difficulty>('trivial', 'low', 'medium', 'high', 'hardware_locked'),
  classification: fc.constantFrom<Classification>(
    'unofficial',
    'official',
    'official_sensitive',
    'protected',
    'secret',
    'top_secret',
  ),
  milestone: fc.constantFrom<MilestoneYear>(2026, 2028, 2030),
  retentionYear: fc.integer({ min: 2027, max: 2060 }),
  notes: safeNoteArb,
  tags: fc.array(safeTagArb, { minLength: 1, maxLength: 3 }),
  rescanWithOtherSystem: fc.boolean(),
  kmsInitialSpec: fc.constantFrom<'RSA_2048' | 'ECC_NIST_P256'>('RSA_2048', 'ECC_NIST_P256'),
  kmsUpdatedSpec: fc.constantFrom<'RSA_4096' | 'RSA_3072'>('RSA_4096', 'RSA_3072'),
})

interface AnnotatedAssetObs {
  exitCode: number
  count: number
  idLabel: string
  systemName: string | null
  migration_status: string
  migration_difficulty: string
  data_classification: string | null
  target_milestone: string | null
  data_retention_horizon_year: number | null
  notes: string | null
  tags: Array<string>
  algorithm_name: string
  key_size_bits: number | null
}

oracleProperty({
  id: 'boab.annotation-survival-and-refresh',
  owns: [
    'src/dedup.rs#promote_findings',
    'src/dedup.rs#refresh_scanner_fields',
    'src/observations.rs#commit',
  ],
  law: {
    statement:
      'For every asset annotated via `boab inventory edit` (`--system`, `--status`, `--difficulty`, `--classification`, `--milestone`, `--retention-year`, `--notes`, `--tag`), subsequent rescans of the same target preserve every user-set field verbatim while refreshing scanner-owned fields when a KMS key specification changes on the same identity.',
    authority:
      'docs/workflows.md:108-110 ("Re-running `boab scan run` updates `last_seen_at` and refreshes scanner-owned fields on host/keystore/KMS assets while preserving every field set by `boab inventory edit`").',
    limits:
      'Does not judge `--clear-system` followed by a rescan with `--system` (deferred as an open design question).',
  },
  histories: {
    arbitrary: annotationHistoryArb,
    runs: 15,
    fixedSeeds: [101],
    bases: 2,
    states: ['codebase-annotations-preserved', 'kms-spec-refreshed-with-annotations'],
    constructed: [
      {
        name: 'codebase annotations survive rescan with another system flag',
        enters: ['codebase-annotations-preserved'],
        build: (base): AnnotationHistory => ({
          ...base,
          mode: 'codebase',
          rescanWithOtherSystem: true,
        }),
      },
      {
        name: 'kms key spec refresh preserves all user annotations',
        enters: ['kms-spec-refreshed-with-annotations'],
        build: (base): AnnotationHistory => ({
          ...base,
          mode: 'kms-refresh',
          kmsInitialSpec: 'RSA_2048',
          kmsUpdatedSpec: 'RSA_4096',
          rescanWithOtherSystem: true,
        }),
      },
    ],
  },
  model: (plan): AnnotatedAssetObs => {
    const dedupTags: Array<string> = []
    for (const t of plan.tags) {
      if (!dedupTags.includes(t)) dedupTags.push(t)
    }
    const expectedBits =
      plan.mode === 'codebase' ? 2048 : plan.kmsUpdatedSpec === 'RSA_4096' ? 4096 : 3072
    return {
      exitCode: 0,
      count: 1,
      idLabel: 'asset#0',
      systemName: 'Payments',
      migration_status: plan.status,
      migration_difficulty: plan.difficulty,
      data_classification: plan.classification,
      target_milestone: `y${plan.milestone}`,
      data_retention_horizon_year: plan.retentionYear,
      notes: plan.notes,
      tags: dedupTags,
      algorithm_name: 'RSA',
      key_size_bits: expectedBits,
    }
  },
  driver: (plan, observe) => {
    withTempWorkspace((ws) => {
      runBoab(ws, ['system', 'add', '--name', 'Payments'])
      runBoab(ws, ['system', 'add', '--name', 'Other'])
      const systems = readJson<Array<{ id: string; name: string }>>(
        path.join(ws, '.boab/systems.json'),
      )
      const sysNameById = new Map(systems.map((s) => [s.id, s.name]))

      const targetDir = path.join(ws, 'src')
      const kmsPath = path.join(ws, 'kms.json')
      let scanArgs: Array<string>
      if (plan.mode === 'codebase') {
        fs.mkdirSync(path.join(targetDir, 'pkg'), { recursive: true })
        fs.writeFileSync(path.join(targetDir, 'pkg', 'auth.py'), '# RSA-2048\n')
        scanArgs = ['scan', 'codebase', targetDir]
        observe('reach', 'codebase-annotations-preserved')
      } else {
        fs.writeFileSync(
          kmsPath,
          JSON.stringify({
            KeyMetadata: {
              KeyId: '22222222-2222-2222-2222-222222222222',
              Arn: 'arn:aws:kms:ap-southeast-2:123456789012:key/22222222-2222-2222-2222-222222222222',
              KeySpec: plan.kmsInitialSpec,
              KeyUsage: 'SIGN_VERIFY',
              KeyState: 'Enabled',
            },
          }),
        )
        scanArgs = ['scan', 'kms', kmsPath]
        observe('reach', 'kms-spec-refreshed-with-annotations')
      }

      runBoab(ws, scanArgs)
      const inv1 = loadInventory(ws)
      const idNorm = new IdNormalizer('asset')
      const assetId = inv1[0]!.id
      idNorm.label(assetId)

      const editArgs = [
        'inventory',
        'edit',
        assetId,
        '--system',
        'Payments',
        '--status',
        plan.status,
        '--difficulty',
        plan.difficulty,
        '--classification',
        plan.classification,
        '--milestone',
        String(plan.milestone),
        '--retention-year',
        String(plan.retentionYear),
        '--notes',
        plan.notes,
      ]
      for (const tag of plan.tags) {
        editArgs.push('--tag', tag)
      }
      const editRes = runBoab(ws, editArgs)
      if (editRes.code !== 0) {
        observe('after-rescan', { exitCode: editRes.code, stderr: editRes.stderr })
        return
      }

      if (plan.mode === 'kms-refresh') {
        fs.writeFileSync(
          kmsPath,
          JSON.stringify({
            KeyMetadata: {
              KeyId: '22222222-2222-2222-2222-222222222222',
              Arn: 'arn:aws:kms:ap-southeast-2:123456789012:key/22222222-2222-2222-2222-222222222222',
              KeySpec: plan.kmsUpdatedSpec,
              KeyUsage: 'SIGN_VERIFY',
              KeyState: 'Enabled',
            },
          }),
        )
      }

      const rescanArgs = plan.rescanWithOtherSystem
        ? [...scanArgs, '--system', 'Other']
        : scanArgs
      const rescanRes = runBoab(ws, rescanArgs)
      const inv2 = loadInventory(ws)
      const a = inv2[0]!
      observe('after-rescan', {
        exitCode: rescanRes.code,
        count: inv2.length,
        idLabel: idNorm.label(a.id),
        systemName: a.system_id ? (sysNameById.get(a.system_id) ?? null) : null,
        migration_status: a.migration_status,
        migration_difficulty: a.migration_difficulty,
        data_classification: a.data_classification,
        target_milestone: a.target_milestone,
        data_retention_horizon_year: a.data_retention_horizon_year,
        notes: a.notes,
        tags: a.tags,
        algorithm_name: a.algorithm_name,
        key_size_bits:
          typeof a.parameter_set.key_size_bits === 'number'
            ? a.parameter_set.key_size_bits
            : null,
      } satisfies AnnotatedAssetObs)
    })
  },
  check: (_plan, observations, expected): Verdict => {
    const actual = getObs<AnnotatedAssetObs>(observations, 'after-rescan')
    return (
      differs(
        'after-rescan',
        'annotation-survival-and-refresh',
        actual,
        expected,
        'rescan must preserve all user annotations while refreshing changed KMS scanner fields',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'detects lost notes after KMS refresh',
      law: 'annotation-survival-and-refresh',
      history: { constructed: 'kms key spec refresh preserves all user annotations' },
      corrupt: (trace) =>
        trace.map((obs) =>
          obs.checkpoint === 'after-rescan'
            ? { ...obs, value: { ...(obs.value as AnnotatedAssetObs), notes: null } }
            : obs,
        ),
    },
  ],
})

// ===========================================================================
// LAW 3: Unfiltered retirement, filtered preservation, reappearance restoration
// ===========================================================================

type TargetName = 'a' | 'b'

type CodebaseOp =
  | { kind: 'set-files'; target: TargetName; pyToken: AlgoToken | null; jsToken: AlgoToken | null }
  | { kind: 'scan'; target: TargetName; filtered: boolean }
  | { kind: 'annotate-first'; target: TargetName; note: string }

interface LifecycleHistory {
  ops: Array<CodebaseOp>
}

const optTokenArb = fc.option(fc.constantFrom<AlgoToken>('MD5', 'SHA-1', 'RSA-2048'), { nil: null })

const codebaseOpArb: fc.Arbitrary<CodebaseOp> = fc.oneof(
  fc.record({
    kind: fc.constant<'set-files'>('set-files'),
    target: fc.constantFrom<TargetName>('a', 'b'),
    pyToken: optTokenArb,
    jsToken: optTokenArb,
  }),
  fc.record({
    kind: fc.constant<'scan'>('scan'),
    target: fc.constantFrom<TargetName>('a', 'b'),
    filtered: fc.boolean(),
  }),
  fc.record({
    kind: fc.constant<'annotate-first'>('annotate-first'),
    target: fc.constantFrom<TargetName>('a', 'b'),
    note: fc.constantFrom('keep-a', 'keep-b', 'triage-v2'),
  }),
)

const lifecycleHistoryArb: fc.Arbitrary<LifecycleHistory> = fc.record({
  ops: fc.array(codebaseOpArb, { minLength: 3, maxLength: 8 }),
})

interface ActiveEntry {
  key: string
  idLabel: string
  notes: string | null
}

interface LifecycleStepObs {
  step: number
  active: Array<ActiveEntry>
}

oracleProperty({
  id: 'boab.codebase-retirement-and-reappearance',
  owns: ['src/observations.rs#commit', 'src/dedup.rs#promote_findings'],
  law: {
    statement:
      'For every sequence of codebase scans across one or more targets, a filtered scan (`--include`) never retires active assets; a successful unfiltered scan retires exactly the occurrences that disappeared from its target without affecting other targets; and when a retired occurrence later reappears in an unfiltered scan of the same target, it returns to active inventory with its original UUID and user annotations intact.',
    authority:
      'docs/workflows.md:112-114 ("A successful, unfiltered codebase rescan removes missing occurrences from the active inventory. Boab keeps their UUIDs and annotations for reappearance. Filtered, partial and legacy scans supply positive evidence only.").',
    limits:
      'Uses `.py` and `.js` source files with `--include "*.js"` as the filtered scan; does not exercise the 16,384-finding cap.',
  },
  histories: {
    arbitrary: lifecycleHistoryArb,
    runs: 15,
    fixedSeeds: [77],
    bases: 2,
    states: [
      'filtered-scan-preserves',
      'unfiltered-retires-one-target',
      'reappearance-restores-id-and-notes',
    ],
    constructed: [
      {
        name: 'filtered scan never retires vanished asset',
        enters: ['filtered-scan-preserves'],
        build: (): LifecycleHistory => ({
          ops: [
            { kind: 'set-files', target: 'a', pyToken: 'MD5', jsToken: null },
            { kind: 'scan', target: 'a', filtered: false },
            { kind: 'set-files', target: 'a', pyToken: null, jsToken: null },
            { kind: 'scan', target: 'a', filtered: true },
          ],
        }),
      },
      {
        name: 'unfiltered scan retires only its own target',
        enters: ['unfiltered-retires-one-target'],
        build: (): LifecycleHistory => ({
          ops: [
            { kind: 'set-files', target: 'a', pyToken: 'MD5', jsToken: null },
            { kind: 'scan', target: 'a', filtered: false },
            { kind: 'set-files', target: 'b', pyToken: 'MD5', jsToken: null },
            { kind: 'scan', target: 'b', filtered: false },
            { kind: 'set-files', target: 'a', pyToken: null, jsToken: null },
            { kind: 'scan', target: 'a', filtered: false },
          ],
        }),
      },
      {
        name: 'reappearance after retirement restores original UUID and notes',
        enters: ['reappearance-restores-id-and-notes'],
        build: (): LifecycleHistory => ({
          ops: [
            { kind: 'set-files', target: 'a', pyToken: 'MD5', jsToken: null },
            { kind: 'scan', target: 'a', filtered: false },
            { kind: 'annotate-first', target: 'a', note: 'keep-a' },
            { kind: 'set-files', target: 'a', pyToken: null, jsToken: null },
            { kind: 'scan', target: 'a', filtered: false },
            { kind: 'set-files', target: 'a', pyToken: 'MD5', jsToken: null },
            { kind: 'scan', target: 'a', filtered: false },
          ],
        }),
      },
    ],
  },
  model: (plan): { steps: Array<LifecycleStepObs> } => {
    const disk: Record<TargetName, { py: AlgoToken | null; js: AlgoToken | null }> = {
      a: { py: null, js: null },
      b: { py: null, js: null },
    }
    const active = new Map<string, { idLabel: string; notes: string | null }>()
    const archived = new Map<string, { idLabel: string; notes: string | null }>()
    let nextId = 0

    const snapshotActive = (): Array<ActiveEntry> =>
      [...active.entries()]
        .map(([key, v]) => ({ key, idLabel: v.idLabel, notes: v.notes }))
        .sort((x, y) => x.key.localeCompare(y.key))

    const steps: Array<LifecycleStepObs> = []

    plan.ops.forEach((op, idx) => {
      if (op.kind === 'set-files') {
        disk[op.target] = { py: op.pyToken, js: op.jsToken }
      } else if (op.kind === 'annotate-first') {
        const prefix = `${op.target}:`
        const matching = [...active.keys()].filter((k) => k.startsWith(prefix)).sort()
        if (matching.length > 0) {
          const entry = active.get(matching[0]!)!
          entry.notes = op.note
        }
      } else {
        const seen = new Set<string>()
        const d = disk[op.target]
        const tokens: Array<AlgoToken> = []
        if (!op.filtered && d.py) tokens.push(d.py)
        if (d.js) tokens.push(d.js)
        // Sort deterministically to match driver ID-normalization order
        const uniqueTokens = [...new Set(tokens)].sort()
        for (const tok of uniqueTokens) {
          const key = `${op.target}:${ALGO_META[tok].algoName}:${ALGO_META[tok].keyBits ?? '_'}`
          seen.add(key)
          if (!active.has(key)) {
            const prev = archived.get(key)
            if (prev) {
              archived.delete(key)
              active.set(key, prev)
            } else {
              active.set(key, { idLabel: `asset#${nextId}`, notes: null })
              nextId += 1
            }
          }
        }
        if (!op.filtered) {
          const prefix = `${op.target}:`
          for (const key of [...active.keys()]) {
            if (key.startsWith(prefix) && !seen.has(key)) {
              archived.set(key, active.get(key)!)
              active.delete(key)
            }
          }
        }
      }
      steps.push({ step: idx, active: snapshotActive() })
    })

    return { steps }
  },
  driver: (plan, observe) => {
    withTempWorkspace((ws) => {
      const dirs: Record<TargetName, string> = {
        a: path.join(ws, 'target-a'),
        b: path.join(ws, 'target-b'),
      }
      for (const t of ['a', 'b'] as const) {
        fs.mkdirSync(path.join(dirs[t], 'src'), { recursive: true })
        fs.writeFileSync(path.join(dirs[t], 'src', 'app.py'), '# clean\n')
        fs.writeFileSync(path.join(dirs[t], 'src', 'app.js'), '// clean\n')
      }

      const canonicalDirs: Record<TargetName, string> = {
        a: fs.realpathSync(dirs.a),
        b: fs.realpathSync(dirs.b),
      }
      const targetOfAsset = (a: RawAsset): TargetName =>
        a.parameter_set.scan_target === canonicalDirs.a ? 'a' : 'b'
      const logicalKey = (a: RawAsset): string =>
        `${targetOfAsset(a)}:${a.algorithm_name}:${a.parameter_set.key_size_bits ?? '_'}`

      const idNorm = new IdNormalizer('asset')
      const everRetired = new Set<string>()
      let prevActiveKeys = new Set<string>()

      plan.ops.forEach((op, idx) => {
        if (op.kind === 'set-files') {
          fs.writeFileSync(
            path.join(dirs[op.target], 'src', 'app.py'),
            op.pyToken ? `${ALGO_META[op.pyToken].snippet}\n` : '# clean\n',
          )
          fs.writeFileSync(
            path.join(dirs[op.target], 'src', 'app.js'),
            op.jsToken ? `// ${ALGO_META[op.jsToken].snippet.slice(2)}\n` : '// clean\n',
          )
        } else if (op.kind === 'annotate-first') {
          const inv = loadInventory(ws)
          const matching = inv
            .filter((a) => targetOfAsset(a) === op.target)
            .sort((x, y) => logicalKey(x).localeCompare(logicalKey(y)))
          if (matching.length > 0) {
            runBoab(ws, ['inventory', 'edit', matching[0]!.id, '--notes', op.note])
          }
        } else {
          const args = op.filtered
            ? ['scan', 'codebase', dirs[op.target], '--include', '*.js']
            : ['scan', 'codebase', dirs[op.target]]
          runBoab(ws, args)
        }

        const inv = loadInventory(ws)
        const sorted = [...inv].sort((x, y) => logicalKey(x).localeCompare(logicalKey(y)))
        const active: Array<ActiveEntry> = sorted.map((a) => ({
          key: logicalKey(a),
          idLabel: idNorm.label(a.id),
          notes: a.notes,
        }))

        const nowKeys = new Set(active.map((x) => x.key))
        if (op.kind === 'scan') {
          if (op.filtered && [...prevActiveKeys].some((k) => k.startsWith(`${op.target}:`) && nowKeys.has(k))) {
            observe('reach', 'filtered-scan-preserves')
          }
          if (!op.filtered) {
            for (const oldKey of prevActiveKeys) {
              if (!nowKeys.has(oldKey)) {
                everRetired.add(oldKey)
                const otherTarget = op.target === 'a' ? 'b' : 'a'
                if ([...nowKeys].some((k) => k.startsWith(`${otherTarget}:`))) {
                  observe('reach', 'unfiltered-retires-one-target')
                }
              }
            }
            for (const entry of active) {
              if (everRetired.has(entry.key) && entry.notes !== null) {
                observe('reach', 'reappearance-restores-id-and-notes')
              }
            }
          }
        }
        prevActiveKeys = nowKeys
        observe('lifecycle-step', { step: idx, active } satisfies LifecycleStepObs)
      })
    })
  },
  check: (_plan, observations, expected): Verdict => {
    const actualSteps = getAllObs<LifecycleStepObs>(observations, 'lifecycle-step')
    for (let i = 0; i < expected.steps.length; i += 1) {
      const v = differs(
        `lifecycle-step-${i}`,
        'codebase-retirement-and-reappearance',
        actualSteps[i],
        expected.steps[i],
        `active inventory after step ${i} disagrees with retirement/reappearance rules`,
      )
      if (v) return v
    }
    return pass
  },
  calibrations: [
    {
      name: 'detects lost UUID on reappearance',
      law: 'codebase-retirement-and-reappearance',
      history: { constructed: 'reappearance after retirement restores original UUID and notes' },
      corrupt: (trace) => {
        const lastStepIdx = trace.map((o) => o.checkpoint).lastIndexOf('lifecycle-step')
        if (lastStepIdx < 0) return undefined
        return trace.map((obs, idx) => {
          if (idx !== lastStepIdx) return obs
          const step = obs.value as LifecycleStepObs
          return {
            ...obs,
            value: {
              ...step,
              active: step.active.map((e) => ({ ...e, idLabel: 'asset#999' })),
            },
          }
        })
      },
    },
  ],
})

// ===========================================================================
// LAW 4: Plan generation milestone filtering, front-loaded dates, and ordering
// ===========================================================================

interface AssetSpec {
  token: AlgoToken
  difficulty: Difficulty
  milestoneOverride: MilestoneYear | null
}

interface PlanGenHistory {
  planMilestone: MilestoneYear
  assets: Array<AssetSpec>
}

const assetSpecArb: fc.Arbitrary<AssetSpec> = fc.record({
  token: algoTokenArb,
  difficulty: fc.constantFrom<Difficulty>('trivial', 'low', 'medium', 'high', 'hardware_locked'),
  milestoneOverride: fc.option(fc.constantFrom<MilestoneYear>(2026, 2028, 2030), { nil: null }),
})

const planGenHistoryArb: fc.Arbitrary<PlanGenHistory> = fc.record({
  planMilestone: fc.constantFrom<MilestoneYear>(2026, 2028, 2030),
  assets: fc.array(assetSpecArb, { minLength: 1, maxLength: 4 }),
})

interface PlanItemSummary {
  algorithm_name: string
  triage_tier: number
  priority: number
  target_date: string | null
}

interface PlanGenObs {
  exitCode: number
  milestone: string
  includedModules: Array<string>
  items: Array<PlanItemSummary>
}

oracleProperty({
  id: 'boab.plan-generation-milestones-and-order',
  owns: ['src/plan.rs#generate'],
  law: {
    statement:
      'For every inventory and milestone (`2026`, `2028`, or `2030`), `boab plan generate --milestone <m>` exits 0, includes exactly the assets whose effective milestone (`asset.target_milestone` when set, otherwise `2028` for Tiers 1–2 and `2030` for Tiers 3–4) is `<= m`, assigns front-loaded target dates for that milestone and tier, and orders items by priority descending, migration difficulty ascending, then asset name ascending.',
    authority:
      'docs/usage.md:172-173 ("The 2028 plan only contains tier 1 and tier 2 assets. The 2030 plan extends to tier 3 and tier 4"), src/plan.rs:26-30, and Decision by jusso-dev, 2026-12-05 (respect asset `--milestone 2026` overrides in 2026 plans).',
    limits:
      'Assets remain at default migration_status (`not_started`); inclusion of `migrated` or `not_applicable` assets is deferred as an open design question.',
  },
  histories: {
    arbitrary: planGenHistoryArb,
    runs: 15,
    fixedSeeds: [2026],
    bases: 2,
    states: [
      'milestone-2026-override',
      'milestone-2028-tiers-1-2',
      'milestone-2030-all-tiers',
      'tie-break-by-difficulty-and-name',
    ],
    constructed: [
      {
        name: '2026 plan includes assets explicitly overridden to milestone 2026',
        enters: ['milestone-2026-override'],
        build: (): PlanGenHistory => ({
          planMilestone: 2026,
          assets: [
            { token: 'MD5', difficulty: 'medium', milestoneOverride: 2026 },
            { token: 'RSA-2048', difficulty: 'medium', milestoneOverride: null },
          ],
        }),
      },
      {
        name: '2028 plan includes only tier 1 and tier 2 assets',
        enters: ['milestone-2028-tiers-1-2'],
        build: (): PlanGenHistory => ({
          planMilestone: 2028,
          assets: [
            { token: 'MD5', difficulty: 'medium', milestoneOverride: null },
            { token: 'RSA-2048', difficulty: 'medium', milestoneOverride: null },
            { token: 'AES-256', difficulty: 'trivial', milestoneOverride: null },
          ],
        }),
      },
      {
        name: '2030 plan includes all tiers',
        enters: ['milestone-2030-all-tiers'],
        build: (): PlanGenHistory => ({
          planMilestone: 2030,
          assets: [
            { token: 'MD5', difficulty: 'medium', milestoneOverride: null },
            { token: 'RSA-2048', difficulty: 'medium', milestoneOverride: null },
            { token: 'AES-256', difficulty: 'trivial', milestoneOverride: null },
          ],
        }),
      },
      {
        name: 'equal priority breaks ties by migration difficulty then asset name',
        enters: ['tie-break-by-difficulty-and-name'],
        build: (): PlanGenHistory => ({
          planMilestone: 2030,
          assets: [
            { token: 'SHA-1', difficulty: 'medium', milestoneOverride: null },
            { token: 'MD5', difficulty: 'medium', milestoneOverride: null },
          ],
        }),
      },
    ],
  },
  model: (plan): PlanGenObs => {
    // Each AssetSpec lives in its own subdirectory (`mod-0`, `mod-1`, ...) so
    // duplicate tokens in `plan.assets` stay distinct inventory entries.
    const scored = plan.assets.map((spec, idx) => {
      const s = modelScoreAsset(spec.token, spec.difficulty)
      const effectiveMilestone = spec.milestoneOverride ?? modelDefaultMilestoneForTier(s.tier)
      return {
        moduleLabel: `mod-${idx}`,
        algoName: ALGO_META[spec.token].algoName,
        priority: s.priority,
        tier: s.tier,
        migDiffScore: s.migDiffScore,
        effectiveMilestone,
      }
    })
    const included = scored
      .filter((x) => x.effectiveMilestone <= plan.planMilestone)
      .sort((a, b) => {
        if (b.priority !== a.priority) return b.priority - a.priority
        if (a.migDiffScore !== b.migDiffScore) return a.migDiffScore - b.migDiffScore
        return a.algoName.localeCompare(b.algoName)
      })
    return {
      exitCode: 0,
      milestone: `y${plan.planMilestone}`,
      includedModules: included.map((x) => x.moduleLabel).sort(),
      items: included.map((x) => ({
        algorithm_name: x.algoName,
        triage_tier: x.tier,
        priority: x.priority,
        target_date: modelFrontLoadedDatePrefix(plan.planMilestone, x.tier),
      })),
    }
  },
  driver: (plan, observe) => {
    withTempWorkspace((ws) => {
      const repo = path.join(ws, 'repo')
      plan.assets.forEach((spec, idx) => {
        const modDir = path.join(repo, `mod-${idx}`)
        fs.mkdirSync(modDir, { recursive: true })
        fs.writeFileSync(path.join(modDir, 'a.py'), `${ALGO_META[spec.token].snippet}\n`)
      })
      runBoab(ws, ['scan', 'codebase', repo])
      const inv = loadInventory(ws)
      // Match each created asset back to its `mod-<i>` subdirectory.
      for (const a of inv) {
        const root = String(a.parameter_set.source_root ?? '')
        const m = /^mod-(\d+)$/.exec(root)
        if (!m?.[1]) continue
        const spec = plan.assets[Number(m[1])]!
        const editArgs = ['inventory', 'edit', a.id, '--difficulty', spec.difficulty]
        if (spec.milestoneOverride !== null) {
          editArgs.push('--milestone', String(spec.milestoneOverride))
        }
        runBoab(ws, editArgs)
      }

      const genRes = runBoab(ws, [
        'plan',
        'generate',
        '--milestone',
        String(plan.planMilestone),
      ])
      if (genRes.code !== 0) {
        observe('plan-generated', { exitCode: genRes.code, stderr: genRes.stderr })
        return
      }
      const planId = extractPlanId(genRes.stdout)
      const saved = loadPlanFile(ws, planId)

      if (
        plan.planMilestone === 2026 &&
        plan.assets.some((a) => a.milestoneOverride === 2026)
      ) {
        observe('reach', 'milestone-2026-override')
      }
      if (plan.planMilestone === 2028) {
        observe('reach', 'milestone-2028-tiers-1-2')
      }
      if (plan.planMilestone === 2030) {
        observe('reach', 'milestone-2030-all-tiers')
      }
      const priorities = plan.assets.map((a) => modelScoreAsset(a.token, a.difficulty).priority)
      if (new Set(priorities).size < priorities.length) {
        observe('reach', 'tie-break-by-difficulty-and-name')
      }

      const moduleByAssetId = new Map<string, string>()
      for (const a of inv) {
        const root = String(a.parameter_set.source_root ?? '')
        moduleByAssetId.set(a.id, root)
      }

      observe('plan-generated', {
        exitCode: genRes.code,
        milestone: saved.milestone,
        includedModules: saved.items
          .map((i) => moduleByAssetId.get(i.crypto_asset_id) ?? 'unknown')
          .sort(),
        items: saved.items.map((i) => ({
          algorithm_name: i.algorithm_name,
          triage_tier: i.triage_tier,
          priority: Math.round(i.priority * 10) / 10,
          target_date: normalizeDatePrefix(i.target_date),
        })),
      } satisfies PlanGenObs)
    })
  },
  check: (_plan, observations, expected): Verdict => {
    const actual = getObs<PlanGenObs>(observations, 'plan-generated')
    return (
      differs(
        'plan-generated',
        'plan-generation-milestones-and-order',
        actual,
        expected,
        'generated plan must include exact milestone-eligible assets with front-loaded dates and documented sort order',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'detects wrong sort order in generated plan',
      law: 'plan-generation-milestones-and-order',
      history: { constructed: '2030 plan includes all tiers' },
      corrupt: (trace) =>
        trace.map((obs) => {
          if (obs.checkpoint !== 'plan-generated') return obs
          const val = obs.value as PlanGenObs
          return { ...obs, value: { ...val, items: [...val.items].reverse() } }
        }),
    },
  ],
})

// ===========================================================================
// LAW 5: Plan regeneration preserves plan ID, item IDs, and all user edits
// ===========================================================================

interface PlanRegenHistory {
  planMilestone: 2028 | 2030
  regens: number
  editAction: string | null
  editDate: 'keep' | 'custom' | 'clear-null'
  editAssignee: string | null
  editNotes: string | null
  editStatus: PlanItemStatus
}

const planRegenHistoryArb: fc.Arbitrary<PlanRegenHistory> = fc.record({
  planMilestone: fc.constantFrom<2028 | 2030>(2028, 2030),
  regens: fc.integer({ min: 1, max: 3 }),
  editAction: fc.option(fc.constantFrom('Custom HSM migration', 'Replace with ML-DSA-65'), {
    nil: null,
  }),
  editDate: fc.constantFrom<'keep' | 'custom' | 'clear-null'>('keep', 'custom', 'clear-null'),
  editAssignee: fc.option(fc.constantFrom('payments-team', 'platform-sec'), { nil: null }),
  editNotes: fc.option(fc.constantFrom('Awaiting vendor patch', 'CAB approved'), { nil: null }),
  editStatus: fc.constantFrom<PlanItemStatus>(
    'pending',
    'in_progress',
    'complete',
    'deferred',
    'not_applicable',
  ),
})

interface PlanRegenStepObs {
  regen: number
  exitCode: number
  planIdLabel: string
  itemIdLabel: string
  target_action: string
  target_date: string | null
  assignee: string | null
  notes: string | null
  status: string
}

oracleProperty({
  id: 'boab.plan-regeneration-preserves-edits',
  owns: ['src/plan.rs#regenerate'],
  law: {
    statement:
      'For every generated plan and every user edit to `target_action`, `target_date` (including clearing it to `null`), `assignee`, `notes`, or `status` on an item whose underlying `crypto_asset_id` is unchanged, `boab plan regenerate <plan-id>` exits 0, preserves the plan ID and item ID, and preserves all five edited fields verbatim across repeated regenerations.',
    authority:
      'docs/usage.md:175-177 ("User edits to `target_action`, `target_date`, `assignee`, `notes`, and `status` are preserved across `boab plan regenerate <id>`, provided the underlying `crypto_asset_id` is unchanged"); Decision by jusso-dev, 2026-12-05 (preserve `target_date: null` and keep item IDs stable).',
    limits:
      'Checks unchanged underlying assets; tier-change default-action replacement when a user did not customize the action is outside this property.',
  },
  histories: {
    arbitrary: planRegenHistoryArb,
    runs: 15,
    fixedSeeds: [303],
    bases: 2,
    states: ['cleared-target-date-null', 'custom-edits-preserved', 'repeated-regenerate-idempotent'],
    constructed: [
      {
        name: 'user clearing target_date to null is preserved on regenerate',
        enters: ['cleared-target-date-null'],
        build: (base): PlanRegenHistory => ({
          ...base,
          planMilestone: 2030,
          regens: 1,
          editDate: 'clear-null',
          editAssignee: 'payments-team',
          editNotes: 'Awaiting vendor patch',
          editStatus: 'deferred',
        }),
      },
      {
        name: 'all five custom user edits survive regeneration',
        enters: ['custom-edits-preserved'],
        build: (): PlanRegenHistory => ({
          planMilestone: 2028,
          regens: 1,
          editAction: 'Custom HSM migration',
          editDate: 'custom',
          editAssignee: 'platform-sec',
          editNotes: 'CAB approved',
          editStatus: 'in_progress',
        }),
      },
      {
        name: 'repeated regenerations stay idempotent with stable IDs',
        enters: ['repeated-regenerate-idempotent'],
        build: (base): PlanRegenHistory => ({
          ...base,
          planMilestone: 2030,
          regens: 3,
          editDate: 'custom',
          editAction: 'Replace with ML-DSA-65',
          editAssignee: 'payments-team',
          editNotes: 'CAB approved',
          editStatus: 'complete',
        }),
      },
    ],
  },
  model: (plan): { steps: Array<PlanRegenStepObs> } => {
    const defaultDate = modelFrontLoadedDatePrefix(plan.planMilestone, 1)
    const expectedDate =
      plan.editDate === 'clear-null'
        ? null
        : plan.editDate === 'custom'
          ? '2027-06-15'
          : defaultDate
    const expectedAction = plan.editAction ?? '__DEFAULT_ACTION__'
    return {
      steps: Array.from({ length: plan.regens }, (_, idx) => ({
        regen: idx + 1,
        exitCode: 0,
        planIdLabel: 'plan#0',
        itemIdLabel: 'item#0',
        target_action: expectedAction,
        target_date: expectedDate,
        assignee: plan.editAssignee,
        notes: plan.editNotes,
        status: plan.editStatus,
      })),
    }
  },
  driver: (plan, observe) => {
    withTempWorkspace((ws) => {
      const repo = path.join(ws, 'repo')
      fs.mkdirSync(path.join(repo, 'src'), { recursive: true })
      fs.writeFileSync(path.join(repo, 'src', 'app.py'), '# MD5\n')
      runBoab(ws, ['scan', 'codebase', repo])

      const genRes = runBoab(ws, [
        'plan',
        'generate',
        '--milestone',
        String(plan.planMilestone),
      ])
      const planId = extractPlanId(genRes.stdout)
      const saved = loadPlanFile(ws, planId)
      const planNorm = new IdNormalizer('plan')
      const itemNorm = new IdNormalizer('item')
      planNorm.label(saved.id)
      itemNorm.label(saved.items[0]!.id)

      const defaultAction = saved.items[0]!.target_action
      if (plan.editAction !== null) saved.items[0]!.target_action = plan.editAction
      if (plan.editDate === 'clear-null') {
        saved.items[0]!.target_date = null
      } else if (plan.editDate === 'custom') {
        saved.items[0]!.target_date = '+002027-06-15T00:00:00.000000000Z'
      }
      saved.items[0]!.assignee = plan.editAssignee
      saved.items[0]!.notes = plan.editNotes
      saved.items[0]!.status = plan.editStatus
      savePlanFile(ws, saved)

      if (plan.editDate === 'clear-null') observe('reach', 'cleared-target-date-null')
      if (
        plan.editAction !== null &&
        plan.editDate === 'custom' &&
        plan.editAssignee !== null &&
        plan.editNotes !== null &&
        plan.editStatus !== 'pending'
      ) {
        observe('reach', 'custom-edits-preserved')
      }
      if (plan.regens >= 2) observe('reach', 'repeated-regenerate-idempotent')

      for (let r = 1; r <= plan.regens; r += 1) {
        const regenRes = runBoab(ws, ['plan', 'regenerate', planId])
        const after = loadPlanFile(ws, planId)
        const item = after.items[0]!
        observe('regen-step', {
          regen: r,
          exitCode: regenRes.code,
          planIdLabel: planNorm.label(after.id),
          itemIdLabel: itemNorm.label(item.id),
          target_action:
            item.target_action === defaultAction ? '__DEFAULT_ACTION__' : item.target_action,
          target_date: normalizeDatePrefix(item.target_date),
          assignee: item.assignee,
          notes: item.notes,
          status: item.status,
        } satisfies PlanRegenStepObs)
      }
    })
  },
  check: (_plan, observations, expected): Verdict => {
    const actualSteps = getAllObs<PlanRegenStepObs>(observations, 'regen-step')
    for (let i = 0; i < expected.steps.length; i += 1) {
      const exp = expected.steps[i]!
      const act = actualSteps[i]
      const v = differs(
        `regen-step-${exp.regen}`,
        'plan-regeneration-preserves-edits',
        act,
        exp,
        `regeneration #${exp.regen} must preserve plan id, item id, and all five user-editable fields`,
      )
      if (v) return v
    }
    return pass
  },
  calibrations: [
    {
      name: 'detects overwritten null target_date on regenerate',
      law: 'plan-regeneration-preserves-edits',
      history: { constructed: 'user clearing target_date to null is preserved on regenerate' },
      corrupt: (trace) =>
        trace.map((obs) =>
          obs.checkpoint === 'regen-step'
            ? {
                ...obs,
                value: {
                  ...(obs.value as PlanRegenStepObs),
                  target_date: '2030-03-01',
                },
              }
            : obs,
        ),
    },
  ],
})
