import { findEvidence, type Finding, type Report, type Severity } from '@/lib/diagnostics'

export type DiffVerdict = 'improved' | 'regressed' | 'mixed' | 'unchanged'
export type DiffEntryKind = 'resolved' | 'regressed' | 'improved_info' | 'metric_changed'

export interface MetricDelta {
  key: string
  before: string
  after: string
}

export interface DiffEntry {
  kind: DiffEntryKind
  check_id: string
  section_title: string
  finding_id: string
  discriminator: string
  has_before: boolean
  has_after: boolean
  before_severity?: Severity
  after_severity?: Severity
  before_title?: string
  after_title?: string
  metrics?: MetricDelta[]
}

export interface DiffSummary {
  resolved: number
  regressed: number
  improved_info: number
  metric_changed: number
  unchanged: number
  before_ok: number
  before_warn: number
  before_fail: number
  after_ok: number
  after_warn: number
  after_fail: number
}

export interface DiffResult {
  verdict: DiffVerdict
  summary: DiffSummary
  resolved: DiffEntry[]
  regressed: DiffEntry[]
  improved_info: DiffEntry[]
  metric_changed: DiffEntry[]
  by_finding_key: Record<string, DiffEntryKind>
}

const DISC_KEYS = ['peer', 'port', 'mesh', 'subnet', 'target', 'mesh_iface'] as const
const METRIC_KEYS = [
  'rtt_ms',
  'path_mtu',
  'loss_pct',
  'jitter_ms',
  'recommended_mbps',
  'direct_addr',
  'sunshine_packet_size',
] as const

interface IndexedFinding {
  checkID: string
  sectionTitle: string
  finding: Finding
  discriminator: string
  compositeKey: string
}

function findingDiscriminator(f: Finding): string {
  for (const k of DISC_KEYS) {
    const v = findEvidence(f, k)
    if (v) return `${k}=${v}`
  }
  return ''
}

function indexReport(rep: Report): Map<string, IndexedFinding> {
  const out = new Map<string, IndexedFinding>()
  const counts = new Map<string, number>()
  for (const sec of rep.sections || []) {
    for (const f of sec.findings || []) {
      const baseDisc = findingDiscriminator(f)
      const baseKey = `${sec.check_id}|${f.id}|${baseDisc}`
      const n = (counts.get(baseKey) || 0) + 1
      counts.set(baseKey, n)
      const disc = n > 1 ? (baseDisc ? `${baseDisc}#${n}` : `#${n}`) : baseDisc
      const key = `${sec.check_id}|${f.id}|${disc}`
      out.set(key, {
        checkID: sec.check_id,
        sectionTitle: sec.title,
        finding: f,
        discriminator: disc,
        compositeKey: key,
      })
    }
  }
  return out
}

function countSev(rep: Report) {
  let ok = 0
  let warn = 0
  let fail = 0
  for (const sec of rep.sections || []) {
    for (const f of sec.findings || []) {
      if (f.severity === 'ok') ok++
      else if (f.severity === 'warn') warn++
      else if (f.severity === 'fail') fail++
    }
  }
  return { ok, warn, fail }
}

function computeMetricDeltas(a: Finding, b: Finding): MetricDelta[] {
  const deltas: MetricDelta[] = []
  for (const k of METRIC_KEYS) {
    const av = findEvidence(a, k)
    const bv = findEvidence(b, k)
    if (av !== bv && (av !== '' || bv !== '')) {
      deltas.push({ key: k, before: av || '—', after: bv || '—' })
    }
  }
  return deltas
}

function isWarnOrFail(s: Severity): boolean {
  return s === 'warn' || s === 'fail'
}

export function compareReports(before: Report, after: Report): DiffResult {
  const bMap = indexReport(before)
  const aMap = indexReport(after)
  const allKeys = new Set<string>([...bMap.keys(), ...aMap.keys()])
  const sortedKeys = Array.from(allKeys).sort()

  const resolved: DiffEntry[] = []
  const regressed: DiffEntry[] = []
  const improved_info: DiffEntry[] = []
  const metric_changed: DiffEntry[] = []
  const by_finding_key: Record<string, DiffEntryKind> = {}
  let unchanged = 0

  for (const key of sortedKeys) {
    const b = bMap.get(key)
    const a = aMap.get(key)
    if (b && a) {
      const bs = b.finding.severity
      const as = a.finding.severity
      if (bs !== as) {
        if ((isWarnOrFail(bs) && (as === 'ok' || as === 'info')) || (bs === 'fail' && as === 'warn')) {
          resolved.push({
            kind: 'resolved',
            check_id: a.checkID,
            section_title: a.sectionTitle,
            finding_id: a.finding.id,
            discriminator: a.discriminator,
            has_before: true,
            has_after: true,
            before_severity: bs,
            after_severity: as,
            before_title: b.finding.title,
            after_title: a.finding.title,
          })
          by_finding_key[`${a.checkID}|${a.finding.id}`] = 'resolved'
        } else if ((!isWarnOrFail(bs) && isWarnOrFail(as)) || (bs === 'warn' && as === 'fail')) {
          regressed.push({
            kind: 'regressed',
            check_id: a.checkID,
            section_title: a.sectionTitle,
            finding_id: a.finding.id,
            discriminator: a.discriminator,
            has_before: true,
            has_after: true,
            before_severity: bs,
            after_severity: as,
            before_title: b.finding.title,
            after_title: a.finding.title,
          })
          by_finding_key[`${a.checkID}|${a.finding.id}`] = 'regressed'
        } else if ((bs === 'info' || bs === 'skip') && as === 'ok') {
          improved_info.push({
            kind: 'improved_info',
            check_id: a.checkID,
            section_title: a.sectionTitle,
            finding_id: a.finding.id,
            discriminator: a.discriminator,
            has_before: true,
            has_after: true,
            before_severity: bs,
            after_severity: as,
            before_title: b.finding.title,
            after_title: a.finding.title,
          })
          by_finding_key[`${a.checkID}|${a.finding.id}`] = 'improved_info'
        } else {
          unchanged++
        }
      } else {
        const metrics = computeMetricDeltas(b.finding, a.finding)
        if (metrics.length > 0) {
          metric_changed.push({
            kind: 'metric_changed',
            check_id: a.checkID,
            section_title: a.sectionTitle,
            finding_id: a.finding.id,
            discriminator: a.discriminator,
            has_before: true,
            has_after: true,
            before_severity: bs,
            after_severity: as,
            before_title: b.finding.title,
            after_title: a.finding.title,
            metrics,
          })
          by_finding_key[`${a.checkID}|${a.finding.id}`] = 'metric_changed'
        } else {
          unchanged++
        }
      }
    } else if (b && !a) {
      if (isWarnOrFail(b.finding.severity)) {
        resolved.push({
          kind: 'resolved',
          check_id: b.checkID,
          section_title: b.sectionTitle,
          finding_id: b.finding.id,
          discriminator: b.discriminator,
          has_before: true,
          has_after: false,
          before_severity: b.finding.severity,
          before_title: b.finding.title,
        })
      } else {
        unchanged++
      }
    } else if (!b && a) {
      if (isWarnOrFail(a.finding.severity)) {
        regressed.push({
          kind: 'regressed',
          check_id: a.checkID,
          section_title: a.sectionTitle,
          finding_id: a.finding.id,
          discriminator: a.discriminator,
          has_before: false,
          has_after: true,
          after_severity: a.finding.severity,
          after_title: a.finding.title,
        })
        by_finding_key[`${a.checkID}|${a.finding.id}`] = 'regressed'
      } else if (a.finding.severity === 'ok') {
        improved_info.push({
          kind: 'improved_info',
          check_id: a.checkID,
          section_title: a.sectionTitle,
          finding_id: a.finding.id,
          discriminator: a.discriminator,
          has_before: false,
          has_after: true,
          after_severity: a.finding.severity,
          after_title: a.finding.title,
        })
        by_finding_key[`${a.checkID}|${a.finding.id}`] = 'improved_info'
      } else {
        unchanged++
      }
    }
  }

  const bSum = countSev(before)
  const aSum = countSev(after)
  let verdict: DiffVerdict = 'unchanged'
  if (regressed.length > 0 && resolved.length + improved_info.length > 0) verdict = 'mixed'
  else if (regressed.length > 0) verdict = 'regressed'
  else if (resolved.length + improved_info.length > 0) verdict = 'improved'

  return {
    verdict,
    summary: {
      resolved: resolved.length,
      regressed: regressed.length,
      improved_info: improved_info.length,
      metric_changed: metric_changed.length,
      unchanged,
      before_ok: bSum.ok,
      before_warn: bSum.warn,
      before_fail: bSum.fail,
      after_ok: aSum.ok,
      after_warn: aSum.warn,
      after_fail: aSum.fail,
    },
    resolved,
    regressed,
    improved_info,
    metric_changed,
    by_finding_key,
  }
}

export function parseImportedReport(rawText: string): { report: Report | null; error?: string } {
  try {
    const parsed = JSON.parse(rawText)
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.sections)) {
      return { report: null, error: 'INVALID_SCHEMA' }
    }
    for (const sec of parsed.sections) {
      if (!sec || typeof sec.check_id !== 'string' || !Array.isArray(sec.findings)) {
        return { report: null, error: 'INVALID_SECTION' }
      }
    }
    return { report: parsed as Report }
  } catch {
    return { report: null, error: 'INVALID_JSON' }
  }
}
