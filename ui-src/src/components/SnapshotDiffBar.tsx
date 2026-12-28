import { useRef, useState, type ChangeEvent, type DragEvent } from 'react'
import {
  CHECK_META,
  cleanRedactedTokensEn,
  I18N,
  localizeFindingForEn,
  type Lang,
  type Report,
} from '@/lib/diagnostics'
import { parseImportedReport, type DiffEntry, type DiffResult, type DiffVerdict } from '@/lib/diff'

export interface SnapshotDiffBarProps {
  currentReport: Report | null
  baselineReport: Report | null
  importedReport: Report | null
  importedName: string
  viewingImported: boolean
  diffResult: DiffResult | null
  lang: Lang
  onPinBaseline: () => void
  onClearBaseline: () => void
  onImportReport: (rep: Report, filename: string) => void
  onToggleViewImported: () => void
  onExitImport: () => void
  onJumpToSection: (checkID: string) => void
  onError: (msg: string) => void
}

function verdictLabel(v: DiffVerdict, lang: Lang): string {
  const t = I18N[lang]
  switch (v) {
    case 'improved':
      return t.diffVerdictImproved
    case 'regressed':
      return t.diffVerdictRegressed
    case 'mixed':
      return t.diffVerdictMixed
    default:
      return t.diffVerdictUnchanged
  }
}

function verdictClass(v: DiffVerdict): string {
  switch (v) {
    case 'improved':
      return 'border-[#0A6CFF]/35 bg-[#0A6CFF]/10 text-[#0A6CFF] dark:border-[#78B4FF]/35 dark:bg-[#78B4FF]/12 dark:text-[#78B4FF]'
    case 'regressed':
      return 'border-red-500/35 bg-red-500/10 text-red-700 dark:border-red-400/35 dark:bg-red-400/10 dark:text-red-300'
    case 'mixed':
      return 'border-amber-500/35 bg-amber-500/10 text-amber-800 dark:border-amber-400/35 dark:bg-amber-400/10 dark:text-amber-300'
    default:
      return 'border-black/12 bg-black/[0.04] text-neutral-600 dark:border-white/14 dark:bg-white/[0.05] dark:text-neutral-300'
  }
}

function entryTitle(entry: DiffEntry, lang: Lang): string {
  const raw = entry.after_title || entry.before_title || entry.finding_id
  if (lang !== 'en') return raw
  const sev = entry.after_severity || entry.before_severity || 'info'
  const loc = localizeFindingForEn({ id: entry.finding_id, severity: sev, title: raw })
  return loc.title || cleanRedactedTokensEn(raw)
}

export function SnapshotDiffBar({
  currentReport,
  baselineReport,
  importedReport,
  importedName,
  viewingImported,
  diffResult,
  lang,
  onPinBaseline,
  onClearBaseline,
  onImportReport,
  onToggleViewImported,
  onExitImport,
  onJumpToSection,
  onError,
}: SnapshotDiffBarProps) {
  const t = I18N[lang]
  const fileRef = useRef<HTMLInputElement>(null)
  const [dragOver, setDragOver] = useState(false)
  const [expanded, setExpanded] = useState(false)

  const readFile = async (file: File | null | undefined) => {
    if (!file) return
    try {
      const text = await file.text()
      const parsed = parseImportedReport(text)
      if (!parsed.report) {
        const msg =
          parsed.error === 'INVALID_SCHEMA'
            ? t.diffImportErrSchema
            : parsed.error === 'INVALID_SECTION'
              ? t.diffImportErrSection
              : t.diffImportErrJson
        onError(msg)
        return
      }
      onImportReport(parsed.report, file.name)
      setExpanded(true)
    } catch {
      onError(t.diffImportErrJson)
    }
  }

  const handleFileChange = (ev: ChangeEvent<HTMLInputElement>) => {
    readFile(ev.target.files?.[0])
    ev.target.value = ''
  }

  const handleDrop = (ev: DragEvent<HTMLDivElement>) => {
    ev.preventDefault()
    setDragOver(false)
    const file = ev.dataTransfer.files?.[0]
    readFile(file)
  }

  const allEntries: DiffEntry[] = diffResult
    ? [
        ...diffResult.regressed,
        ...diffResult.resolved,
        ...diffResult.improved_info,
        ...diffResult.metric_changed,
      ]
    : []

  const hasCompareTarget = Boolean(baselineReport || importedReport)

  const kindMeta = (kind: DiffEntry['kind']) => {
    switch (kind) {
      case 'resolved':
        return {
          label: t.diffBadgeResolved,
          cls: 'border-[#0A6CFF]/30 bg-[#0A6CFF]/[0.08] text-[#0A6CFF] dark:border-[#78B4FF]/35 dark:bg-[#78B4FF]/10 dark:text-[#78B4FF]',
        }
      case 'regressed':
        return {
          label: t.diffBadgeRegressed,
          cls: 'border-red-500/30 bg-red-500/[0.08] text-red-700 dark:border-red-400/35 dark:bg-red-400/10 dark:text-red-300',
        }
      case 'improved_info':
        return {
          label: t.diffBadgeImproved,
          cls: 'border-black/14 bg-black/[0.04] text-neutral-700 dark:border-white/16 dark:bg-white/[0.06] dark:text-neutral-200',
        }
      default:
        return {
          label: t.diffBadgeMetric,
          cls: 'border-amber-500/30 bg-amber-500/[0.08] text-amber-800 dark:border-amber-400/35 dark:bg-amber-400/10 dark:text-amber-300',
        }
    }
  }

  return (
    <div
      onDragOver={(e) => {
        e.preventDefault()
        setDragOver(true)
      }}
      onDragLeave={() => setDragOver(false)}
      onDrop={handleDrop}
      className={`mb-4 rounded-[20px] border bg-white/95 px-4 py-3 transition sm:px-5 dark:bg-[#0B0C0F]/95 ${
        dragOver
          ? 'border-[#0A6CFF] ring-2 ring-[#0A6CFF]/20'
          : 'border-black/10 dark:border-white/[0.09]'
      }`}
    >
      <input
        ref={fileRef}
        type="file"
        accept=".json,application/json"
        className="hidden"
        onChange={handleFileChange}
      />

      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!currentReport}
            onClick={onPinBaseline}
            className="h-8 cursor-pointer rounded-full border border-black/12 bg-black/[0.03] px-3 text-[12px] font-medium text-neutral-800 transition hover:border-black/25 disabled:cursor-not-allowed disabled:opacity-45 dark:border-white/14 dark:bg-white/[0.05] dark:text-neutral-200 dark:hover:border-white/28"
          >
            {t.diffPin}
          </button>

          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            className="h-8 cursor-pointer rounded-full border border-black/12 bg-black/[0.03] px-3 text-[12px] font-medium text-neutral-800 transition hover:border-black/25 dark:border-white/14 dark:bg-white/[0.05] dark:text-neutral-200 dark:hover:border-white/28"
          >
            {t.diffImport}
          </button>

          {!hasCompareTarget && (
            <span className="hidden text-[12px] text-neutral-400 md:inline dark:text-neutral-500">
              {t.diffDropHint}
            </span>
          )}

          {baselineReport && (
            <span className="font-mono-num inline-flex h-6 items-center rounded-full border border-black/10 px-2 text-[10.5px] text-neutral-600 dark:border-white/12 dark:text-neutral-300">
              {t.diffPinnedLabel}
            </span>
          )}

          {importedReport && (
            <span className="font-mono-num inline-flex h-6 max-w-[180px] items-center truncate rounded-full border border-black/10 px-2 text-[10.5px] text-neutral-600 dark:border-white/12 dark:text-neutral-300">
              {viewingImported ? t.diffViewingImport : t.diffImportedLabel}
              {importedName ? `: ${importedName}` : ''}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {diffResult && (
            <div className="flex flex-wrap items-center gap-2 text-[12px]">
              <span className={`font-mono-num rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${verdictClass(diffResult.verdict)}`}>
                {verdictLabel(diffResult.verdict, lang)}
              </span>
              <span className="font-mono-num text-[11.5px] text-neutral-600 dark:text-neutral-300">
                {`${t.diffDeltaLabel}: +${diffResult.summary.resolved + diffResult.summary.improved_info} ${t.diffResolved} · ${diffResult.summary.regressed} ${t.diffRegressed} · ${diffResult.summary.metric_changed} ${t.diffMetricChanged}`}
              </span>
              <button
                type="button"
                onClick={() => setExpanded((v) => !v)}
                className="h-7 cursor-pointer rounded-full border border-black/12 bg-transparent px-2.5 text-[11.5px] font-medium text-neutral-700 transition hover:border-black/25 dark:border-white/14 dark:text-neutral-300 dark:hover:border-white/28"
              >
                {expanded ? t.diffCollapse : t.diffExpand}
              </button>
            </div>
          )}

          {importedReport && (
            <>
              <button
                type="button"
                onClick={onToggleViewImported}
                className="h-7 cursor-pointer rounded-full border border-black/12 bg-transparent px-2.5 text-[11.5px] font-medium text-neutral-700 transition hover:border-black/25 dark:border-white/14 dark:text-neutral-300 dark:hover:border-white/28"
              >
                {viewingImported ? t.diffViewCurrent : t.diffViewImport}
              </button>
              <button
                type="button"
                onClick={onExitImport}
                className="h-7 cursor-pointer rounded-full border border-black/12 bg-transparent px-2.5 text-[11.5px] font-medium text-neutral-600 transition hover:border-black/25 dark:border-white/14 dark:text-neutral-400 dark:hover:border-white/28"
              >
                {t.diffExitImport}
              </button>
            </>
          )}

          {baselineReport && (
            <button
              type="button"
              onClick={onClearBaseline}
              className="h-7 cursor-pointer rounded-full border border-black/12 bg-transparent px-2.5 text-[11.5px] font-medium text-neutral-600 transition hover:border-black/25 dark:border-white/14 dark:text-neutral-400 dark:hover:border-white/28"
            >
              {t.diffUnpin}
            </button>
          )}
        </div>
      </div>

      {diffResult && expanded && (
        <div className="mt-3 border-t border-black/[0.07] pt-3 dark:border-white/[0.07]">
          {allEntries.length === 0 ? (
            <div className="py-3 text-center text-[12.5px] text-neutral-500 dark:text-neutral-400">
              {t.diffEmptyList}
            </div>
          ) : (
            <div className="divide-y divide-black/[0.06] dark:divide-white/[0.06]">
              {allEntries.map((entry, idx) => {
                const km = kindMeta(entry.kind)
                const tag = (CHECK_META[entry.check_id] || { tag: entry.check_id }).tag
                return (
                  <button
                    key={`${entry.check_id}-${entry.finding_id}-${entry.discriminator}-${idx}`}
                    type="button"
                    onClick={() => onJumpToSection(entry.check_id)}
                    className="flex w-full cursor-pointer flex-wrap items-center justify-between gap-2 border-0 bg-transparent px-1 py-2 text-left transition hover:bg-black/[0.025] dark:hover:bg-white/[0.03]"
                  >
                    <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                      <span className={`font-mono-num shrink-0 rounded-full border px-2 py-0.5 text-[10.5px] font-medium ${km.cls}`}>
                        {km.label}
                      </span>
                      <span className="font-mono-num shrink-0 text-[11px] font-medium text-neutral-500 dark:text-neutral-400">
                        {tag}
                      </span>
                      <span className="min-w-0 break-words text-[12.5px] text-neutral-900 dark:text-neutral-100">
                        {entryTitle(entry, lang)}
                      </span>
                    </div>

                    {entry.metrics && entry.metrics.length > 0 && (
                      <span className="font-mono-num text-[11px] text-neutral-500 dark:text-neutral-400">
                        {entry.metrics.map((m) => `${m.key}: ${m.before} → ${m.after}`).join(' · ')}
                      </span>
                    )}
                  </button>
                )
              })}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
