import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { isAxiosError } from 'axios'

import {
  NotebookPen,
  RefreshCw,
  X,
  Save,
  Clock,
  User,
  Link2,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react'

import api from '../services/api'

import './IncidentInvestigationNotesPanel.css'


const categories = [
  { value: 'observation', label: 'Observation' },
  { value: 'evidence', label: 'Evidence' },
  { value: 'analysis', label: 'Analysis' },
  { value: 'decision', label: 'Decision' },
  { value: 'follow_up', label: 'Follow Up' },
] as const


type NoteCategory = typeof categories[number]['value']


interface InvestigationNote {
  id: number
  incident_id: number
  category: NoteCategory
  content: string
  actor: string
  related_event_id: number | null
  created_at: string
}


interface NotesPage {
  incident_id: number
  category: NoteCategory | null
  total: number
  offset: number
  limit: number
  items: InvestigationNote[]
}


interface SecurityEvent {
  id: number
  title: string
  severity: string
  source: string
}


interface Props {
  incidentId: number
  refreshKey: number
  onClose: () => void
  onSaved?: () => void
}


interface HistoryState {
  key: string
  page: NotesPage | null
  error: string
}


interface EvidenceState {
  key: string
  items: SecurityEvent[]
  error: string
}


const PAGE_SIZE = 10


function categoryLabel(value: NoteCategory) {
  return (
    categories.find(item => item.value === value)?.label
    ?? value
  )
}


function formatUtc(value: string) {
  const date = new Date(value)

  if (Number.isNaN(date.getTime())) {
    return 'Unknown time'
  }

  return date.toLocaleString('en-GB', {
    timeZone: 'UTC',
    dateStyle: 'medium',
    timeStyle: 'medium',
  }) + ' UTC'
}


function requestError(failure: unknown): string {
  if (isAxiosError(failure)) {

    const detail: unknown =
      failure.response?.data?.detail

    if (typeof detail === 'string') {
      return detail
    }

    if (
      detail &&
      typeof detail === 'object' &&
      'message' in detail &&
      typeof detail.message === 'string'
    ) {
      return detail.message
    }

    return failure.message
  }

  return failure instanceof Error
    ? failure.message
    : 'Request failed'
}


export default function IncidentInvestigationNotesPanel({
  incidentId,
  refreshKey,
  onClose,
  onSaved,
}: Props) {

  const [category, setCategory] =
    useState<NoteCategory>('observation')

  const [content, setContent] = useState('')

  const [relatedEventId, setRelatedEventId] =
    useState('')

  const [filter, setFilter] =
    useState<NoteCategory | ''>('')

  const [offset, setOffset] = useState(0)

  const [revision, setRevision] = useState(0)

  const [saving, setSaving] = useState(false)

  const [notice, setNotice] = useState('')

  const [saveError, setSaveError] = useState('')

  const [history, setHistory] =
    useState<HistoryState | null>(null)

  const [evidence, setEvidence] =
    useState<EvidenceState | null>(null)


  const historyKey = JSON.stringify([
    incidentId,
    refreshKey,
    revision,
    filter,
    offset,
  ])

  const evidenceKey = JSON.stringify([
    incidentId,
    refreshKey,
    revision,
  ])


  const loadingHistory =
    history?.key !== historyKey

  const loadingEvidence =
    evidence?.key !== evidenceKey

  const page = loadingHistory
    ? null
    : history?.page ?? null

  const evidenceItems = loadingEvidence
    ? []
    : evidence?.items ?? []


  // Load investigation notes
  useEffect(() => {

    const controller = new AbortController()

    void api.get<NotesPage>(
      `/incidents/${incidentId}/notes`,
      {
        params: {
          category: filter || undefined,
          offset,
          limit: PAGE_SIZE,
        },
        signal: controller.signal,
      },
    ).then(response => {

      if (controller.signal.aborted) return

      setHistory({
        key: historyKey,
        page: response.data,
        error: '',
      })

    }).catch((failure: unknown) => {

      if (controller.signal.aborted) return

      setHistory({
        key: historyKey,
        page: null,
        error: requestError(failure),
      })
    })

    return () => controller.abort()

  }, [
    incidentId,
    filter,
    offset,
    historyKey,
  ])


  // Load only security events linked to this incident
  useEffect(() => {

    const controller = new AbortController()

    void api.get<SecurityEvent[]>(
      `/incidents/${incidentId}/events`,
      {
        signal: controller.signal,
      },
    ).then(response => {

      if (controller.signal.aborted) return

      setEvidence({
        key: evidenceKey,
        items: response.data,
        error: '',
      })

    }).catch((failure: unknown) => {

      if (controller.signal.aborted) return

      setEvidence({
        key: evidenceKey,
        items: [],
        error: requestError(failure),
      })
    })

    return () => controller.abort()

  }, [
    incidentId,
    evidenceKey,
  ])


  function refresh() {
    setRevision(value => value + 1)
  }


  async function saveNote(
    event: FormEvent<HTMLFormElement>,
  ) {

    event.preventDefault()

    const normalizedContent = content.trim()

    if (
      saving ||
      !normalizedContent ||
      normalizedContent.length > 4000
    ) {
      return
    }

    if (
      relatedEventId &&
      (
        loadingEvidence ||
        !evidenceItems.some(
          item => item.id === Number(relatedEventId)
        )
      )
    ) {
      setSaveError(
        'The selected event is unavailable or no longer linked.'
      )
      return
    }

    setSaving(true)
    setNotice('')
    setSaveError('')

    try {

      const response = await api.post<InvestigationNote>(
        `/incidents/${incidentId}/notes`,
        {
          category,
          content: normalizedContent,
          related_event_id: relatedEventId
            ? Number(relatedEventId)
            : null,
        },
      )

      setNotice(
        `Investigation note #${response.data.id} saved.`
      )

      setContent('')
      setRelatedEventId('')
      setCategory('observation')

      setFilter('')
      setOffset(0)

      setRevision(value => value + 1)

      onSaved?.()

    } catch (failure) {

      setSaveError(requestError(failure))

    } finally {

      setSaving(false)
    }
  }


  return (
    <section className="panel inp-panel">

      <div className="inp-header">

        <div className="inp-heading">

          <NotebookPen size={25} />

          <div>
            <h3>Investigation Notes</h3>
            <p>
              Incident #{incidentId} · Analyst investigation
            </p>
          </div>

        </div>

        <div className="inp-actions">

          <button
            type="button"
            onClick={refresh}
            disabled={saving}
          >
            <RefreshCw size={15} />
            Refresh
          </button>

          <button
            type="button"
            onClick={onClose}
            disabled={saving}
          >
            <X size={16} />
            Close
          </button>

        </div>

      </div>


      <div className="inp-info">
        Notes are append-only investigation records.
        Saving notes does not change incident status,
        risk score, or firewall rules.
      </div>


      {notice && (
        <div
          className="inp-notice inp-success"
          role="status"
        >
          {notice}
        </div>
      )}


      {saveError && (
        <div
          className="inp-notice inp-error"
          role="alert"
        >
          {saveError}
          {' '}
          Check the investigation history before retrying.
        </div>
      )}


      <div className="inp-form-section">

        <h4>Add Investigation Note</h4>

        <form onSubmit={event => void saveNote(event)}>

          <div className="inp-form-grid">

            <label>
              Category

              <select
                value={category}
                disabled={saving}
                onChange={event =>
                  setCategory(
                    event.target.value as NoteCategory
                  )
                }
              >

                {categories.map(item => (
                  <option
                    key={item.value}
                    value={item.value}
                  >
                    {item.label}
                  </option>
                ))}

              </select>

            </label>


            <label>
              Related Security Event

              <select
                value={relatedEventId}
                disabled={saving || loadingEvidence}
                onChange={event =>
                  setRelatedEventId(event.target.value)
                }
              >

                <option value="">
                  {loadingEvidence
                    ? 'Loading linked events...'
                    : 'No related event'}
                </option>

                {evidenceItems.map(item => (

                  <option
                    key={item.id}
                    value={item.id}
                  >
                    #{item.id} {item.title} ({item.severity})
                  </option>

                ))}

              </select>

            </label>

          </div>


          {!loadingEvidence && evidence?.error && (

            <div className="inp-notice inp-error" role="alert">
              Unable to load linked security events:
              {' '}
              {evidence.error}

              <button
                type="button"
                disabled={saving}
                onClick={() => setRelatedEventId('')}
              >
                Clear event selection
              </button>
            </div>

          )}


          <label className="inp-content-label">

            Investigation Note

            <textarea
              value={content}
              maxLength={4000}
              rows={5}
              required
              disabled={saving}
              placeholder="Write your investigation findings..."
              onChange={event =>
                setContent(event.target.value)
              }
            />

          </label>


          <div className="inp-form-footer">

            <span className="inp-muted">
              {content.length} / 4000 characters
            </span>

            <button
              type="submit"
              className="inp-primary"
              disabled={
                saving ||
                !content.trim() ||
                (
                  !!relatedEventId &&
                  (
                    loadingEvidence ||
                    !evidenceItems.some(
                      item => item.id === Number(relatedEventId)
                    )
                  )
                )
              }
            >
              <Save size={16} />

              {saving ? 'Saving...' : 'Save Note'}

            </button>

          </div>

        </form>

      </div>


      <div className="inp-history">

        <div className="inp-history-header">

          <div>
            <h4>Investigation History</h4>

            <p className="inp-muted">
              {!page
                ? 'Saved analyst notes'
                : `${page.total} matching records`}
            </p>
          </div>

          <select
            aria-label="Filter investigation notes"
            value={filter}
            onChange={event => {

              setFilter(
                event.target.value as NoteCategory | ''
              )

              setOffset(0)
            }}
          >

            <option value="">
              All categories
            </option>

            {categories.map(item => (
              <option
                key={item.value}
                value={item.value}
              >
                {item.label}
              </option>
            ))}

          </select>

        </div>


        {loadingHistory && (

          <div
            className="inp-empty"
            role="status"
          >
            Loading investigation notes...
          </div>

        )}


        {!loadingHistory && history?.error && (

          <div
            className="inp-notice inp-error"
            role="alert"
          >
            {history.error}
          </div>

        )}


        {page && page.items.length === 0 && (

          <div className="inp-empty">

            <NotebookPen size={28} />

            <p>
              No investigation notes match this view.
            </p>

          </div>

        )}


        {page && (

          <div className="inp-note-list">

            {page.items.map(note => (

              <article
                className="inp-note"
                key={note.id}
              >

                <div className="inp-note-heading">

                  <span className={
                    'inp-category inp-category-' +
                    note.category
                  }>
                    {categoryLabel(note.category)}
                  </span>

                  <span className="inp-note-date">

                    <Clock size={14} />

                    {formatUtc(note.created_at)}

                  </span>

                </div>


                <p className="inp-note-content">
                  {note.content}
                </p>


                <div className="inp-note-footer">

                  <span>
                    <User size={14} />
                    {note.actor === 'local'
                      ? 'Local analyst'
                      : note.actor}
                  </span>

                  {note.related_event_id !== null && (

                    <span>
                      <Link2 size={14} />
                      Security Event #{note.related_event_id}
                    </span>

                  )}

                  <span>
                    Note #{note.id}
                  </span>

                </div>

              </article>

            ))}

          </div>

        )}


        {page && (

          <div className="inp-pagination">

            <span className="inp-muted">
              {page.total === 0
                ? '0 records'
                : page.items.length
                  ? `${page.offset + 1}–${
                      page.offset + page.items.length
                    } of ${page.total}`
                  : `0 records on this page`}
            </span>

            <div className="inp-actions">

              <button
                type="button"
                disabled={offset === 0 || loadingHistory}
                onClick={() =>
                  setOffset(value =>
                    Math.max(0, value - PAGE_SIZE)
                  )
                }
              >
                <ChevronLeft size={15} />
                Previous
              </button>

              <button
                type="button"
                disabled={
                  loadingHistory ||
                  offset + PAGE_SIZE >= page.total
                }
                onClick={() =>
                  setOffset(value => value + PAGE_SIZE)
                }
              >
                Next
                <ChevronRight size={15} />
              </button>

            </div>

          </div>

        )}

      </div>


      <p className="inp-disclaimer">
        Investigation notes are analyst records, not
        independent confirmation of a security incident.
        Firewall response remains in dry-run mode.
      </p>

    </section>
  )
}