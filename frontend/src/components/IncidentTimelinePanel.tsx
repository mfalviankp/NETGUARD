import { useEffect, useState } from 'react'
import { isAxiosError } from 'axios'

import {
  Clock,
  RefreshCw,
  X,
  ShieldAlert,
  Waypoints,
  ClipboardList,
  FolderPlus,
  Activity,
  Lock,
  NotebookPen,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react'

import api from '../services/api'

import './IncidentTimelinePanel.css'


// ==========================================
// Timeline types
// ==========================================

type TimelineKind =
  | 'security_event'
  | 'correlation_snapshot'
  | 'incident_recommendation'
  | 'incident_created'
  | 'status_transition'
  | 'response_action'
  | 'investigation_note'


type TimelineOrder = 'asc' | 'desc'


interface TimelineEntry {
  entry_id: string
  kind: TimelineKind
  occurred_at: string
  recorded_at: string
  title: string
  description: string | null
  source: string
  details: Record<string, unknown>
}


interface TimelinePage {
  incident_id: number
  order: TimelineOrder
  kind: TimelineKind | null
  total: number
  offset: number
  limit: number
  items: TimelineEntry[]
}


interface Props {
  incidentId: number
  refreshKey: number
  onClose: () => void
}


interface LoadResult {
  key: string
  data?: TimelinePage
  error?: string
}


const PAGE_SIZE = 20


// ==========================================
// Timeline entry configuration
// ==========================================

const kindConfig = {

  security_event: {
    label: 'Security Event',
    icon: ShieldAlert,
  },

  correlation_snapshot: {
    label: 'Correlation Snapshot',
    icon: Waypoints,
  },

  incident_recommendation: {
    label: 'Incident Recommendation',
    icon: ClipboardList,
  },

  incident_created: {
    label: 'Incident Created',
    icon: FolderPlus,
  },

  status_transition: {
    label: 'Status Transition',
    icon: Activity,
  },

  response_action: {
    label: 'Response Action',
    icon: Lock,
  },

  investigation_note: {
    label: 'Investigation Note',
    icon: NotebookPen,
  },

}


// ==========================================
// Investigation note categories
// ==========================================

const noteCategoryLabels: Record<string, string> = {

  observation: 'Observation',

  evidence: 'Evidence',

  analysis: 'Analysis',

  decision: 'Decision',

  follow_up: 'Follow Up',

}


function formatNoteCategory(
  value: unknown,
): string {

  if (typeof value !== 'string') {

    return 'Unknown category'
  }

  return noteCategoryLabels[value] ?? value
}


// ==========================================
// Timeline detail fields
// ==========================================

const detailFields: Record<
  TimelineKind,
  [string, string][]
> = {

  security_event: [

    ['event_id', 'Event ID'],
    ['event_type', 'Event Type'],
    ['severity', 'Severity'],
    ['source_ip', 'Source IP'],
    ['destination_ip', 'Destination IP'],
    ['source_port', 'Source Port'],
    ['destination_port', 'Destination Port'],
    ['protocol', 'Protocol'],
    ['signature_id', 'Signature ID'],
    ['risk_score', 'Risk Score'],

  ],

  correlation_snapshot: [

    ['snapshot_id', 'Snapshot ID'],
    ['source_ip', 'Source IP'],
    ['event_count', 'Related Events'],
    ['risk_score', 'Risk Score'],
    ['risk_level', 'Risk Level'],
    ['assessment_scope', 'Assessment Scope'],
    ['is_test_data', 'Test Data'],

  ],

  incident_recommendation: [

    ['recommendation_id', 'Recommendation ID'],
    ['recommendation_type', 'Recommendation Type'],
    ['risk_score', 'Risk Score'],
    ['risk_level', 'Risk Level'],
    ['is_test_data', 'Test Data'],

  ],

  incident_created: [

    ['incident_id', 'Incident ID'],
    ['origin', 'Incident Origin'],
    ['is_test_data', 'Test Data'],
    ['correlation_snapshot_id', 'Correlation Snapshot'],

  ],

  status_transition: [

    ['from_status', 'Previous Status'],
    ['to_status', 'New Status'],
    ['transition_type', 'Transition Type'],
    ['actor', 'Actor'],

  ],

  response_action: [

    ['response_action_id', 'Action ID'],
    ['action', 'Action'],
    ['target_ip', 'Target IP'],
    ['mode', 'Response Mode'],
    ['status', 'Action Status'],
    ['executed_on_firewall', 'Executed on Firewall'],

  ],

  investigation_note: [

    ['note_id', 'Note ID'],
    ['incident_id', 'Incident ID'],
    ['actor', 'Analyst'],
    ['related_event_id', 'Related Security Event'],

  ],

}


// ==========================================
// UTC date formatter
// ==========================================

function formatDate(value: string): string {

  const date = new Date(value)

  if (Number.isNaN(date.getTime())) {

    return 'Unavailable'
  }

  return (

    date.toLocaleString('en-GB', {

      timeZone: 'UTC',

      hour12: false,

    }) + ' UTC'

  )
}


// ==========================================
// Detail value formatter
// ==========================================

function formatValue(value: unknown): string {

  if (value === null || value === undefined) {

    return '—'
  }

  if (typeof value === 'boolean') {

    return value ? 'Yes' : 'No'
  }

  if (
    typeof value === 'string' ||
    typeof value === 'number'
  ) {

    return String(value)
  }

  return '—'
}


// ==========================================
// Error handling
// ==========================================

function getError(failure: unknown): string {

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

    : 'Unable to load incident timeline.'
}


// ==========================================
// Timeline component
// ==========================================

export default function IncidentTimelinePanel({

  incidentId,

  refreshKey,

  onClose,

}: Props) {


  const [kind, setKind] =
    useState<TimelineKind | ''>('')

  const [order, setOrder] =
    useState<TimelineOrder>('asc')

  const [offset, setOffset] = useState(0)

  const [revision, setRevision] = useState(0)

  const [result, setResult] =
    useState<LoadResult | null>(null)


  const requestKey = JSON.stringify([

    incidentId,

    kind,

    order,

    offset,

    revision,

    refreshKey,

  ])


  const current =
    result?.key === requestKey ? result : null

  const data = current?.data

  const error = current?.error

  const loading = current === null


  // ==========================================
  // Fetch incident timeline
  // ==========================================

  useEffect(() => {

    const controller = new AbortController()

    void api

      .get<TimelinePage>(

        `/incidents/${incidentId}/timeline`,

        {

          params: {
            order,
            kind: kind || undefined,
            offset,
            limit: PAGE_SIZE,
          },

          signal: controller.signal,

        },
      )

      .then(response => {

        if (controller.signal.aborted) return

        setResult({

          key: requestKey,

          data: response.data,

        })
      })

      .catch((failure: unknown) => {

        if (controller.signal.aborted) return

        setResult({

          key: requestKey,

          error: getError(failure),

        })
      })

    return () => controller.abort()

  }, [
    incidentId,
    kind,
    order,
    offset,
    requestKey,
  ])


  // ==========================================
  // Frontend rendering
  // ==========================================

  return (

    <section className="panel itp-panel">


      {/* Timeline header */}

      <div className="itp-header">

        <div className="itp-heading">

          <Clock size={24} />

          <div>

            <h3>Investigation Timeline</h3>

            <p>
              Incident #{incidentId} · Recorded
              investigation history
            </p>

          </div>

        </div>


        <div className="itp-actions">

          <button
            type="button"
            onClick={() =>
              setRevision(value => value + 1)
            }
            disabled={loading}
          >
            <RefreshCw size={16} />

            Refresh
          </button>


          <button
            type="button"
            onClick={onClose}
            aria-label="Close timeline"
          >
            <X size={18} />
          </button>

        </div>

      </div>


      {/* Timeline filters */}

      <div className="itp-toolbar">

        <label>

          Event Type

          <select
            value={kind}
            onChange={event => {

              setKind(
                event.target.value as TimelineKind | '',
              )

              setOffset(0)

            }}
          >

            <option value="">
              All event types
            </option>

            {Object.entries(kindConfig).map(

              ([value, config]) => (

                <option
                  key={value}
                  value={value}
                >
                  {config.label}
                </option>

              ),

            )}

          </select>

        </label>


        <label>

          Sort Order

          <select
            value={order}
            onChange={event => {

              setOrder(
                event.target.value as TimelineOrder
              )

              setOffset(0)

            }}
          >

            <option value="asc">
              Oldest first
            </option>

            <option value="desc">
              Newest first
            </option>

          </select>

        </label>


        <div className="itp-count">

          {data ? `${data.total} records` : '—'}

        </div>

      </div>


      {/* Loading state */}

      {loading && (

        <div
          className="itp-message"
          role="status"
        >
          Loading investigation timeline...
        </div>

      )}


      {/* Error state */}

      {error && (

        <div
          className="itp-message itp-error"
          role="alert"
        >
          {error}
        </div>

      )}


      {/* Empty state */}

      {data && data.items.length === 0 && (

        <div className="itp-message">
          No timeline entries match this selection.
        </div>

      )}


      {/* Timeline entries */}

      {data && data.items.length > 0 && (

        <div className="itp-timeline">

          {data.items.map(entry => {

            const config = kindConfig[entry.kind]

            const Icon = config.icon

            const isInvestigationNote =
              entry.kind === 'investigation_note'

            return (

              <article
                key={entry.entry_id}
                className={`itp-entry itp-${entry.kind}`}
              >


                {/* Timeline icon */}

                <div className="itp-marker">

                  <Icon size={19} />

                </div>


                {/* Timeline content */}

                <div className="itp-content">


                  {/* Entry timestamp and badges */}

                  <div className="itp-entry-top">

                    <time dateTime={entry.occurred_at}>
                      {formatDate(entry.occurred_at)}
                    </time>

                    <div className="itp-entry-badges">

                      <span className="itp-badge">
                        {config.label}
                      </span>

                      {isInvestigationNote && (

                        <span className="itp-note-category">

                          {formatNoteCategory(
                            entry.details.category
                          )}

                        </span>

                      )}

                    </div>

                  </div>


                  {/* Entry title */}

                  <h4>{entry.title}</h4>


                  {/* Entry source */}

                  <div className="itp-source">

                    Source: {entry.source}

                  </div>


                  {/* Entry description */}

                  {entry.description && (

                    <p
                      className={
                        isInvestigationNote
                          ? 'itp-note-description'
                          : undefined
                      }
                    >
                      {entry.description}
                    </p>

                  )}


                  {/* Lab or synthetic data indicator */}

                  {entry.details.is_test_data === true && (

                    <span className="itp-lab">

                      Lab / Synthetic Data

                    </span>

                  )}


                  {/* Response simulation notice */}

                  {entry.kind === 'response_action' && (

                    <div className="itp-dry-run">

                      Recorded simulation only.
                      No firewall execution.

                    </div>

                  )}


                  {/* Timeline metadata */}

                  <div className="itp-details">

                    {detailFields[entry.kind].map(

                      ([key, label]) => (

                        <div
                          className="itp-detail"
                          key={key}
                        >

                          <span>{label}</span>

                          <strong>

                            {formatValue(
                              entry.details[key]
                            )}

                          </strong>

                        </div>

                      ),

                    )}

                  </div>


                  {/* Recorded timestamp */}

                  <div className="itp-recorded">

                    Recorded: {formatDate(entry.recorded_at)}

                  </div>

                </div>

              </article>

            )

          })}

        </div>

      )}


      {/* Timeline pagination */}

      {data && (

        <div className="itp-pagination">

          <span>

            {data.items.length > 0

              ? `${offset + 1}–${
                  offset + data.items.length
                }`

              : '0'}

            {' '}

            of {data.total} entries

          </span>


          <div className="itp-actions">

            <button
              type="button"
              disabled={offset === 0 || loading}
              onClick={() =>

                setOffset(value =>

                  Math.max(0, value - PAGE_SIZE),

                )

              }
            >

              <ChevronLeft size={16} />

              Previous

            </button>


            <button
              type="button"
              disabled={
                loading ||
                offset + PAGE_SIZE >= data.total
              }
              onClick={() =>

                setOffset(value =>
                  value + PAGE_SIZE
                )

              }
            >

              Next

              <ChevronRight size={16} />

            </button>

          </div>

        </div>

      )}


      {/* Investigation disclaimer */}

      <p className="itp-disclaimer">

        Correlated records and analyst notes do not
        establish a confirmed attack.
        Firewall response remains in dry-run mode.

      </p>


    </section>

  )
}