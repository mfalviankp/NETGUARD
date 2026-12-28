import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'

import {
  RefreshCw,
  Clock,
  Save,
  X,
} from 'lucide-react'

import { isAxiosError } from 'axios'

import api from '../services/api'

import './IncidentLifecyclePanel.css'

type IncidentStatus =
  | 'open'
  | 'investigating'
  | 'resolved'
  | 'false_positive'

interface TransitionOption {
  target_status: IncidentStatus
  reason_required: boolean
}

interface Lifecycle {
  incident_id: number
  status: IncidentStatus
  allowed_transitions: TransitionOption[]
  updated_at: string
  resolved_at: string | null
}

interface HistoryItem {
  id: number
  incident_id: number
  from_status: IncidentStatus
  to_status: IncidentStatus
  transition_type: string
  reason: string | null
  actor: string
  created_at: string
}

interface HistoryPage {
  total: number
  offset: number
  limit: number
  items: HistoryItem[]
}

interface Draft {
  basis: string
  target: string
  reason: string
}

interface LoadResult {
  key: string
  lifecycle?: Lifecycle
  history?: HistoryPage
  error?: string
}

interface Props {
  incidentId: number
  refreshKey: number
  onClose: () => void
  onUpdated: (status: IncidentStatus) => void
}

const pageSize = 10

function formatLabel(value: string) {
  return value.replaceAll('_', ' ')
}

function formatDate(value: string) {
  return new Date(value).toLocaleString('en-GB', {
    timeZone: 'UTC',
  }) + ' UTC'
}

function errorMessage(failure: unknown) {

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
    : 'Request failed.'
}

function StatusBadge({
  status,
}: {
  status: IncidentStatus
}) {

  return (
    <span className={`ilp-badge ilp-${status}`}>
      {formatLabel(status)}
    </span>
  )
}

export default function IncidentLifecyclePanel({
  incidentId,
  refreshKey,
  onClose,
  onUpdated,
}: Props) {

  const [offset, setOffset] = useState(0)

  const [revision, setRevision] = useState(0)

  const [result, setResult] =
    useState<LoadResult | null>(null)

  const [draft, setDraft] =
    useState<Draft | null>(null)

  const [busy, setBusy] = useState(false)

  const [updateError, setUpdateError] =
    useState<string | null>(null)

  const requestRef =
    useRef<AbortController | null>(null)

  const requestKey = JSON.stringify({
    incidentId,
    offset,
    revision,
    refreshKey,
  })

  useEffect(() => {

    const controller = new AbortController()

    Promise.all([

      api.get<Lifecycle>(
        `/incidents/${incidentId}/lifecycle`,
        {
          signal: controller.signal,
        },
      ),

      api.get<HistoryPage>(
        `/incidents/${incidentId}/status-history`,
        {
          params: {
            offset,
            limit: pageSize,
          },
          signal: controller.signal,
        },
      ),

    ])
      .then(([lifecycle, history]) => {

        if (controller.signal.aborted) return

        setResult({
          key: requestKey,
          lifecycle: lifecycle.data,
          history: history.data,
        })

      })
      .catch((failure: unknown) => {

        if (controller.signal.aborted) return

        setResult({
          key: requestKey,
          error: errorMessage(failure),
        })

      })

    return () => controller.abort()

  }, [
    incidentId,
    offset,
    requestKey,
  ])

  useEffect(() => {

    return () => {
      requestRef.current?.abort()
    }

  }, [])

  const current =
    result?.key === requestKey
      ? result
      : null

  const lifecycle = current?.lifecycle

  const history = current?.history

  const basis = lifecycle
    ? `${lifecycle.status}:${lifecycle.updated_at}`
    : ''

  const activeDraft =
    draft?.basis === basis
      ? draft
      : null

  const targetStatus = activeDraft?.target ?? ''

  const reason = activeDraft?.reason ?? ''

  const selectedOption =
    lifecycle?.allowed_transitions.find(
      option => option.target_status === targetStatus,
    )

  const canSubmit =
    !busy &&
    !updateError &&
    Boolean(lifecycle) &&
    Boolean(selectedOption) &&
    (
      !selectedOption?.reason_required ||
      reason.trim().length > 0
    )

  function refreshLifecycle() {

    if (requestRef.current) return

    setDraft(null)
    setUpdateError(null)
    setRevision(value => value + 1)
  }

  async function updateStatus(
    event: FormEvent<HTMLFormElement>,
  ) {

    event.preventDefault()

    if (
      !canSubmit ||
      !lifecycle ||
      !selectedOption ||
      requestRef.current
    ) return

    const controller = new AbortController()

    requestRef.current = controller

    setBusy(true)
    setUpdateError(null)

    try {

      const response = await api.patch<{
        id: number
        status: IncidentStatus
      }>(
        `/incidents/${incidentId}/status`,
        {
          status: selectedOption.target_status,
          expected_status: lifecycle.status,
          reason: reason.trim() || null,
        },
        {
          signal: controller.signal,
        },
      )

      if (controller.signal.aborted) return

      setDraft(null)
      setOffset(0)
      setRevision(value => value + 1)

      onUpdated(response.data.status)

    } catch (failure) {

      if (controller.signal.aborted) return

      setUpdateError(
        errorMessage(failure),
      )

    } finally {

      if (requestRef.current === controller) {
        requestRef.current = null
      }

      if (!controller.signal.aborted) {
        setBusy(false)
      }

    }
  }

  function changePage(nextOffset: number) {

    if (busy) return

    setOffset(nextOffset)
  }

  return (

    <section className="panel ilp-panel">

      <div className="ilp-header">

        <div>

          <h3>
            Incident #{incidentId} Lifecycle
          </h3>

          <p>
            Manage investigation status and
            review recorded status changes.
          </p>

        </div>

        <div className="ilp-buttons">

          <button
            type="button"
            className="ilp-button"
            disabled={busy}
            onClick={refreshLifecycle}
          >
            <RefreshCw size={16} />
            Refresh
          </button>

          <button
            type="button"
            className="ilp-button"
            aria-label="Close incident lifecycle"
            disabled={busy}
            onClick={onClose}
          >
            <X size={18} />
          </button>

        </div>

      </div>

      {!current && (
        <p className="ilp-muted">
          Loading incident lifecycle...
        </p>
      )}

      {current?.error && (

        <div className="ilp-error" role="alert">
          {current.error}
        </div>

      )}

      {lifecycle && (

        <>

          <div className="ilp-info-grid">

            <div className="ilp-info">
              <span>Current Status</span>
              <StatusBadge status={lifecycle.status} />
            </div>

            <div className="ilp-info">
              <span>Last Updated</span>
              <strong>
                {formatDate(lifecycle.updated_at)}
              </strong>
            </div>

            <div className="ilp-info">
              <span>Closed At</span>
              <strong>
                {lifecycle.resolved_at
                  ? formatDate(lifecycle.resolved_at)
                  : '--'}
              </strong>
            </div>

          </div>

          <form
            className="ilp-form"
            onSubmit={updateStatus}
          >

            <h4>Update Incident Status</h4>

            <label>

              Target Status

              <select
                value={targetStatus}
                required
                disabled={busy}
                onChange={event => setDraft({
                  basis,
                  target: event.target.value,
                  reason,
                })}
              >

                <option value="">
                  Select a transition
                </option>

                {lifecycle.allowed_transitions.map(option => (

                  <option
                    key={option.target_status}
                    value={option.target_status}
                  >
                    {formatLabel(option.target_status)}
                  </option>

                ))}

              </select>

            </label>

            <label>

              Investigation Reason
              {selectedOption?.reason_required
                ? ' (Required)'
                : ' (Optional)'}

              <textarea
                rows={4}
                maxLength={1000}
                placeholder="Explain the reason for this status change..."
                required={
                  selectedOption?.reason_required ?? false
                }
                value={reason}
                disabled={busy}
                onChange={event => setDraft({
                  basis,
                  target: targetStatus,
                  reason: event.target.value,
                })}
              />

            </label>

            <span className="ilp-muted">
              {reason.length}/1000 characters
            </span>

            {selectedOption?.reason_required && (

              <div className="ilp-warning">

                Closing or reopening an incident
                requires an investigation reason.

              </div>

            )}

            {updateError && (

              <div className="ilp-error" role="alert">

                {updateError}

                <p>
                  Refresh the lifecycle before
                  retrying this operation.
                </p>

              </div>

            )}

            <div className="ilp-footer">

              <span className="ilp-muted">
                Status changes are recorded in
                the audit log.
              </span>

              <button
                type="submit"
                className="ilp-button ilp-primary"
                disabled={!canSubmit}
              >
                <Save size={16} />
                {busy
                  ? 'Updating...'
                  : 'Update Status'}
              </button>

            </div>

          </form>

          <div className="ilp-history">

            <div className="ilp-header">

              <div>

                <h4>
                  <Clock size={18} />
                  Status History
                </h4>

                <p>
                  Recorded incident lifecycle transitions.
                </p>

              </div>

              <span className="ilp-muted">
                {history?.total ?? '--'} records
              </span>

            </div>

            {history?.items.length === 0 && (

              <p className="ilp-empty">
                No status changes recorded yet.
              </p>

            )}

            {history?.items.map(item => (

              <article
                className="ilp-history-item"
                key={item.id}
              >

                <div className="ilp-history-heading">

                  <div className="ilp-transition">

                    <StatusBadge status={item.from_status} />

                    <span className="ilp-muted">
                      →
                    </span>

                    <StatusBadge status={item.to_status} />

                  </div>

                  <span className="ilp-muted">
                    {formatDate(item.created_at)}
                  </span>

                </div>

                <strong>
                  {formatLabel(item.transition_type)}
                </strong>

                <p>
                  {item.reason || 'No reason recorded.'}
                </p>

                <small>
                  Actor: {item.actor}
                </small>

              </article>

            ))}

            <div className="ilp-footer">

              <span className="ilp-muted">
                {history
                  ? `${history.total} status changes`
                  : 'History unavailable'}
              </span>

              <div className="ilp-buttons">

                <button
                  className="ilp-button"
                  type="button"
                  disabled={
                    busy ||
                    !history ||
                    offset === 0
                  }
                  onClick={() => changePage(
                    Math.max(0, offset - pageSize),
                  )}
                >
                  Previous
                </button>

                <button
                  className="ilp-button"
                  type="button"
                  disabled={
                    busy ||
                    !history ||
                    offset + pageSize >= history.total
                  }
                  onClick={() => changePage(
                    offset + pageSize,
                  )}
                >
                  Next
                </button>

              </div>

            </div>

          </div>

        </>

      )}

    </section>
  )
}
