import { useEffect, useId, useRef, useState } from 'react'

import {
  FolderPlus,
  ShieldCheck,
  CircleAlert,
} from 'lucide-react'

import { isAxiosError } from 'axios'

import api from '../services/api'

import './RecommendationIncidentAction.css'

interface IncidentCreationResponse {
  created: boolean
  requested_snapshot_id: string

  incident: {
    id: number
    title: string
    status: string
    risk_score: number
  }

  provenance: {
    correlation_snapshot_id: string
    is_test_data: boolean
  }

  automatic_response_allowed: false
}

interface Props {
  snapshotId: string
  isLatestSaved: boolean
  reviewStatus: string
  linkedIncidentId: number | null
  linkedSnapshotId: string | null
  title: string
  riskScore: number
  isTestData: boolean
  onRefresh: () => void
}

export default function RecommendationIncidentAction({
  snapshotId,
  isLatestSaved,
  reviewStatus,
  linkedIncidentId,
  linkedSnapshotId,
  title,
  riskScore,
  isTestData,
  onRefresh,
}: Props) {

  const dialogRef = useRef<HTMLDialogElement>(null)

  const requestRef =
    useRef<AbortController | null>(null)

  const [busy, setBusy] = useState(false)

  const [error, setError] =
    useState<string | null>(null)

  const titleId = useId()
  const descriptionId = useId()

  useEffect(() => {
    return () => {
      requestRef.current?.abort()
    }
  }, [])

  const hasIncident =
    typeof linkedIncidentId === 'number'

  const canCreate =
    !hasIncident &&
    isLatestSaved &&
    reviewStatus === 'pending_review'

  function openConfirmation() {

    if (!canCreate || requestRef.current) return

    setError(null)

    dialogRef.current?.showModal()
  }

  function closeConfirmation() {

    if (requestRef.current) return

    dialogRef.current?.close()

    setError(null)
  }

  async function createIncident() {

    if (!canCreate || requestRef.current) return

    const controller = new AbortController()

    requestRef.current = controller

    setBusy(true)
    setError(null)

    try {

      const response =
        await api.post<IncidentCreationResponse>(
          `/incidents/from-recommendation/${encodeURIComponent(snapshotId)}`,
          {
            confirm: true,
          },
          {
            signal: controller.signal,
          },
        )

      if (controller.signal.aborted) return

      if (
        typeof response.data.incident?.id !== 'number'
      ) {
        throw new Error(
          'The server did not return a valid incident.',
        )
      }

      dialogRef.current?.close()

      onRefresh()

    } catch (exception) {

      if (controller.signal.aborted) return

      let message =
        'Unable to create incident. Refresh correlation history before retrying.'

      if (isAxiosError(exception)) {

        const detail =
          exception.response?.data?.detail

        if (typeof detail === 'string') {

          message = detail

        } else if (
          detail &&
          typeof detail.message === 'string'
        ) {

          message = detail.message

        }

      }

      setError(message)

    } finally {

      if (requestRef.current === controller) {
        requestRef.current = null
      }

      if (!controller.signal.aborted) {
        setBusy(false)
      }

    }
  }

  if (hasIncident) {

    return (
      <div className="ria-linked">

        <ShieldCheck size={24} />

        <div>

          <h4>Incident Linked</h4>

          <p>
            This correlation group is linked to incident
            {' #'}
            {linkedIncidentId}.
          </p>

          {linkedSnapshotId &&
            linkedSnapshotId !== snapshotId && (

              <p>
                The incident was created from an earlier
                saved snapshot. Existing evidence has
                not been modified.
              </p>

            )}

          <p>
            Open the Incidents workspace to investigate
            this record.
          </p>

        </div>

        <span className="ria-incident-id">
          #{linkedIncidentId}
        </span>

      </div>
    )
  }

  if (!canCreate) {

    return (
      <div className="ria-notice">

        <CircleAlert size={20} />

        <span>
          {!isLatestSaved
            ? 'Incident creation is only available for the latest saved snapshot.'
            : 'This recommendation is not pending review.'}
        </span>

      </div>
    )
  }

  return (

    <div className="ria-actions">

      <div>

        <h4>Create Investigation Incident</h4>

        <p>
          Convert this saved recommendation into
          an incident for analyst investigation.
        </p>

      </div>

      <button
        type="button"
        className="corr-button ria-primary"
        onClick={openConfirmation}
        disabled={busy}
      >
        <FolderPlus size={17} />
        Create Incident
      </button>

      <dialog
        ref={dialogRef}
        className="ria-dialog"
        aria-labelledby={titleId}
        aria-describedby={descriptionId}
        onCancel={event => {
          if (requestRef.current) {
            event.preventDefault()
          }
        }}
      >

        <div className="ria-dialog-content">

          <div className="ria-dialog-heading">

            <div className="ria-dialog-icon">
              <FolderPlus size={26} />
            </div>

            <div>
              <h3 id={titleId}>
                Confirm Incident Creation
              </h3>

              <p id={descriptionId}>
                Review this recommendation before
                creating an investigation incident.
              </p>
            </div>

          </div>

          <div className="ria-summary">

            <div>
              <span>Recommendation</span>
              <strong>{title}</strong>
            </div>

            <div>
              <span>Risk Score</span>
              <strong>{riskScore}/100</strong>
            </div>

            <div>
              <span>Assessment Scope</span>

              <strong>
                {isTestData
                  ? 'Lab / Synthetic Data'
                  : 'Offline Alert Review'}
              </strong>
            </div>

            <div>
              <span>Initial Status</span>
              <strong>Open</strong>
            </div>

          </div>

          {isTestData && (

            <div className="ria-notice">

              <CircleAlert size={20} />

              <span>
                This is a laboratory investigation.
                Do not treat synthetic events as
                confirmed operational attacks.
              </span>

            </div>

          )}

          <p className="ria-dialog-disclaimer">
            Related security events will be linked
            to the incident. No firewall action will
            be performed.
          </p>

          {error && (

            <div
              className="corr-error"
              role="alert"
            >
              {error}
            </div>

          )}

          <div className="ria-dialog-buttons">

            <button
              type="button"
              className="corr-button"
              onClick={closeConfirmation}
              disabled={busy}
            >
              Cancel
            </button>

            {error && (

              <button
                type="button"
                className="corr-button"
                disabled={busy}
                onClick={() => {
                  closeConfirmation()
                  onRefresh()
                }}
              >
                Refresh History
              </button>

            )}

            <button
              type="button"
              className="corr-button ria-primary"
              onClick={() => void createIncident()}
              disabled={busy || error !== null}
            >
              <FolderPlus size={16} />

              {busy
                ? 'Creating...'
                : 'Confirm Creation'}
            </button>

          </div>

        </div>

      </dialog>

    </div>
  )
}
