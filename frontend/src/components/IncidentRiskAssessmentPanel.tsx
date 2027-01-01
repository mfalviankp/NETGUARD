import { useEffect, useState } from 'react'
import { isAxiosError } from 'axios'
import api from '../services/api'
import './IncidentRiskAssessmentPanel.css'

interface RiskComponent {
  name: string
  points: number
  description: string
}

interface Assessment {
  incident_id: number
  incident_status: string
  current_risk_score: number
  current_risk_level: string
  recommended_risk_score: number | null
  recommended_risk_level: string | null
  assessment_status: string
  assessment_scope: string
  contains_test_data: boolean
  evidence_count: number
  evidence_event_ids: number[]
  related_event_count: number
  primary_event_id: number | null
  score_delta: number | null
  components: RiskComponent[]
  limitations: string[]
}

interface Evidence {
  event_id: number
  severity: string
  source: string
  event_type: string
  source_ip: string | null
}

interface Snapshot {
  id: number
  incident_id: number
  fingerprint: string
  assessment: Assessment
  evidence: Evidence[]
  created_at: string
}

interface HistoryPage {
  total: number
  offset: number
  limit: number
  items: Snapshot[]
}

interface SaveResponse {
  created: boolean
  snapshot: Snapshot
}

interface Props {
  incidentId: number
  refreshKey: number
  onClose: () => void
}

interface Result<T> {
  key: string
  data?: T
  error?: string
}

const PAGE_SIZE = 10

function formatLabel(value: string) {
  return value.replaceAll('_', ' ')
}

function formatDate(value: string) {
  const date = new Date(value)

  if (Number.isNaN(date.getTime())) {
    return 'Unavailable'
  }

  return date.toLocaleString('en-GB', {
    timeZone: 'UTC',
    hour12: false,
  }) + ' UTC'
}

function getError(failure: unknown) {
  if (isAxiosError(failure)) {
    const detail: unknown =
      failure.response?.data?.detail

    return typeof detail === 'string'
      ? detail
      : failure.message
  }

  return failure instanceof Error
    ? failure.message
    : 'Request failed'
}

function ScoreCard({
  title,
  score,
  level,
}: {
  title: string
  score: number | null
  level: string | null
}) {
  return (
    <div className={`irap-score-card irap-${level ?? 'info'}`}>
      <span>{title}</span>

      <div className="irap-score">
        {score ?? '—'}
        {score !== null && <small>/100</small>}
      </div>

      <strong>{level ?? 'Unavailable'}</strong>

      <div className="irap-progress">
        <div
          className="irap-fill"
          style={{ width: `${score ?? 0}%` }}
        />
      </div>
    </div>
  )
}

function AssessmentSummary({
  data,
}: {
  data: Assessment
}) {
  return (
    <>
      <div className="irap-score-grid">
        <ScoreCard
          title="Stored Risk Score"
          score={data.current_risk_score}
          level={data.current_risk_level}
        />

        <ScoreCard
          title="Recommended Risk Score"
          score={data.recommended_risk_score}
          level={data.recommended_risk_level}
        />
      </div>

      <div className="irap-summary-grid">
        {[
          ['Incident Status', formatLabel(data.incident_status)],
          ['Evidence Count', data.evidence_count],
          ['Related Events', data.related_event_count],
          ['Risk Difference', data.score_delta ?? '—'],
          ['Primary Event', data.primary_event_id ?? '—'],
          ['Assessment Scope', formatLabel(data.assessment_scope)],
        ].map(([label, value]) => (
          <div key={label}>
            <span>{label}</span>
            <strong>{value}</strong>
          </div>
        ))}
      </div>

      {data.contains_test_data && (
        <div className="irap-warning">
          Laboratory or synthetic data.
          Not evidence of a confirmed attack.
        </div>
      )}

      {data.assessment_status === 'insufficient_evidence' && (
        <div className="irap-warning">
          Insufficient linked evidence to calculate risk.
        </div>
      )}

      <h4>Scoring Breakdown</h4>

      {data.components.map(component => (
        <div
          className="irap-component"
          key={component.name}
        >
          <div className="irap-row">
            <strong>{formatLabel(component.name)}</strong>
            <span>+{component.points}</span>
          </div>

          <p>{component.description}</p>

          <div className="irap-progress">
            <div
              className="irap-component-fill"
              style={{ width: `${Math.min(component.points, 100)}%` }}
            />
          </div>
        </div>
      ))}

      <p className="irap-muted">
        Linked Events: {
          data.evidence_event_ids.length
            ? data.evidence_event_ids.map(id => `#${id}`).join(', ')
            : 'None'
        }
      </p>

      <details className="irap-limitations">
        <summary>Assessment Limitations</summary>
        <ul>
          {data.limitations.map(item => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </details>
    </>
  )
}

export default function IncidentRiskAssessmentPanel({
  incidentId,
  refreshKey,
  onClose,
}: Props) {
  const [revision, setRevision] = useState(0)
  const [offset, setOffset] = useState(0)

  const [previewResult, setPreviewResult] =
    useState<Result<Assessment> | null>(null)

  const [historyResult, setHistoryResult] =
    useState<Result<HistoryPage> | null>(null)

  const [confirmKey, setConfirmKey] =
    useState<string | null>(null)

  const [selectedId, setSelectedId] =
    useState<number | null>(null)

  const [saving, setSaving] = useState(false)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')

  const previewKey = JSON.stringify([
    incidentId,
    refreshKey,
    revision,
  ])

  const historyKey = JSON.stringify([
    incidentId,
    refreshKey,
    revision,
    offset,
  ])

  const previewState =
    previewResult?.key === previewKey
      ? previewResult
      : null

  const historyState =
    historyResult?.key === historyKey
      ? historyResult
      : null

  const preview = previewState?.data
  const history = historyState?.data

  const confirmed = confirmKey === previewKey

  const selected = history?.items.find(
    item => item.id === selectedId,
  )

  useEffect(() => {
    const controller = new AbortController()

    void api.get<Assessment>(
      `/incidents/${incidentId}/risk-assessment`,
      { signal: controller.signal },
    )
      .then(response => {
        if (!controller.signal.aborted) {
          setPreviewResult({
            key: previewKey,
            data: response.data,
          })
        }
      })
      .catch((failure: unknown) => {
        if (!controller.signal.aborted) {
          setPreviewResult({
            key: previewKey,
            error: getError(failure),
          })
        }
      })

    return () => controller.abort()
  }, [incidentId, previewKey])

  useEffect(() => {
    const controller = new AbortController()

    void api.get<HistoryPage>(
      `/incidents/${incidentId}/risk-assessment/history`,
      {
        params: {
          offset,
          limit: PAGE_SIZE,
        },
        signal: controller.signal,
      },
    )
      .then(response => {
        if (!controller.signal.aborted) {
          setHistoryResult({
            key: historyKey,
            data: response.data,
          })
        }
      })
      .catch((failure: unknown) => {
        if (!controller.signal.aborted) {
          setHistoryResult({
            key: historyKey,
            error: getError(failure),
          })
        }
      })

    return () => controller.abort()
  }, [incidentId, historyKey, offset])

  async function saveSnapshot() {
    if (
      saving ||
      !confirmed ||
      preview?.assessment_status !== 'ready'
    ) {
      return
    }

    setSaving(true)
    setError('')
    setNotice('')
    setConfirmKey(null)

    try {
      const response = await api.post<SaveResponse>(
        `/incidents/${incidentId}/risk-assessment`,
        { confirm: true },
      )

      const snapshot = response.data.snapshot

      setNotice(
        response.data.created
          ? `Snapshot #${snapshot.id} saved successfully.`
          : `Snapshot #${snapshot.id} already exists.`,
      )

      setOffset(0)
      setSelectedId(snapshot.id)
      setRevision(value => value + 1)

    } catch (failure) {
      setError(getError(failure))
    } finally {
      setSaving(false)
    }
  }

  return (
    <section className="panel irap-panel">
      <div className="irap-header">
        <div>
          <h3>Incident Risk Assessment</h3>
          <p>Incident #{incidentId} · Assessment Preview</p>
        </div>

        <div className="irap-actions">
          <button
            type="button"
            disabled={saving}
            onClick={() => {
              setConfirmKey(null)
              setRevision(value => value + 1)
            }}
          >
            Refresh
          </button>

          <button
            type="button"
            disabled={saving}
            onClick={onClose}
          >
            Close
          </button>
        </div>
      </div>

      <div className="irap-banner">
        Preview Assessment · Firewall Dry Run
      </div>

      {!previewState && (
        <p role="status">Loading assessment...</p>
      )}

      {previewState?.error && (
        <div className="irap-error" role="alert">
          {previewState.error}
        </div>
      )}

      {preview && (
        <>
          <AssessmentSummary data={preview} />

          <div className="irap-save-panel">
            <h4>Save Assessment Snapshot</h4>

            <p>
              Saving recalculates the assessment.
              Incident risk and firewall rules
              will not be modified.
            </p>

            <label className="irap-confirm">
              <input
                type="checkbox"
                checked={confirmed}
                disabled={
                  saving ||
                  preview.assessment_status !== 'ready'
                }
                onChange={event =>
                  setConfirmKey(
                    event.target.checked
                      ? previewKey
                      : null,
                  )
                }
              />

              Confirm snapshot storage
            </label>

            <button
              type="button"
              className="irap-primary"
              disabled={
                saving ||
                !confirmed ||
                preview.assessment_status !== 'ready'
              }
              onClick={() => void saveSnapshot()}
            >
              {saving ? 'Saving...' : 'Save Snapshot'}
            </button>
          </div>
        </>
      )}

      {notice && (
        <div className="irap-success" role="status">
          {notice}
        </div>
      )}

      {error && (
        <div className="irap-error" role="alert">
          {error}
        </div>
      )}

      <div className="irap-history">
        <h3>Assessment History</h3>

        {!historyState && (
          <p role="status">Loading history...</p>
        )}

        {historyState?.error && (
          <div className="irap-error" role="alert">
            {historyState.error}
          </div>
        )}

        {history && (
          <>
            <div className="irap-table-wrap">
              <table className="irap-table">
                <thead>
                  <tr>
                    <th>Snapshot</th>
                    <th>Risk Score</th>
                    <th>Risk Level</th>
                    <th>Scope</th>
                    <th>Saved At</th>
                    <th>Action</th>
                  </tr>
                </thead>

                <tbody>
                  {history.items.map(item => (
                    <tr key={item.id}>
                      <td>#{item.id}</td>

                      <td>
                        {item.assessment.recommended_risk_score ?? '—'}
                      </td>

                      <td>
                        {item.assessment.recommended_risk_level ?? '—'}
                      </td>

                      <td>
                        {formatLabel(item.assessment.assessment_scope)}
                      </td>

                      <td>{formatDate(item.created_at)}</td>

                      <td>
                        <button
                          type="button"
                          onClick={() =>
                            setSelectedId(
                              selectedId === item.id
                                ? null
                                : item.id,
                            )
                          }
                        >
                          Details
                        </button>
                      </td>
                    </tr>
                  ))}

                  {!history.items.length && (
                    <tr>
                      <td colSpan={6}>
                        No saved assessments.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            <div className="irap-header">
              <span>{history.total} snapshots</span>

              <div className="irap-actions">
                <button
                  type="button"
                  disabled={offset === 0 || saving}
                  onClick={() => {
                    setSelectedId(null)
                    setOffset(value =>
                      Math.max(0, value - PAGE_SIZE),
                    )
                  }}
                >
                  Previous
                </button>

                <button
                  type="button"
                  disabled={
                    offset + PAGE_SIZE >= history.total ||
                    saving
                  }
                  onClick={() => {
                    setSelectedId(null)
                    setOffset(value => value + PAGE_SIZE)
                  }}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}

        {selected && (
          <div className="irap-snapshot">
            <div className="irap-header">
              <h4>Snapshot #{selected.id}</h4>

              <button
                type="button"
                onClick={() => setSelectedId(null)}
              >
                Close Details
              </button>
            </div>

            <p className="irap-muted">
              {formatDate(selected.created_at)}
            </p>

            <AssessmentSummary
              data={selected.assessment}
            />

            <h4>Evidence Snapshot</h4>

            <div className="irap-table-wrap">
              <table className="irap-table">
                <thead>
                  <tr>
                    <th>Event</th>
                    <th>Severity</th>
                    <th>Type</th>
                    <th>Source IP</th>
                    <th>Origin</th>
                  </tr>
                </thead>

                <tbody>
                  {selected.evidence.map(item => (
                    <tr key={item.event_id}>
                      <td>#{item.event_id}</td>
                      <td>{item.severity}</td>
                      <td>{formatLabel(item.event_type)}</td>
                      <td>{item.source_ip ?? '—'}</td>
                      <td>{item.source}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="irap-fingerprint">
              <strong>SHA-256 Fingerprint</strong>
              <code>{selected.fingerprint}</code>
            </div>
          </div>
        )}
      </div>

      <p className="irap-muted">
        Risk assessment supports analyst investigation.
        Automatic firewall response is disabled.
      </p>
    </section>
  )
}