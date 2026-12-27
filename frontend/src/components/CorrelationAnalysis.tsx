import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'

import {
  Play,
  Save,
  Activity,
} from 'lucide-react'

import { isAxiosError } from 'axios'

import api from '../services/api'

import './CorrelationAnalysis.css'

interface AnalysisForm {
  source: string
  start_at: string
  end_at: string
  window_seconds: string
  min_events: string
}

interface AnalysisRequest {
  source: string | null
  start_at: string
  end_at: string
  window_seconds: number
  min_events: number
  persist: boolean
}

interface RiskComponent {
  name: string
  points: number
  description: string
}

interface CorrelationPreview {
  fingerprint: string
  source: string
  dataset_key: string
  assessment_scope: string
  source_ip: string
  event_count: number
  event_ids: number[]
  event_types: string[]
  destination_ips: string[]
  first_seen: string
  last_seen: string
  highest_severity: string

  risk: {
    risk_score: number
    risk_level: string
    is_test_data: boolean
    components: RiskComponent[]
    automatic_response_allowed: boolean
  }
}

interface RecommendationPreview {
  recommendation_id: string
  recommendation_type: string
  title: string
  description: string
  risk_score: number
  risk_level: string
  review_status: string
  is_test_data: boolean
  recommended_actions: string[]
}

interface PersistenceResult {
  input_groups: number
  imported_count: number
  duplicate_count: number
  recommendations_saved: number
  incidents_created: number
  automatic_response_allowed: boolean
}

interface AnalysisResponse {
  source: string
  mode: 'preview' | 'persist'

  input_events: number
  duplicate_events: number
  eligible_events: number
  correlated_events: number
  uncorrelated_events: number
  group_count: number

  groups: CorrelationPreview[]
  group_preview_truncated: boolean

  incident_recommendations: {
    recommended_count: number
    lab_recommendations: number
    analyst_review_recommendations: number
    recommendations: RecommendationPreview[]
    preview_truncated: boolean
  }

  persistence: PersistenceResult | null
}

const initialForm: AnalysisForm = {
  source: 'manual_test',
  start_at: '2026-12-12T05:20',
  end_at: '2026-12-12T05:30',
  window_seconds: '300',
  min_events: '2',
}

function formatLabel(value: string) {
  return value.replaceAll('_', ' ')
}

function formatDate(value: string) {
  return new Date(value).toLocaleString('en-GB', {
    timeZone: 'UTC',
  }) + ' UTC'
}

function parseUTC(value: string) {
  const date = new Date(`${value}Z`)

  if (!Number.isFinite(date.getTime())) {
    throw new Error('Enter valid UTC timestamps.')
  }

  return date
}

function buildRequest(form: AnalysisForm): AnalysisRequest {

  const start = parseUTC(form.start_at)
  const end = parseUTC(form.end_at)

  const windowSeconds = Number(form.window_seconds)
  const minimumEvents = Number(form.min_events)

  if (start.getTime() >= end.getTime()) {
    throw new Error(
      'Analysis end must be later than analysis start.',
    )
  }

  if (
    !Number.isInteger(windowSeconds) ||
    windowSeconds < 60 ||
    windowSeconds > 3600
  ) {
    throw new Error(
      'Correlation window must be between 60 and 3600 seconds.',
    )
  }

  if (
    !Number.isInteger(minimumEvents) ||
    minimumEvents < 2 ||
    minimumEvents > 100
  ) {
    throw new Error(
      'Minimum related events must be between 2 and 100.',
    )
  }

  const windowMilliseconds = windowSeconds * 1000

  if (
    start.getTime() % windowMilliseconds !== 0 ||
    end.getTime() % windowMilliseconds !== 0
  ) {
    throw new Error(
      'Start and end timestamps must align with the selected correlation window.',
    )
  }

  return {
    source: form.source || null,
    start_at: start.toISOString(),
    end_at: end.toISOString(),
    window_seconds: windowSeconds,
    min_events: minimumEvents,
    persist: false,
  }
}

export default function CorrelationAnalysis({
  onSaved,
}: {
  onSaved: () => void
}) {

  const [form, setForm] = useState<AnalysisForm>(initialForm)

  const [result, setResult] =
    useState<AnalysisResponse | null>(null)

  const [previewRequest, setPreviewRequest] =
    useState<AnalysisRequest | null>(null)

  const [busy, setBusy] =
    useState<'preview' | 'save' | null>(null)

  const [error, setError] = useState<string | null>(null)

  const requestRef = useRef<AbortController | null>(null)

  useEffect(() => {
    return () => {
      requestRef.current?.abort()
    }
  }, [])

  function updateField<K extends keyof AnalysisForm>(
    field: K,
    value: AnalysisForm[K],
  ) {
    setForm(current => ({
      ...current,
      [field]: value,
    }))

    setResult(null)
    setPreviewRequest(null)
    setError(null)
  }

  function resetForm() {
    setForm(initialForm)
    setResult(null)
    setPreviewRequest(null)
    setError(null)
  }

  async function executeAnalysis(
    request: AnalysisRequest,
  ) {

    if (requestRef.current) return

    const controller = new AbortController()

    requestRef.current = controller

    setBusy(request.persist ? 'save' : 'preview')
    setError(null)

    if (!request.persist) {
      setResult(null)
      setPreviewRequest(null)
    }

    try {

      const response = await api.post<AnalysisResponse>(
        '/correlation/analyze',
        request,
        { signal: controller.signal },
      )

      if (controller.signal.aborted) return

      setResult(response.data)

      if (!request.persist) {

        setPreviewRequest({
          ...request,
          persist: false,
        })

      } else {

        setPreviewRequest(null)

        if (response.data.persistence) {
          onSaved()
        } else {
          setError(
            'The server did not return a persistence result. Refresh history before retrying.',
          )
        }
      }

    } catch (exception) {

      if (controller.signal.aborted) return

      const detail = isAxiosError(exception)
        ? exception.response?.data?.detail
        : null

      const message =
        typeof detail === 'string'
          ? detail
          : 'Correlation analysis failed. Check the backend and analysis parameters.'

      setError(
        request.persist
          ? `${message} Refresh saved history before retrying.`
          : message,
      )

    } finally {

      if (requestRef.current === controller) {
        requestRef.current = null
      }

      if (!controller.signal.aborted) {
        setBusy(null)
      }

    }
  }

  function runPreview(event: FormEvent<HTMLFormElement>) {

    event.preventDefault()

    if (busy) return

    try {

      const request = buildRequest(form)

      void executeAnalysis(request)

    } catch (exception) {

      setResult(null)
      setPreviewRequest(null)

      setError(
        exception instanceof Error
          ? exception.message
          : 'Invalid analysis parameters.',
      )
    }
  }

  function saveResults() {

    if (
      busy ||
      !previewRequest ||
      !result ||
      result.mode !== 'preview' ||
      result.group_count === 0
    ) return

    void executeAnalysis({
      ...previewRequest,
      persist: true,
    })
  }

  const metrics = result
    ? [
        {
          label: 'Input Events',
          value: result.input_events,
        },
        {
          label: 'Eligible Events',
          value: result.eligible_events,
        },
        {
          label: 'Correlated Events',
          value: result.correlated_events,
        },
        {
          label: 'Uncorrelated Events',
          value: result.uncorrelated_events,
        },
        {
          label: 'Correlation Groups',
          value: result.group_count,
        },
        {
          label: 'Recommendations',
          value: result.incident_recommendations.recommended_count,
        },
      ]
    : []

  return (
    <section className="corr-panel ca-panel">

      <div className="ca-header">
        <div>
          <h3>Run Correlation Analysis</h3>

          <p className="corr-muted">
            Analyze stored security events within a selected time range.
          </p>
        </div>

        <span className="corr-tag">
          Offline Analysis
        </span>
      </div>

      <form onSubmit={runPreview}>

        <fieldset
          className="ca-form-grid"
          disabled={busy !== null}
        >

          <label>
            Event Source

            <select
              value={form.source}
              onChange={event =>
                updateField('source', event.target.value)
              }
            >
              <option value="">All Supported Sources</option>
              <option value="manual_test">Manual Test</option>
              <option value="synthetic_pcap">Synthetic PCAP</option>
              <option value="suricata_eve_offline">
                Suricata Offline
              </option>
              <option value="behavioral_anomaly_offline">
                Behavioral Anomaly
              </option>
            </select>
          </label>

          <label>
            Correlation Window

            <select
              value={form.window_seconds}
              onChange={event =>
                updateField('window_seconds', event.target.value)
              }
            >
              <option value="60">60 seconds</option>
              <option value="120">2 minutes</option>
              <option value="300">5 minutes</option>
              <option value="600">10 minutes</option>
              <option value="900">15 minutes</option>
              <option value="1800">30 minutes</option>
              <option value="3600">1 hour</option>
            </select>
          </label>

          <label>
            Analysis Start (UTC)

            <input
              type="datetime-local"
              step={60}
              required
              value={form.start_at}
              onChange={event =>
                updateField('start_at', event.target.value)
              }
            />
          </label>

          <label>
            Analysis End (UTC)

            <input
              type="datetime-local"
              step={60}
              required
              value={form.end_at}
              onChange={event =>
                updateField('end_at', event.target.value)
              }
            />
          </label>

          <label>
            Minimum Related Events

            <input
              type="number"
              min={2}
              max={100}
              required
              value={form.min_events}
              onChange={event =>
                updateField('min_events', event.target.value)
              }
            />
          </label>

        </fieldset>

        <div className="ca-toolbar">

          <p className="corr-muted">
            Timestamps are interpreted as UTC.
            Preview does not modify the database.
          </p>

          <div className="ca-actions">

            <button
              type="button"
              className="corr-button"
              onClick={resetForm}
              disabled={busy !== null}
            >
              Reset
            </button>

            <button
              type="submit"
              className="corr-button ca-primary"
              disabled={busy !== null}
            >
              <Play size={16} />

              {busy === 'preview'
                ? 'Analyzing...'
                : 'Run Analysis'}
            </button>

          </div>
        </div>

      </form>

      {error && (
        <div className="corr-error ca-message" role="alert">
          {error}
        </div>
      )}

      {result && (

        <div className="ca-results" aria-live="polite">

          <div className="ca-header">

            <h3>Analysis Results</h3>

            <span className="corr-tag">
              {result.persistence ? 'Saved Result' : 'Preview'}
            </span>

          </div>

          <div className="ca-metrics">

            {metrics.map(metric => (
              <div
                className="ca-metric"
                key={metric.label}
              >
                <span>{metric.label}</span>
                <strong>{metric.value}</strong>
              </div>
            ))}

          </div>

          {result.group_count === 0 && (
            <div className="ca-notice">
              No correlation groups matched the selected criteria.
              Try another time range or correlation window.
            </div>
          )}

          {result.groups.map(group => (

            <article
              className="ca-group"
              key={group.fingerprint}
            >

              <div className="ca-header">

                <div className="ca-group-heading">
                  <Activity size={22} />

                  <div>
                    <h4>{group.source_ip}</h4>

                    <p>
                      {formatLabel(group.source)}
                      {' - '}
                      {formatLabel(group.assessment_scope)}
                    </p>
                  </div>
                </div>

                <span
                  className={
                    `corr-risk-badge corr-${group.risk.risk_level}`
                  }
                >
                  {group.risk.risk_level.toUpperCase()}
                </span>

              </div>

              <div className="ca-group-details">

                <div>
                  <span>Related Events</span>
                  <strong>{group.event_count}</strong>
                </div>

                <div>
                  <span>Event IDs</span>
                  <strong>{group.event_ids.join(', ')}</strong>
                </div>

                <div>
                  <span>First Seen</span>
                  <strong>{formatDate(group.first_seen)}</strong>
                </div>

                <div>
                  <span>Last Seen</span>
                  <strong>{formatDate(group.last_seen)}</strong>
                </div>

                <div>
                  <span>Event Types</span>
                  <strong>
                    {group.event_types.map(formatLabel).join(', ')}
                  </strong>
                </div>

                <div>
                  <span>Destination IPs</span>
                  <strong>
                    {group.destination_ips.join(', ') || '--'}
                  </strong>
                </div>

              </div>

              <div className="ca-header">
                <h4>Risk Assessment</h4>

                <strong
                  className={
                    `ca-score corr-${group.risk.risk_level}`
                  }
                >
                  {group.risk.risk_score}/100
                </strong>
              </div>

              <div className="corr-progress-track">
                <div
                  className={
                    `corr-progress corr-${group.risk.risk_level}`
                  }
                  style={{
                    width: `${Math.max(
                      0,
                      Math.min(100, group.risk.risk_score),
                    )}%`,
                  }}
                />
              </div>

              {group.risk.components.map(component => (

                <div
                  className="corr-risk-component"
                  key={component.name}
                >
                  <div>
                    <strong>
                      {formatLabel(component.name)}
                    </strong>

                    <p>{component.description}</p>
                  </div>

                  <strong>+{component.points}</strong>
                </div>

              ))}

            </article>

          ))}

          {result.group_preview_truncated && (
            <p className="ca-notice">
              Only the first 100 correlation groups are displayed.
              Saving processes the complete analysis result.
            </p>
          )}

          {result.incident_recommendations.recommended_count > 0 && (

            <div className="ca-recommendations">

              <h3>Incident Recommendations</h3>

              {result.incident_recommendations
                .recommendations.map(recommendation => (

                  <article
                    className="ca-group"
                    key={recommendation.recommendation_id}
                  >

                    <div className="ca-header">

                      <h4>{recommendation.title}</h4>

                      <span
                        className={
                          `corr-risk-badge corr-${recommendation.risk_level}`
                        }
                      >
                        {recommendation.risk_score}/100
                      </span>

                    </div>

                    <div className="corr-tags">

                      <span className="corr-tag">
                        {formatLabel(
                          recommendation.recommendation_type,
                        )}
                      </span>

                      <span className="corr-tag">
                        {formatLabel(
                          recommendation.review_status,
                        )}
                      </span>

                      {recommendation.is_test_data && (
                        <span className="corr-tag">
                          Lab / Synthetic Data
                        </span>
                      )}

                    </div>

                    <p className="corr-muted">
                      {recommendation.description}
                    </p>

                    <ul className="ca-recommendation-actions">
                      {recommendation.recommended_actions
                        .map((action, index) => (
                          <li key={index}>{action}</li>
                        ))}
                    </ul>

                  </article>

                ))}

              {result.incident_recommendations.preview_truncated && (
                <p className="corr-muted">
                  Recommendation preview has been truncated.
                </p>
              )}

            </div>

          )}

          {result.persistence && (

            <div className="ca-persistence">

              <h3>Persistence Results</h3>

              <p>
                Analysis completed. New records and duplicate
                snapshots were processed by the backend.
              </p>

              <div className="ca-metrics">

                <div className="ca-metric">
                  <span>Imported Groups</span>
                  <strong>
                    {result.persistence.imported_count}
                  </strong>
                </div>

                <div className="ca-metric">
                  <span>Duplicate Groups</span>
                  <strong>
                    {result.persistence.duplicate_count}
                  </strong>
                </div>

                <div className="ca-metric">
                  <span>Recommendations Saved</span>
                  <strong>
                    {result.persistence.recommendations_saved}
                  </strong>
                </div>

              </div>

            </div>

          )}

          <div className="ca-toolbar">

            <p className="corr-muted">
              Saving re-runs the analysis using the preview
              parameters and skips previously saved identical
              snapshots.
            </p>

            <button
              className="corr-button ca-primary"
              onClick={saveResults}
              disabled={
                busy !== null ||
                !previewRequest ||
                result.group_count === 0 ||
                result.mode !== 'preview'
              }
            >
              <Save size={16} />

              {busy === 'save'
                ? 'Saving...'
                : 'Re-run and Save Results'}
            </button>

          </div>

        </div>

      )}

      <p className="ca-disclaimer">
        Correlation and risk scores support analyst review.
        They do not establish a confirmed attack.
        Automatic incident creation and firewall actions
        remain disabled.
      </p>

    </section>
  )
}
