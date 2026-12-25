import { useState } from 'react'
import type { FormEvent } from 'react'

import { Play, Save, CircleAlert } from 'lucide-react'

import { isAxiosError } from 'axios'

import api from '../services/api'

import type { AnomalyFinding } from '../types/anomaly'

import './AnomalyAnalysis.css'


type TrafficSource = 'manual_test' | 'synthetic_pcap'


interface AnalysisRequest {
  source: TrafficSource
  reference_start: string
  reference_cutoff: string
  observation_end: string
  window_seconds: number
  persist: boolean
}


interface GeneratedEvent {
  title: string
  source_ip: string
  severity: string
  fingerprint: string
  findings: AnomalyFinding[]
}


interface AnalysisResponse {

  mode: 'preview' | 'persist'

  feature_extraction: {
    input_flows: number
    processed_flows: number
    total_windows: number
  }

  baseline: {
    reference_windows: number
    total_profiles: number
    ready_profiles: number
    insufficient_profiles: number
    minimum_samples: number
  }

  detection: {
    total_windows: number
    normal_windows: number
    anomalous_windows: number
    insufficient_data_windows: number
    anomaly_count: number
    anomaly_type_counts: Record<string, number>
  }

  generated_events: number

  persistence: {
    imported_count: number
    duplicate_count: number
    imported_event_ids: number[]
  } | null

  event_preview: GeneratedEvent[]

  preview_truncated: boolean

}


interface AnalysisResult {
  request: AnalysisRequest
  response: AnalysisResponse
}


interface Props {
  onPersisted: () => void
}


function toUtc(value: string): string {

  const date = new Date(`${value}Z`)

  if (Number.isNaN(date.getTime())) {

    throw new Error('Invalid UTC timestamp.')

  }

  return date.toISOString()

}


function formatLabel(value: string) {

  return value
    .replaceAll('_', ' ')
    .replace(/\b\w/g, letter => letter.toUpperCase())

}


export default function AnomalyAnalysis({
  onPersisted,
}: Props) {

  const [source, setSource] =
    useState<TrafficSource>('synthetic_pcap')

  const [referenceStart, setReferenceStart] =
    useState('2025-10-09T07:00')

  const [referenceCutoff, setReferenceCutoff] =
    useState('2025-10-09T08:00')

  const [observationEnd, setObservationEnd] =
    useState('2025-10-09T09:00')

  const [windowSeconds, setWindowSeconds] =
    useState(60)

  const [running, setRunning] = useState(false)

  const [error, setError] =
    useState<string | null>(null)

  const [result, setResult] =
    useState<AnalysisResult | null>(null)


  function clearResult() {

    setResult(null)
    setError(null)

  }


  async function execute(request: AnalysisRequest) {

    setRunning(true)
    setError(null)

    try {

      const response = await api.post<AnalysisResponse>(
        '/anomalies/analyze',
        request,
      )

      setResult({
        request,
        response: response.data,
      })

      if (request.persist) {

        onPersisted()

      }

    } catch (err) {

      const detail = isAxiosError(err)
        ? err.response?.data?.detail
        : null

      setError(
        typeof detail === 'string'
          ? detail
          : 'Analysis failed. Check the UTC range and backend connection.'
      )

    } finally {

      setRunning(false)

    }

  }


  async function runAnalysis(
    event: FormEvent<HTMLFormElement>,
  ) {

    event.preventDefault()

    if (running) return

    clearResult()

    try {

      const start = toUtc(referenceStart)

      const cutoff = toUtc(referenceCutoff)

      const end = toUtc(observationEnd)

      if (!(start < cutoff && cutoff < end)) {

        throw new Error(
          'Reference start must precede cutoff and observation end.'
        )

      }

      const aligned = [start, cutoff, end].every(
        timestamp =>
          Date.parse(timestamp) % (windowSeconds * 1000) === 0
      )

      if (!aligned) {

        throw new Error(
          'All UTC timestamps must align with the selected window size.'
        )

      }

      await execute({
        source,
        reference_start: start,
        reference_cutoff: cutoff,
        observation_end: end,
        window_seconds: windowSeconds,
        persist: false,
      })

    } catch (err) {

      setError(
        err instanceof Error
          ? err.message
          : 'Invalid analysis parameters.'
      )

    }

  }


  async function persistAnalysis() {

    if (
      !result
      || running
      || result.response.mode !== 'preview'
      || result.response.generated_events === 0
    ) return

    await execute({
      ...result.request,
      persist: true,
    })

  }


  const response = result?.response


  return (

    <section className="anomaly-panel">

      <div className="anomaly-panel-header">

        <div>

          <h3>Run Behavioral Analysis</h3>

          <p>
            Compare historical lab traffic with a reference baseline.
          </p>

        </div>

        <span className="analysis-mode">

          Offline Analysis

        </span>

      </div>


      <form
        className="analysis-form"
        onSubmit={runAnalysis}
      >

        <fieldset disabled={running}>

          <div className="analysis-form-grid">

            <label className="analysis-field">

              Traffic Source

              <select
                value={source}
                onChange={event => {

                  setSource(event.target.value as TrafficSource)

                  clearResult()

                }}
              >

                <option value="synthetic_pcap">
                  Synthetic PCAP
                </option>

                <option value="manual_test">
                  Manual Test
                </option>

              </select>

            </label>


            <label className="analysis-field">

              Window Size

              <select
                value={windowSeconds}
                onChange={event => {

                  setWindowSeconds(Number(event.target.value))

                  clearResult()

                }}
              >

                <option value={60}>60 seconds</option>
                <option value={300}>5 minutes</option>
                <option value={900}>15 minutes</option>
                <option value={3600}>1 hour</option>

              </select>

            </label>


            <label className="analysis-field">

              Reference Start (UTC)

              <input
                type="datetime-local"
                value={referenceStart}
                required
                onChange={event => {

                  setReferenceStart(event.target.value)

                  clearResult()

                }}
              />

            </label>


            <label className="analysis-field">

              Reference Cutoff (UTC)

              <input
                type="datetime-local"
                value={referenceCutoff}
                required
                onChange={event => {

                  setReferenceCutoff(event.target.value)

                  clearResult()

                }}
              />

            </label>


            <label className="analysis-field">

              Observation End (UTC)

              <input
                type="datetime-local"
                value={observationEnd}
                required
                onChange={event => {

                  setObservationEnd(event.target.value)

                  clearResult()

                }}
              />

            </label>

          </div>

        </fieldset>


        <div className="analysis-actions">

          <small>

            Minimum 10 reference windows per behavioral profile.
            All timestamps are interpreted as UTC.

          </small>

          <button
            type="submit"
            className="analysis-primary"
            disabled={running}
          >

            <Play size={17} />

            {running ? 'Analyzing...' : 'Run Analysis'}

          </button>

        </div>

      </form>


      {error && (

        <div
          className="anomaly-error"
          role="alert"
        >

          <CircleAlert size={18} />

          {error}

        </div>

      )}


      {response && (

        <div className="analysis-result">

          <div className="anomaly-panel-header">

            <h3>Analysis Results</h3>

            <span className="analysis-mode">

              {response.mode === 'preview'
                ? 'Preview'
                : 'Saved Analysis'}

            </span>

          </div>


          <div className="analysis-result-grid">

            {[
              {
                label: 'Processed Flows',
                value: response.feature_extraction.processed_flows,
              },
              {
                label: 'Reference Windows',
                value: response.baseline.reference_windows,
              },
              {
                label: 'Ready Profiles',
                value: response.baseline.ready_profiles,
              },
              {
                label: 'Observation Windows',
                value: response.detection.total_windows,
              },
              {
                label: 'Normal Windows',
                value: response.detection.normal_windows,
              },
              {
                label: 'Anomalous Windows',
                value: response.detection.anomalous_windows,
              },
              {
                label: 'Insufficient Data',
                value: response.detection.insufficient_data_windows,
              },
              {
                label: 'Generated Events',
                value: response.generated_events,
              },
            ].map(item => (

              <div
                className="analysis-result-card"
                key={item.label}
              >

                <small>{item.label}</small>

                <strong>{item.value}</strong>

              </div>

            ))}

          </div>


          {response.detection.insufficient_data_windows > 0 && (

            <p className="analysis-warning">

              Some observation windows do not have enough
              reference data. They cannot be classified as
              normal or anomalous.

            </p>

          )}


          {response.event_preview.map(event => (

            <div
              className="analysis-preview-event"
              key={event.fingerprint}
            >

              <h4>{event.title}</h4>

              <p>

                {event.source_ip} - {event.severity.toUpperCase()}

              </p>

              {event.findings.map(finding => (

                <div
                  className="analysis-preview-finding"
                  key={finding.metric}
                >

                  <strong>

                    {formatLabel(finding.event_type)}

                  </strong>

                  <span>

                    Observed: {finding.observed_value}

                    {' / '}

                    Threshold: {finding.upper_threshold}

                    {' '}{finding.unit}

                  </span>

                </div>

              ))}

            </div>

          ))}


          {response.preview_truncated && (

            <p>Only the first 100 generated events are previewed.</p>

          )}


          {response.persistence && (

            <p className="analysis-success">

              Saved: {response.persistence.imported_count}

              {' | '}

              Duplicates skipped: {
                response.persistence.duplicate_count
              }

            </p>

          )}


          {response.mode === 'preview' && (

            <div className="analysis-actions">

              <small>

                Preview results are not stored.
                Saving runs the analysis again using the same parameters.

              </small>

              <button
                className="analysis-primary"
                disabled={
                  running || response.generated_events === 0
                }
                onClick={() => void persistAnalysis()}
              >

                <Save size={17} />

                Re-run and Save Events

              </button>

            </div>

          )}

        </div>

      )}

    </section>

  )

}
