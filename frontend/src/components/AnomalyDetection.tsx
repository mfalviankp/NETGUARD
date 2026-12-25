import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'

import {
  Activity,
  ShieldAlert,
  Network,
  FileText,
  Database,
  RefreshCw,
  Search,
  X,
  CircleAlert,
} from 'lucide-react'

import { isAxiosError } from 'axios'

import api from '../services/api'

import type {
  AnomalyFinding,
  AnomalyRecord,
  AnomalyHistory,
  AnomalySummary,
} from '../types/anomaly'

import './AnomalyDetection.css'
import AnomalyAnalysis from './AnomalyAnalysis'


const PAGE_SIZE = 20


type DashboardResult = {
  key: string
  summary: AnomalySummary | null
  history: AnomalyHistory | null
  error: string | null
}


type DetailResult = {
  id: number
  record: AnomalyRecord | null
  error: string | null
}


function formatTime(value: string | null) {

  if (!value) return '--'

  const date = new Date(value)

  if (Number.isNaN(date.getTime())) return '--'

  return date.toLocaleString('en-GB', {
    timeZone: 'UTC',
    timeZoneName: 'short',
  })
}


function formatLabel(value: string) {

  return value
    .replaceAll('_', ' ')
    .replace(/\b\w/g, letter => letter.toUpperCase())
}


function formatNumber(value: number) {

  return value.toLocaleString('en-GB', {
    maximumFractionDigits: 2,
  })
}


function MetricComparison({
  finding,
}: {
  finding: AnomalyFinding
}) {

  const maximum = Math.max(
    finding.observed_value,
    finding.baseline_median,
    finding.upper_threshold,
    1,
  )

  const metrics = [
    {
      label: 'Baseline median',
      value: finding.baseline_median,
      color: 'baseline',
    },
    {
      label: 'Upper threshold',
      value: finding.upper_threshold,
      color: 'threshold',
    },
    {
      label: 'Observed value',
      value: finding.observed_value,
      color: 'observed',
    },
  ]

  return (
    <div className="anomaly-finding">

      <div className="anomaly-finding-heading">

        <div>
          <h4>{formatLabel(finding.event_type)}</h4>
          <small>{formatLabel(finding.metric)}</small>
        </div>

        <span className="anomaly-score">
          Score {finding.anomaly_score.toFixed(2)}
        </span>

      </div>

      {metrics.map(metric => (
        <div
          className="anomaly-metric"
          key={metric.label}
        >

          <span>{metric.label}</span>

          <div className="anomaly-metric-track">

            <div
              className={`anomaly-metric-bar ${metric.color}`}
              style={{
                width: `${metric.value / maximum * 100}%`,
              }}
            />

          </div>

          <strong>
            {formatNumber(metric.value)} {finding.unit}
          </strong>

        </div>
      ))}

    </div>
  )
}


export default function AnomalyDetection() {

  const [trafficSource, setTrafficSource] = useState('')

  const [draftIp, setDraftIp] = useState('')

  const [sourceIp, setSourceIp] = useState('')

  const [offset, setOffset] = useState(0)

  const [revision, setRevision] = useState(0)

  const [result, setResult] =
    useState<DashboardResult | null>(null)

  const [selectedId, setSelectedId] =
    useState<number | null>(null)

  const [detail, setDetail] =
    useState<DetailResult | null>(null)


  const requestKey = JSON.stringify([
    trafficSource,
    sourceIp,
    offset,
    revision,
  ])


  useEffect(() => {

    const controller = new AbortController()

    const params = {
      ...(trafficSource
        ? { traffic_source: trafficSource }
        : {}),

      ...(sourceIp
        ? { source_ip: sourceIp }
        : {}),
    }

    async function loadDashboard() {

      try {

        const [historyResponse, summaryResponse] =
          await Promise.all([

            api.get<AnomalyHistory>(
              '/anomalies',
              {
                params: {
                  ...params,
                  offset,
                  limit: PAGE_SIZE,
                },
                signal: controller.signal,
              },
            ),

            api.get<AnomalySummary>(
              '/anomalies/summary',
              {
                params,
                signal: controller.signal,
              },
            ),

          ])

        if (controller.signal.aborted) return

        setResult({
          key: requestKey,
          history: historyResponse.data,
          summary: summaryResponse.data,
          error: null,
        })

      } catch (error) {

        if (controller.signal.aborted) return

        setResult({
          key: requestKey,
          history: null,
          summary: null,
          error:
            isAxiosError(error)
            && error.response?.status === 422
              ? 'Invalid filter. Check the source IP.'
              : 'Unable to load anomaly records.',
        })

      }

    }

    void loadDashboard()

    return () => controller.abort()

  }, [
    trafficSource,
    sourceIp,
    offset,
    requestKey,
  ])


  useEffect(() => {

    if (selectedId === null) return

    const id = selectedId

    const controller = new AbortController()

    async function loadDetail() {

      try {

        const response = await api.get<AnomalyRecord>(
          `/anomalies/${id}`,
          {
            signal: controller.signal,
          },
        )

        if (controller.signal.aborted) return

        setDetail({
          id,
          record: response.data,
          error: null,
        })

      } catch {

        if (controller.signal.aborted) return

        setDetail({
          id,
          record: null,
          error: 'Unable to load anomaly details.',
        })

      }

    }

    void loadDetail()

    return () => controller.abort()

  }, [selectedId])


  const current =
    result?.key === requestKey
      ? result
      : null

  const loading = current === null

  const summary = current?.summary

  const history = current?.history

  const records = history?.items ?? []

  const activeDetail =
    detail?.id === selectedId
      ? detail
      : null


  function closeDetail() {

    setSelectedId(null)
    setDetail(null)

  }


  function applyFilter(event: FormEvent<HTMLFormElement>) {

    event.preventDefault()

    setSourceIp(draftIp.trim())

    setOffset(0)

    closeDetail()

  }


  function openDetail(id: number) {

    if (id === selectedId) {

      closeDetail()

      return

    }

    setDetail(null)

    setSelectedId(id)

  }


  const stats = [
    {
      label: 'Recorded Anomalies',
      value: summary?.total_anomalies,
      icon: ShieldAlert,
    },
    {
      label: 'Affected Source IPs',
      value: summary?.affected_source_ips,
      icon: Network,
    },
    {
      label: 'Synthetic PCAP Records',
      value: summary?.traffic_source_counts.synthetic_pcap,
      icon: FileText,
    },
    {
      label: 'Manual Test Records',
      value: summary?.traffic_source_counts.manual_test,
      icon: Database,
    },
  ]


  return (

    <section
      className="anomaly-dashboard"
      aria-busy={loading}
    >

      <div className="anomaly-panel anomaly-banner">

        <Activity size={26} />

        <div className="anomaly-banner-text">

          <h3>Behavioral Network Analysis</h3>

          <p>
            Offline statistical analysis of authorized laboratory traffic.
          </p>

        </div>

        <button
          className="anomaly-button"
          disabled={loading}
          onClick={() => {

            closeDetail()

            setRevision(value => value + 1)

          }}
        >

          <RefreshCw size={16} />

          Refresh

        </button>

      </div>


      {current?.error && (

        <div
          className="anomaly-error"
          role="alert"
        >

          <CircleAlert size={18} />

          {current.error}

        </div>

      )}


      <div className="anomaly-stats-grid">

        {stats.map(stat => {

          const Icon = stat.icon

          return (

            <article
              className="anomaly-panel anomaly-stat"
              key={stat.label}
            >

              <div className="anomaly-stat-heading">

                <span>{stat.label}</span>

                <Icon size={20} />

              </div>

              <strong>
                {stat.value ?? '--'}
              </strong>

              <small>Saved records</small>

            </article>

          )

        })}

      </div>


      <AnomalyAnalysis
        onPersisted={() => {
          setTrafficSource('')
          setSourceIp('')
          setDraftIp('')
          setOffset(0)
          closeDetail()
          setRevision(value => value + 1)
        }}
      />

      <div className="anomaly-panel">

        <div className="anomaly-panel-header">

          <div>

            <h3>Anomaly History</h3>

            <p>
              Latest detection: {
                formatTime(
                  summary?.latest_detected_at ?? null
                )
              }
            </p>

          </div>

          <span className="anomaly-count">

            {history?.total ?? '--'} records

          </span>

        </div>


        <form
          className="anomaly-filters"
          onSubmit={applyFilter}
        >

          <div className="anomaly-search">

            <Search size={18} />

            <input
              aria-label="Source IP"
              placeholder="Filter by source IP..."
              value={draftIp}
              onChange={event =>
                setDraftIp(event.target.value)
              }
            />

          </div>

          <select
            aria-label="Traffic source"
            value={trafficSource}
            onChange={event => {

              setTrafficSource(event.target.value)

              setOffset(0)

              closeDetail()

            }}
          >
            <option value="">All sources</option>
            <option value="manual_test">Manual test</option>
            <option value="synthetic_pcap">Synthetic PCAP</option>
          </select>

          <button
            className="anomaly-button"
            type="submit"
          >
            Search
          </button>

          <button
            className="anomaly-button"
            type="button"
            onClick={() => {

              setDraftIp('')

              setSourceIp('')

              setTrafficSource('')

              setOffset(0)

              closeDetail()

            }}
          >
            Reset
          </button>

        </form>


        <div className="anomaly-table-wrapper">

          <table className="anomaly-table">

            <thead>
              <tr>
                <th>Event</th>
                <th>Source IP</th>
                <th>Traffic Source</th>
                <th>Findings</th>
                <th>Detected (UTC)</th>
                <th>Action</th>
              </tr>
            </thead>

            <tbody>

              {records.map(record => (

                <tr key={record.security_event_id}>

                  <td>

                    <strong>{record.title}</strong>

                    <small>
                      {record.severity.toUpperCase()}
                    </small>

                  </td>

                  <td>{record.source_ip ?? '--'}</td>

                  <td>
                    {formatLabel(record.traffic_source)}
                  </td>

                  <td>{record.findings.length}</td>

                  <td>{formatTime(record.detected_at)}</td>

                  <td>

                    <button
                      className="anomaly-button"
                      onClick={() =>
                        openDetail(record.security_event_id)
                      }
                    >
                      Details
                    </button>

                  </td>

                </tr>

              ))}

              {!records.length && (

                <tr>

                  <td
                    colSpan={6}
                    className="anomaly-empty"
                  >

                    {loading
                      ? 'Loading anomaly records...'
                      : current?.error
                        ? 'Anomaly records unavailable.'
                        : 'No saved anomalies match this view.'}

                  </td>

                </tr>

              )}

            </tbody>

          </table>

        </div>


        <div className="anomaly-pagination">

          <small>

            {history
              ? `${history.total} matching records`
              : 'Records unavailable'}

          </small>

          <div>

            <button
              className="anomaly-button"
              disabled={loading || offset === 0}
              onClick={() => {

                closeDetail()

                setOffset(value =>
                  Math.max(0, value - PAGE_SIZE)
                )

              }}
            >
              Previous
            </button>

            <button
              className="anomaly-button"
              disabled={
                loading
                || !history
                || offset + PAGE_SIZE >= history.total
              }
              onClick={() => {

                closeDetail()

                setOffset(value => value + PAGE_SIZE)

              }}
            >
              Next
            </button>

          </div>

        </div>

      </div>


      {selectedId !== null && (

        <div className="anomaly-panel">

          <div className="anomaly-panel-header">

            <h3>Anomaly Investigation</h3>

            <button
              className="anomaly-button"
              aria-label="Close anomaly detail"
              onClick={closeDetail}
            >
              <X size={18} />
            </button>

          </div>

          {!activeDetail && <p>Loading details...</p>}

          {activeDetail?.error && (

            <p className="anomaly-error">

              {activeDetail.error}

            </p>

          )}

          {activeDetail?.record && (

            <>

              <h3>{activeDetail.record.title}</h3>

              <p>{activeDetail.record.description}</p>

              <div className="anomaly-detail-grid">

                <div>

                  <small>Source IP</small>

                  <strong>{activeDetail.record.source_ip}</strong>

                </div>

                <div>

                  <small>Baseline samples</small>

                  <strong>
                    {activeDetail.record.baseline_sample_count}
                  </strong>

                </div>

                <div>

                  <small>Window start</small>

                  <strong>
                    {formatTime(activeDetail.record.window_start)}
                  </strong>

                </div>

                <div>

                  <small>Window end</small>

                  <strong>
                    {formatTime(activeDetail.record.window_end)}
                  </strong>

                </div>

              </div>

              {activeDetail.record.findings.map(finding => (

                <MetricComparison
                  key={finding.metric}
                  finding={finding}
                />

              ))}

            </>

          )}

        </div>

      )}


      <p className="anomaly-disclaimer">

        Statistical anomalies require investigation and are not
        confirmation of attacks. Firewall response remains in dry-run mode.

      </p>

    </section>

  )

}
