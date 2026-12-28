import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'

import {
  Waypoints,
  Database,
  ClipboardList,
  Clock,
  RefreshCw,
  Search,
  X,
} from 'lucide-react'

import api from '../services/api'

import CorrelationAnalysis from './CorrelationAnalysis'
import RecommendationIncidentAction from './RecommendationIncidentAction'

import './EventCorrelation.css'

type RiskLevel =
  | 'info'
  | 'low'
  | 'medium'
  | 'high'
  | 'critical'

interface CorrelationSummary {
  total_groups: number
  total_snapshots: number
  historical_snapshots: number
  latest_risk_level_counts: Record<RiskLevel, number>
  total_recommendation_snapshots: number
  latest_recommendations: number
  latest_lab_recommendations: number
  latest_analyst_recommendations: number
  latest_pending_reviews: number
}

interface CorrelationGroup {
  snapshot_id: string
  fingerprint: string
  source: string
  dataset_key: string
  assessment_scope: string
  source_ip: string
  window_start: string
  window_end: string
  event_count: number
  event_types: string[]
  risk_score: number
  risk_level: RiskLevel
  created_at: string
  is_latest_saved: boolean
}

interface RiskComponent {
  name: string
  points: number
  description: string
}

interface Recommendation {
  recommendation_id: string
  recommendation_type: string
  review_status: string
  linked_incident_id: number | null
  linked_snapshot_id: string | null
  risk_score: number
  risk_level: RiskLevel
  is_test_data: boolean
  details: {
    title: string
    description: string
    recommended_actions: string[]
  }
}

interface GroupDetail extends CorrelationGroup {
  details: {
    event_ids: number[]
    event_types: string[]
    destination_ips: string[]
    first_seen: string
    last_seen: string
    highest_severity: string
    risk: {
      risk_score: number
      risk_level: RiskLevel
      components: RiskComponent[]
      is_test_data: boolean
      automatic_response_allowed: boolean
    }
  }

  recommendation: Recommendation | null
}

interface GroupPage {
  total: number
  offset: number
  limit: number
  latest_only: boolean
  items: CorrelationGroup[]
}

interface Filters {
  source: string
  source_ip: string
  risk_level: string
  latest_only: boolean
}

interface LoadResult<T> {
  key: string
  data?: T
  error?: string
}

const riskLevels: RiskLevel[] = [
  'info',
  'low',
  'medium',
  'high',
  'critical',
]

const defaultFilters: Filters = {
  source: '',
  source_ip: '',
  risk_level: '',
  latest_only: true,
}

const pageSize = 20

function formatLabel(value: string) {
  return value.replaceAll('_', ' ')
}

function formatDate(value: string) {
  return new Date(value).toLocaleString('en-GB', {
    timeZone: 'UTC',
  }) + ' UTC'
}

function RiskBadge({ level }: { level: RiskLevel }) {
  return (
    <span className={`corr-risk-badge corr-${level}`}>
      {level.toUpperCase()}
    </span>
  )
}

export default function EventCorrelation() {
  const [draft, setDraft] = useState<Filters>(defaultFilters)
  const [filters, setFilters] = useState<Filters>(defaultFilters)

  const [offset, setOffset] = useState(0)
  const [revision, setRevision] = useState(0)

  const [selected, setSelected] = useState<string | null>(null)

  const [historyResult, setHistoryResult] = useState<
    LoadResult<{
      summary: CorrelationSummary
      groups: GroupPage
    }> | null
  >(null)

  const [detailResult, setDetailResult] = useState<
    LoadResult<GroupDetail> | null
  >(null)

  const historyKey = JSON.stringify({
    filters,
    offset,
    revision,
  })

  const detailKey = JSON.stringify({
    selected,
    revision,
  })

  useEffect(() => {
    const controller = new AbortController()

    const params = {
      offset,
      limit: pageSize,
      latest_only: filters.latest_only,
      ...(filters.source ? { source: filters.source } : {}),
      ...(filters.source_ip
        ? { source_ip: filters.source_ip }
        : {}),
      ...(filters.risk_level
        ? { risk_level: filters.risk_level }
        : {}),
    }

    Promise.all([
      api.get<CorrelationSummary>(
        '/correlation/summary',
        { signal: controller.signal },
      ),

      api.get<GroupPage>(
        '/correlation/groups',
        {
          params,
          signal: controller.signal,
        },
      ),
    ])
      .then(([summary, groups]) => {
        if (controller.signal.aborted) return

        setHistoryResult({
          key: historyKey,
          data: {
            summary: summary.data,
            groups: groups.data,
          },
        })
      })
      .catch(() => {
        if (controller.signal.aborted) return

        setHistoryResult({
          key: historyKey,
          error: 'Unable to load correlation records. Check the backend and filters.',
        })
      })

    return () => controller.abort()

  }, [filters, offset, historyKey])

  useEffect(() => {
    if (!selected) return

    const controller = new AbortController()

    api.get<GroupDetail>(
      `/correlation/groups/${encodeURIComponent(selected)}`,
      { signal: controller.signal },
    )
      .then(response => {
        if (controller.signal.aborted) return

        setDetailResult({
          key: detailKey,
          data: response.data,
        })
      })
      .catch(() => {
        if (controller.signal.aborted) return

        setDetailResult({
          key: detailKey,
          error: 'Unable to load correlation details.',
        })
      })

    return () => controller.abort()

  }, [selected, detailKey])

  const history =
    historyResult?.key === historyKey
      ? historyResult
      : null

  const currentDetail =
    detailResult?.key === detailKey
      ? detailResult
      : null

  const summary = history?.data?.summary
  const page = history?.data?.groups
  const detail = currentDetail?.data

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()

    setFilters({
      ...draft,
      source_ip: draft.source_ip.trim(),
    })

    setOffset(0)
    setSelected(null)
  }

  function resetFilters() {
    setDraft(defaultFilters)
    setFilters(defaultFilters)
    setOffset(0)
    setSelected(null)
  }

  function changePage(nextOffset: number) {
    setOffset(nextOffset)
    setSelected(null)
  }

  const stats = [
    {
      label: 'Correlation Groups',
      value: summary?.total_groups,
      icon: Waypoints,
      note: 'Distinct correlation groups',
    },
    {
      label: 'Saved Snapshots',
      value: summary?.total_snapshots,
      icon: Database,
      note: 'All saved group versions',
    },
    {
      label: 'Recommendations',
      value: summary?.latest_recommendations,
      icon: ClipboardList,
      note: 'Latest saved snapshots',
    },
    {
      label: 'Pending Reviews',
      value: summary?.latest_pending_reviews,
      icon: Clock,
      note: 'Latest recommendations',
    },
  ]

  return (
    <div className="corr-dashboard">

      <section className="corr-panel corr-header">
        <div className="corr-heading">
          <Waypoints size={30} />

          <div>
            <h3>Security Event Correlation</h3>
            <p>
              Offline correlation and risk assessment
              of stored security events.
            </p>
          </div>
        </div>

        <button
          className="corr-button"
          onClick={() => setRevision(value => value + 1)}
        >
          <RefreshCw size={16} />
          Refresh
        </button>
      </section>

      {history?.error && (
        <div className="corr-error">
          {history.error}
        </div>
      )}

      <section className="corr-stats">

        {stats.map(stat => {
          const Icon = stat.icon

          return (
            <article
              className="corr-panel corr-stat"
              key={stat.label}
            >
              <div className="corr-stat-label">
                <span>{stat.label}</span>
                <Icon size={21} />
              </div>

              <strong>{stat.value ?? '--'}</strong>
              <p>{stat.note}</p>
            </article>
          )
        })}

      </section>

      <section className="corr-panel">
        <h3>Risk Level Distribution</h3>

        <p className="corr-muted">
          Global distribution across latest saved snapshots.
        </p>

        <div className="corr-risk-grid">
          {riskLevels.map(level => (
            <div
              className={`corr-risk-card corr-${level}`}
              key={level}
            >
              <span>{formatLabel(level)}</span>

              <strong>
                {summary?.latest_risk_level_counts[level] ?? '--'}
              </strong>
            </div>
          ))}
        </div>
      </section>

      <CorrelationAnalysis
        onSaved={() => {
          setOffset(0)
          setSelected(null)
          setRevision(value => value + 1)
        }}
      />

      <section className="corr-panel">

        <div className="corr-section-heading">
          <div>
            <h3>Correlation History</h3>
            <p className="corr-muted">
              Review saved correlation records and risk assessments.
            </p>
          </div>

          <span className="corr-muted">
            {page ? `${page.total} records` : '--'}
          </span>
        </div>

        <form
          className="corr-filters"
          onSubmit={applyFilters}
        >

          <input
            value={draft.source_ip}
            onChange={event => setDraft({
              ...draft,
              source_ip: event.target.value,
            })}
            placeholder="Filter by source IP..."
            aria-label="Source IP"
          />

          <select
            aria-label="Event source"
            value={draft.source}
            onChange={event => setDraft({
              ...draft,
              source: event.target.value,
            })}
          >
            <option value="">All sources</option>
            <option value="manual_test">Manual Test</option>
            <option value="synthetic_pcap">Synthetic PCAP</option>
            <option value="suricata_eve_offline">Suricata Offline</option>
            <option value="behavioral_anomaly_offline">
              Behavioral Anomaly
            </option>
          </select>

          <select
            aria-label="Risk level"
            value={draft.risk_level}
            onChange={event => setDraft({
              ...draft,
              risk_level: event.target.value,
            })}
          >
            <option value="">All risk levels</option>

            {riskLevels.map(level => (
              <option key={level} value={level}>
                {level.toUpperCase()}
              </option>
            ))}
          </select>

          <button className="corr-button" type="submit">
            <Search size={16} />
            Search
          </button>

          <button
            className="corr-button"
            type="button"
            onClick={resetFilters}
          >
            Reset
          </button>

          <label className="corr-checkbox">
            <input
              type="checkbox"
              checked={draft.latest_only}
              onChange={event => setDraft({
                ...draft,
                latest_only: event.target.checked,
              })}
            />
            Latest saved snapshots only
          </label>

        </form>

        <div className="corr-table-wrapper">
          <table className="corr-table">
            <thead>
              <tr>
                <th>Source IP</th>
                <th>Source</th>
                <th>Events</th>
                <th>Risk Score</th>
                <th>Risk Level</th>
                <th>Window Start</th>
                <th>Action</th>
              </tr>
            </thead>

            <tbody>

              {!history && (
                <tr>
                  <td colSpan={7} className="corr-empty">
                    Loading correlation records...
                  </td>
                </tr>
              )}

              {history?.error && (
                <tr>
                  <td colSpan={7} className="corr-empty">
                    Correlation records unavailable.
                  </td>
                </tr>
              )}

              {page?.items.length === 0 && (
                <tr>
                  <td colSpan={7} className="corr-empty">
                    No matching correlation records.
                  </td>
                </tr>
              )}

              {page?.items.map(group => (
                <tr key={group.snapshot_id}>

                  <td>
                    <strong>{group.source_ip}</strong>

                    <small>
                      {group.is_latest_saved
                        ? 'Latest saved'
                        : 'Historical snapshot'}
                    </small>

                    <small>
                      {formatLabel(group.assessment_scope)}
                    </small>
                  </td>

                  <td>{formatLabel(group.source)}</td>
                  <td>{group.event_count}</td>

                  <td>
                    <strong>{group.risk_score}/100</strong>
                  </td>

                  <td>
                    <RiskBadge level={group.risk_level} />
                  </td>

                  <td>{formatDate(group.window_start)}</td>

                  <td>
                    <button
                      className="corr-button"
                      onClick={() => setSelected(group.snapshot_id)}
                    >
                      Details
                    </button>
                  </td>

                </tr>
              ))}

            </tbody>
          </table>
        </div>

        <div className="corr-pagination">

          <span className="corr-muted">
            {page
              ? `${page.total} matching records`
              : 'Records unavailable'}
          </span>

          <div>
            <button
              className="corr-button"
              disabled={!page || offset === 0}
              onClick={() => changePage(
                Math.max(0, offset - pageSize),
              )}
            >
              Previous
            </button>

            <button
              className="corr-button"
              disabled={!page || offset + pageSize >= page.total}
              onClick={() => changePage(offset + pageSize)}
            >
              Next
            </button>
          </div>

        </div>

      </section>

      {selected && (
        <section className="corr-panel">

          <div className="corr-section-heading">
            <h3>Correlation Investigation</h3>

            <button
              className="corr-button"
              aria-label="Close investigation"
              onClick={() => setSelected(null)}
            >
              <X size={18} />
            </button>
          </div>

          {!currentDetail && (
            <p className="corr-muted">
              Loading investigation...
            </p>
          )}

          {currentDetail?.error && (
            <p className="corr-error">
              {currentDetail.error}
            </p>
          )}

          {detail && (
            <>

              <div className="corr-detail-grid">

                <div>
                  <span>Source IP</span>
                  <strong>{detail.source_ip}</strong>
                </div>

                <div>
                  <span>Assessment Scope</span>
                  <strong>
                    {formatLabel(detail.assessment_scope)}
                  </strong>
                </div>

                <div>
                  <span>First Seen</span>
                  <strong>
                    {formatDate(detail.details.first_seen)}
                  </strong>
                </div>

                <div>
                  <span>Last Seen</span>
                  <strong>
                    {formatDate(detail.details.last_seen)}
                  </strong>
                </div>

                <div>
                  <span>Related Event IDs</span>
                  <strong>
                    {detail.details.event_ids.join(', ')}
                  </strong>
                </div>

                <div>
                  <span>Event Types</span>
                  <strong>
                    {detail.details.event_types
                      .map(formatLabel)
                      .join(', ')}
                  </strong>
                </div>

              </div>

              <div className="corr-risk-breakdown">

                <div className="corr-section-heading">
                  <h3>Risk Score Breakdown</h3>
                  <RiskBadge level={detail.risk_level} />
                </div>

                <strong className="corr-score">
                  {detail.risk_score}/100
                </strong>

                <div className="corr-progress-track">
                  <div
                    className={`corr-progress corr-${detail.risk_level}`}
                    style={{
                      width: `${Math.max(
                        0,
                        Math.min(100, detail.risk_score),
                      )}%`,
                    }}
                  />
                </div>

                {detail.details.risk.components.map(component => (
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

              </div>

              <div className="corr-recommendation">

                <h3>Incident Recommendation</h3>

                {detail.recommendation ? (
                  <>

                    <div className="corr-tags">
                      <span className="corr-tag">
                        {formatLabel(
                          detail.recommendation.recommendation_type,
                        )}
                      </span>

                      <span className="corr-tag">
                        {formatLabel(
                          detail.recommendation.review_status,
                        )}
                      </span>

                      {detail.recommendation.is_test_data && (
                        <span className="corr-tag">
                          Lab / Synthetic Data
                        </span>
                      )}
                    </div>

                    <h4>
                      {detail.recommendation.details.title}
                    </h4>

                    <p className="corr-muted">
                      {detail.recommendation.details.description}
                    </p>

                    <h4>Recommended Actions</h4>

                    <ul>
                      {detail.recommendation.details
                        .recommended_actions
                        .map((action, index) => (
                          <li key={index}>{action}</li>
                        ))}
                    </ul>

                    <RecommendationIncidentAction
                      key={detail.snapshot_id}
                      snapshotId={detail.snapshot_id}
                      isLatestSaved={detail.is_latest_saved}
                      reviewStatus={detail.recommendation.review_status}
                      linkedIncidentId={detail.recommendation.linked_incident_id}
                      linkedSnapshotId={detail.recommendation.linked_snapshot_id}
                      title={detail.recommendation.details.title}
                      riskScore={detail.recommendation.risk_score}
                      isTestData={detail.recommendation.is_test_data}
                      onRefresh={() => {
                        setRevision(value => value + 1)
                      }}
                    />

                  </>
                ) : (
                  <p className="corr-muted">
                    No recommendation saved for this snapshot.
                  </p>
                )}

              </div>

            </>
          )}

        </section>
      )}

      <p className="corr-disclaimer">
        Correlated records do not establish a confirmed attack.
        No automatic incident creation or firewall action is performed.
      </p>

    </div>
  )
}
