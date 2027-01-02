import { useEffect, useState } from 'react'
import { isAxiosError } from 'axios'

import {
  FolderSearch,
  ShieldAlert,
  Gauge,
  NotebookPen,
  RefreshCw,
  Activity,
  Network,
  Users,
} from 'lucide-react'

import {
  ResponsiveContainer,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
  Legend,
  LineChart,
  Line,
} from 'recharts'

import api from '../services/api'

import './IncidentDashboard.css'


// ==========================================
// Dashboard types
// ==========================================

type TrendDays = 7 | 30 | 90


interface DashboardTotals {
  total_incidents: number
  active_incidents: number
  closed_incidents: number
}


interface RiskStatistics {
  basis: string
  average_score: number | null
  highest_score: number | null
  level_counts: Record<string, number>
}


interface InvestigationActivity {
  total_notes: number
  incidents_with_notes: number
  total_status_transitions: number
  distinct_linked_events: number
}


interface DailyTrend {
  date: string
  incidents_created: number
  notes_created: number
  status_transitions: number
}


interface DashboardTrend {
  days: number
  timezone: string
  start_date: string
  end_date: string
  series: DailyTrend[]
}


interface DashboardResponse {
  schema_version: number

  source: string

  generated_at: string

  totals: DashboardTotals

  severity_counts: Record<string, number>

  status_counts: Record<string, number>

  risk: RiskStatistics

  activity: InvestigationActivity

  trend: DashboardTrend

  limitations: string[]
}


interface Props {
  refreshKey: number
}


interface LoadResult {
  key: string
  data?: DashboardResponse
  error?: string
}


interface DistributionItem {
  label: string
  value: number
  color: string
}


// ==========================================
// Chart configuration
// ==========================================

const severityConfig = [

  {
    key: 'critical',
    label: 'Critical',
    color: '#f87171',
  },

  {
    key: 'high',
    label: 'High',
    color: '#fb923c',
  },

  {
    key: 'medium',
    label: 'Medium',
    color: '#facc15',
  },

  {
    key: 'low',
    label: 'Low',
    color: '#38bdf8',
  },

  {
    key: 'info',
    label: 'Info',
    color: '#94a3b8',
  },

]


const statusConfig = [

  {
    key: 'open',
    label: 'Open',
    color: '#38bdf8',
  },

  {
    key: 'investigating',
    label: 'Investigating',
    color: '#facc15',
  },

  {
    key: 'resolved',
    label: 'Resolved',
    color: '#34d399',
  },

  {
    key: 'false_positive',
    label: 'False Positive',
    color: '#94a3b8',
  },

]


// ==========================================
// Formatting helpers
// ==========================================

function formatUtc(value: string): string {

  const date = new Date(value)

  if (Number.isNaN(date.getTime())) {

    return 'Unavailable'
  }

  return date.toLocaleString('en-GB', {

    timeZone: 'UTC',

    hour12: false,

  }) + ' UTC'
}


function formatChartDate(value: string): string {

  const date = new Date(
    `${value}T00:00:00Z`
  )

  if (Number.isNaN(date.getTime())) {

    return value
  }

  return date.toLocaleDateString('en-GB', {

    timeZone: 'UTC',

    day: 'numeric',

    month: 'short',

  })
}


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

    : 'Unable to load incident analytics.'
}


// ==========================================
// Distribution chart
// ==========================================

function DistributionChart({

  title,

  description,

  items,

}: {

  title: string

  description: string

  items: DistributionItem[]

}) {

  const total = items.reduce(

    (sum, item) => sum + item.value,

    0,

  )

  return (

    <section className="idb-distribution-panel">

      <div className="idb-section-heading">

        <h4>{title}</h4>

        <p>{description}</p>

      </div>


      <div className="idb-distribution-list">

        {items.map(item => {

          const percentage = total > 0

            ? item.value / total * 100

            : 0

          return (

            <div
              className="idb-distribution-row"
              key={item.label}
            >

              <div className="idb-distribution-label">

                <span>

                  <span
                    className="idb-color-dot"
                    style={{
                      backgroundColor: item.color,
                    }}
                  />

                  {item.label}

                </span>


                <strong>

                  {item.value}

                  <small>
                    {' '}
                    ({percentage.toFixed(1)}%)
                  </small>

                </strong>

              </div>


              <div className="idb-progress-track">

                <div

                  className="idb-progress-fill"

                  style={{
                    width: `${percentage}%`,
                    backgroundColor: item.color,
                  }}

                />

              </div>

            </div>

          )

        })}

      </div>


      <div className="idb-distribution-total">

        <span>Total records</span>

        <strong>{total}</strong>

      </div>

    </section>

  )
}


// ==========================================
// Main dashboard
// ==========================================

export default function IncidentDashboard({

  refreshKey,

}: Props) {


  const [days, setDays] =
    useState<TrendDays>(7)

  const [revision, setRevision] =
    useState(0)

  const [result, setResult] =
    useState<LoadResult | null>(null)


  const requestKey = JSON.stringify([

    days,

    revision,

    refreshKey,

  ])


  const current =
    result?.key === requestKey
      ? result
      : null

  const data = current?.data

  const error = current?.error

  const loading = current === null


  // ==========================================
  // Load dashboard data
  // ==========================================

  useEffect(() => {

    const controller =
      new AbortController()

    void api

      .get<DashboardResponse>(

        '/incidents/dashboard',

        {

          params: {
            days,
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
    days,
    requestKey,
  ])


  // ==========================================
  // Dashboard values
  // ==========================================

  const severityItems = severityConfig.map(

    item => ({

      label: item.label,

      value:
        data?.severity_counts[item.key] ?? 0,

      color: item.color,

    }),

  )


  const statusItems = statusConfig.map(

    item => ({

      label: item.label,

      value:
        data?.status_counts[item.key] ?? 0,

      color: item.color,

    }),

  )


  const riskItems = severityConfig.map(

    item => ({

      label: item.label,

      value:
        data?.risk.level_counts[item.key] ?? 0,

      color: item.color,

    }),

  )


  const summaryCards = [

    {

      label: 'Total Incidents',

      value: data?.totals.total_incidents,

      description: 'All saved incident records',

      icon: FolderSearch,

      color: '#38bdf8',

    },

    {

      label: 'Active Incidents',

      value: data?.totals.active_incidents,

      description: 'Open and investigating',

      icon: ShieldAlert,

      color: '#fb923c',

    },

    {

      label: 'Average Risk Score',

      value:
        data?.risk.average_score != null

          ? data.risk.average_score.toFixed(2)

          : null,

      description: 'Based on stored scores / 100',

      icon: Gauge,

      color: '#facc15',

    },

    {

      label: 'Investigation Notes',

      value: data?.activity.total_notes,

      description: 'Saved analyst records',

      icon: NotebookPen,

      color: '#34d399',

    },

  ]


  // ==========================================
  // Dashboard rendering
  // ==========================================

  return (

    <div className="idb-dashboard">


      {/* Dashboard header */}

      <section className="panel idb-header">

        <div className="idb-heading">

          <FolderSearch size={27} />

          <div>

            <h3>Incident Analytics</h3>

            <p>
              Incident records and investigation activity
            </p>

          </div>

        </div>


        <div className="idb-header-actions">

          <label>

            <span>Trend period</span>

            <select

              value={days}

              onChange={event =>

                setDays(
                  Number(event.target.value) as TrendDays
                )

              }

            >

              <option value={7}>
                Last 7 days
              </option>

              <option value={30}>
                Last 30 days
              </option>

              <option value={90}>
                Last 90 days
              </option>

            </select>

          </label>


          <button

            type="button"

            disabled={loading}

            onClick={() =>
              setRevision(value => value + 1)
            }

          >

            <RefreshCw size={16} />

            Refresh

          </button>

        </div>

      </section>


      {/* Loading and error states */}

      {loading && (

        <div className="idb-message" role="status">

          Loading incident analytics...

        </div>

      )}


      {error && (

        <div className="idb-message idb-error" role="alert">

          {error}

        </div>

      )}


      {/* Summary cards */}

      <section className="stats-grid">

        {summaryCards.map(item => {

          const Icon = item.icon

          return (

            <article

              className="stat-card"

              key={item.label}

            >

              <div className="stat-heading">

                <span>{item.label}</span>

                <Icon
                  size={21}
                  color={item.color}
                />

              </div>


              <h2 style={{ color: item.color }}>

                {item.value ?? '—'}

              </h2>


              <p>

                {item.description}

              </p>

            </article>

          )

        })}

      </section>


      {data && (

        <>


          {/* Distribution charts */}

          <div className="idb-distribution-grid">

            <DistributionChart

              title="Incident Severity"

              description="Assigned incident severity"

              items={severityItems}

            />


            <DistributionChart

              title="Incident Status"

              description="Current investigation status"

              items={statusItems}

            />


            <DistributionChart

              title="Risk Distribution"

              description="Stored incident risk levels"

              items={riskItems}

            />

          </div>


          {/* Daily activity chart */}

          <section className="panel idb-chart-panel">

            <div className="idb-chart-header">

              <div className="idb-section-heading">

                <h4>Incident Activity Trend</h4>

                <p>

                  {data.trend.start_date}

                  {' — '}

                  {data.trend.end_date}

                  {' · UTC'}

                </p>

              </div>

              <div className="idb-period-label">

                Last {data.trend.days} days

              </div>

            </div>


            <div className="idb-chart">

              <ResponsiveContainer

                width="100%"

                height="100%"

              >

                <LineChart

                  data={data.trend.series}

                  margin={{

                    top: 10,

                    right: 16,

                    left: 0,

                    bottom: 5,

                  }}

                >

                  <CartesianGrid

                    stroke="#293747"

                    strokeDasharray="3 3"

                    vertical={false}

                  />


                  <XAxis

                    dataKey="date"

                    stroke="#8296ad"

                    tick={{ fontSize: 12 }}

                    tickFormatter={formatChartDate}

                    interval="preserveStartEnd"

                    minTickGap={20}

                  />


                  <YAxis

                    stroke="#8296ad"

                    allowDecimals={false}

                    tick={{ fontSize: 12 }}

                    domain={[0, 'auto']}

                    width={35}

                  />


                  <Tooltip

                    contentStyle={{

                      backgroundColor: '#0d1723',

                      border: '1px solid #334155',

                      borderRadius: 8,

                      color: '#e2e8f0',

                    }}

                    labelStyle={{

                      color: '#e2e8f0',

                    }}

                    labelFormatter={label =>

                      formatChartDate(String(label))

                    }

                  />


                  <Legend

                    wrapperStyle={{

                      fontSize: 12,

                    }}

                  />


                  <Line

                    type="linear"

                    dataKey="incidents_created"

                    name="Incidents Created"

                    stroke="#38bdf8"

                    strokeWidth={2.5}

                    dot={false}

                    isAnimationActive={false}

                  />


                  <Line

                    type="linear"

                    dataKey="notes_created"

                    name="Investigation Notes"

                    stroke="#34d399"

                    strokeWidth={2.5}

                    dot={false}

                    isAnimationActive={false}

                  />


                  <Line

                    type="linear"

                    dataKey="status_transitions"

                    name="Status Transitions"

                    stroke="#a78bfa"

                    strokeWidth={2.5}

                    dot={false}

                    isAnimationActive={false}

                  />


                </LineChart>

              </ResponsiveContainer>

            </div>


            <p className="idb-chart-caption">

              The selected period applies only to the
              daily activity chart. All other statistics
              include the entire incident database.

            </p>

          </section>


          {/* Investigation activity summary */}

          <section className="panel idb-activity-panel">

            <div className="idb-section-heading">

              <h4>Investigation Activity</h4>

              <p>All-time recorded activity</p>

            </div>


            <div className="idb-activity-grid">

              <article className="idb-activity-card">

                <div className="idb-activity-icon">

                  <Users size={22} />

                </div>

                <span>Incidents with Notes</span>

                <strong>

                  {data.activity.incidents_with_notes}

                </strong>

              </article>


              <article className="idb-activity-card">

                <div className="idb-activity-icon">

                  <Activity size={22} />

                </div>

                <span>Status Transitions</span>

                <strong>

                  {data.activity.total_status_transitions}

                </strong>

              </article>


              <article className="idb-activity-card">

                <div className="idb-activity-icon">

                  <Network size={22} />

                </div>

                <span>Unique Linked Events</span>

                <strong>

                  {data.activity.distinct_linked_events}

                </strong>

              </article>


              <article className="idb-activity-card">

                <div className="idb-activity-icon">

                  <Gauge size={22} />

                </div>

                <span>Highest Stored Risk</span>

                <strong>

                  {data.risk.highest_score ?? '—'}

                  {data.risk.highest_score !== null && (

                    <small> / 100</small>

                  )}

                </strong>

              </article>

            </div>

          </section>


          {/* Data scope and limitations */}

          <section className="idb-footer">

            <span>

              Last updated: {formatUtc(data.generated_at)}

            </span>


            <details>

              <summary>Data scope and limitations</summary>

              <ul>

                {data.limitations.map(item => (

                  <li key={item}>

                    {item}

                  </li>

                ))}

              </ul>

            </details>

          </section>


        </>

      )}

    </div>

  )
}