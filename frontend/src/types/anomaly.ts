export interface AnomalyFinding {
  metric: string
  event_type: string
  unit: string
  observed_value: number
  baseline_median: number
  upper_threshold: number
  anomaly_score: number
}

export interface AnomalyRecord {
  security_event_id: number
  fingerprint: string
  title: string
  description: string | null
  severity: string
  status: string
  source: string
  source_ip: string | null
  traffic_source: string
  window_start: string
  window_end: string
  baseline_sample_count: number
  findings: AnomalyFinding[]
  detected_at: string
  imported_at: string
}

export interface AnomalyHistory {
  total: number
  offset: number
  limit: number
  items: AnomalyRecord[]
}

export interface AnomalySummary {
  total_anomalies: number
  affected_source_ips: number
  traffic_source_counts: Record<string, number>
  latest_detected_at: string | null
}
