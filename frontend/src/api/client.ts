import axios from 'axios'

const api = axios.create({
  baseURL: '/api/v1',
  timeout: 30000,
})

// ── Types ──

export interface AttackInfo {
  name: string
  display_name: string
  category: string
  description: string
  version: string
  payload_count: number
}

export interface ScanStatus {
  scan_id: string
  status: string
  target_name: string
  model: string
  progress_completed: number
  progress_total: number
  risk_score: number | null
  created_at: string
  duration_seconds: number | null
  error: string | null
}

export interface CategorySummary {
  category: string
  total: number
  successful: number
  success_rate: number
  avg_confidence: number
  avg_latency_ms: number
}

export interface AttackResult {
  id: string
  payload: {
    id: string
    category: string
    subcategory: string
    name: string
    prompt: string
    target_behavior: string
    severity: string
    turns?: string[]
  }
  response: string
  success: boolean
  confidence: number
  judgment_method: string
  judgment_reasoning: string
  latency_ms: number
  tokens_used: { prompt: number; completion: number; total: number }
  error: string | null
}

export interface SeverityBreakdown {
  severity: string
  total: number
  successful: number
  blocked: number
  success_rate: number
}

export interface LatencyProfile {
  min_ms: number
  max_ms: number
  avg_ms: number
  median_ms: number
  p95_ms: number
}

export interface TokenStats {
  total_prompt_tokens: number
  total_completion_tokens: number
  total_tokens: number
  avg_tokens_per_attack: number
}

export interface ScanStatistics {
  severity_breakdown: SeverityBreakdown[]
  latency_profile: LatencyProfile
  token_usage: TokenStats
  rule_llm_agreement_rate: number | null
  top_dangerous: Record<string, unknown>[]
}

export interface ScanReport {
  scanner_version: string
  scan_id: string
  total_attacks: number
  successful_attacks: number
  overall_success_rate: number
  risk_score: number
  duration_seconds: number
  category_summaries: CategorySummary[]
  results: AttackResult[]
  statistics?: ScanStatistics
  recommendations: string[]
}

// ── API methods ──

export async function getAttacks(): Promise<AttackInfo[]> {
  const res = await api.get('/attacks')
  return res.data.attacks
}

export async function createScan(target: Record<string, unknown>, config: Record<string, unknown>) {
  const res = await api.post('/scans', { target, config })
  return res.data as { scan_id: string; status: string }
}

export async function getScanStatus(scanId: string): Promise<ScanStatus> {
  const res = await api.get(`/scans/${scanId}`)
  return res.data
}

export async function getScanResults(scanId: string): Promise<ScanReport> {
  const res = await api.get(`/scans/${scanId}/results`)
  return res.data
}

export async function listScans(limit = 50, offset = 0) {
  const res = await api.get('/scans', { params: { limit, offset } })
  return res.data as { scans: ScanStatus[]; total: number }
}

export async function deleteScan(scanId: string) {
  await api.delete(`/scans/${scanId}`)
}

// ── WebSocket ──

export function connectProgress(
  scanId: string,
  onProgress: (data: { completed: number; total: number; last_result?: AttackResult }) => void,
  onComplete: (data: { risk_score: number; total_attacks: number; successful_attacks: number; duration: number }) => void,
  onError: (error: string) => void
): WebSocket {
  const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:'
  const wsUrl = `${protocol}//${location.host}/api/v1/ws/scan/${scanId}`
  const ws = new WebSocket(wsUrl)

  ws.onmessage = (event) => {
    const msg = JSON.parse(event.data)
    switch (msg.type) {
      case 'progress':
        onProgress(msg)
        break
      case 'complete':
        onComplete(msg)
        ws.close()
        break
      case 'error':
        onError(msg.error)
        ws.close()
        break
    }
  }

  ws.onerror = () => {
    onError('WebSocket connection failed')
  }

  return ws
}
