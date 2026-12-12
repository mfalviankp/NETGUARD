import axios from 'axios'

export interface HealthResponse {
  status: string
  service: string
  version: string
  environment: string
  timestamp: string
}

export interface SystemInfo {
  application: string
  version: string
  modules: Record<string, string>
  response_mode: string
}

const api = axios.create({
  baseURL: '/api',
  timeout: 5000,
  headers: {
    'Content-Type': 'application/json',
  },
})

export const getHealth = async (): Promise<HealthResponse> => {
  const response = await api.get<HealthResponse>('/health')
  return response.data
}

export const getSystemInfo = async (): Promise<SystemInfo> => {
  const response = await api.get<SystemInfo>('/system/info')
  return response.data
}

export default api