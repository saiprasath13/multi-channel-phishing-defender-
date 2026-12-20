const configuredUrl = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'

export const API_URL = configuredUrl.replace(/\/$/, '')

export function getToken() {
  return localStorage.getItem('mcpd_token')
}

async function request(path, options = {}) {
  const token = getToken()
  const headers = { ...(options.headers || {}) }
  if (!(options.body instanceof FormData)) headers['Content-Type'] = 'application/json'
  if (token) headers.Authorization = `Bearer ${token}`

  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 30000)
  try {
    const response = await fetch(`${API_URL}${path}`, {
      ...options,
      headers,
      signal: controller.signal,
    })
    const text = await response.text()
    let data = {}
    try { data = text ? JSON.parse(text) : {} } catch { data = { detail: 'The server returned malformed data.' } }
    if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`)
    return data
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('The request timed out.')
    if (error.message === 'Failed to fetch') throw new Error('Cannot reach the MCPD backend.')
    throw error
  } finally {
    clearTimeout(timeout)
  }
}

export const api = {
  health: () => request('/health'),
  register: (body) => request('/auth/register', { method: 'POST', body: JSON.stringify(body) }),
  login: (body) => request('/auth/login', { method: 'POST', body: JSON.stringify(body) }),
  me: () => request('/auth/me'),
  analyzeUrl: (url, channel = 'url') => request('/analyze-url', { method: 'POST', body: JSON.stringify({ url, channel }) }),
  analyzeMessage: (message) => request('/analyze-message', { method: 'POST', body: JSON.stringify({ message }) }),
  saveScan: (body) => request('/scans', { method: 'POST', body: JSON.stringify(body) }),
  scans: (status) => request(`/scans${status ? `?status=${encodeURIComponent(status)}` : ''}`),
  deleteScan: (id) => request(`/scans/${id}`, { method: 'DELETE' }),
  extractQr: (file) => {
    const form = new FormData()
    form.append('file', file)
    return request('/extract-qr', { method: 'POST', body: form })
  },
  extractScreenshot: (file) => {
    const form = new FormData()
    form.append('file', file)
    return request('/extract-screenshot', { method: 'POST', body: form })
  },
}
