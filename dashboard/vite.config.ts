import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'

export default defineConfig(({ mode }) => {
  const { DASHBOARD_API_ORIGIN = 'http://127.0.0.1:8090' } = loadEnv(mode, '.', 'DASHBOARD_')
  const proxy = { '/api/dashboard': { target: DASHBOARD_API_ORIGIN, changeOrigin: true } }
  return {
    plugins: [react()],
    server: { host: '127.0.0.1', port: 5173, strictPort: true, cors: false, proxy },
    preview: { host: '127.0.0.1', port: 4173, strictPort: true, cors: false, proxy },
  }
})
