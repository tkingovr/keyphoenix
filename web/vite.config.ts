import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  // Files stay separate so that the strict content security policy can allow
  // this site's own files and nothing else.
  build: { assetsInlineLimit: 0, emptyOutDir: true },
  server: { proxy: { '/api': 'http://localhost:8080' } },
})
