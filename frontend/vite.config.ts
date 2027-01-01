import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        // UI changes should not invalidate the cached framework and animation libraries.
        manualChunks(id) {
          if (/\/node_modules\/(react|react-dom|scheduler|gsap|lenis|lucide-react)\//.test(id)) {
            return 'vendor'
          }
        },
      },
    },
  },
  server: { proxy: { '/api': 'http://127.0.0.1:8000' } },
  test: { environment: 'jsdom', include: ['src/**/*.test.{ts,tsx}'] },
})
