import { defineConfig, loadEnv } from 'vite'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, process.cwd(), 'VITE_')
  // On a hosted build (Vercel/CI) a missing API URL would silently ship a site
  // that calls localhost — fail the build instead.
  if (command === 'build' && (process.env.VERCEL || process.env.CI) && !env.VITE_API_BASE_URL) {
    throw new Error('VITE_API_BASE_URL must be set for production builds (e.g. https://phishcatcher-backend.onrender.com)')
  }

  return {
    plugins: [
      tailwindcss(),
    ],
  }
})
