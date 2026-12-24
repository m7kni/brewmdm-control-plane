import { cpSync, existsSync, linkSync, mkdirSync, readdirSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig, type BuildOptions } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

const testCacheRoot = process.env.BREWMDM_VITE_TEST_CACHE_ROOT
const testCacheSeed = process.env.BREWMDM_VITE_TEST_CACHE_SEED

function resolveTestCacheDir(root: string, seed: string | undefined): string {
  const cacheDir = join(root, String(process.pid))
  const depsDir = join(cacheDir, 'deps')
  if (
    seed &&
    !existsSync(depsDir) &&
    existsSync(join(seed, '_metadata.json'))
  ) {
    mkdirSync(depsDir, { recursive: true })
    for (const entry of readdirSync(seed)) {
      const from = join(seed, entry)
      const to = join(depsDir, entry)
      try {
        linkSync(from, to)
      } catch {
        cpSync(from, to)
      }
    }
  }
  return cacheDir
}

// The binary serves the same document at /enrol. Keep the document URL in
// development and preview too, so invitation fragments and returns stay put.
function rewriteEnrolmentDocument(
  request: IncomingMessage,
  _response: ServerResponse,
  next: () => void,
) {
  if (request.method === 'GET' || request.method === 'HEAD') {
    request.url = request.url?.replace(/^\/enrol(?=\?|$)/u, '/enrol.html')
  }
  next()
}

export default defineConfig(({ mode }) => ({
  plugins: [
    react(),
    tailwindcss(),
    {
      name: 'enrolment-document',
      configureServer: (server) => {
        server.middlewares.use(rewriteEnrolmentDocument)
      },
      configurePreviewServer: (server) => {
        server.middlewares.use(rewriteEnrolmentDocument)
      },
    },
  ],
  ...(mode === 'enrolment' ? { publicDir: false } : {}),
  base: '/',
  ...(testCacheRoot
    ? {
        cacheDir: resolveTestCacheDir(testCacheRoot, testCacheSeed),
        // Unit tests run in parallel under run-unit-tests.mjs; without ws: false,
        // Vite 8 still opens its WebSocket server on port 24678 even with hmr: false.
        server: { ws: false, hmr: false },
      }
    : {}),
  build: {
    outDir: '../internal/webui/dist',
    ...(mode === 'enrolment'
      ? ({
          // This separate build cannot share a chunk with the console. The
          // binary serves only the named document, script, style and fonts.
          emptyOutDir: false,
          assetsInlineLimit: 0,
          cssCodeSplit: false,
          modulePreload: false,
          rolldownOptions: {
            input: fileURLToPath(new URL('./enrol.html', import.meta.url)),
            output: {
              codeSplitting: false,
              entryFileNames: 'enrol-assets/portal.js',
              assetFileNames: (asset) =>
                asset.names.some((name) => name.endsWith('.css'))
                  ? 'enrol-assets/portal.css'
                  : 'enrol-assets/[name][extname]',
            },
          },
        } satisfies BuildOptions)
      : {
          emptyOutDir: true,
          rolldownOptions: {
            output: {
              // Pin the split: automatic splitting changed between Vite 8.3
              // and 8.4 and folded these modules into the console entry.
              codeSplitting: {
                groups: [
                  {
                    // The admin client group takes its dependencies with
                    // it. These are also needed before sign-in.
                    name: 'api-errors',
                    test: /[\\/]src[\\/]lib[\\/](console-api-error|csrf-cookie|session-signal)\.ts$/,
                    priority: 30,
                  },
                  {
                    name: 'admin-api',
                    test: /[\\/]src[\\/]admin-api\.ts$/,
                    priority: 20,
                  },
                  {
                    name: 'components',
                    // The target picker imports the admin client, so it stays
                    // with the pages that use it.
                    test: /[\\/]src[\\/]components[\\/](?!target-picker\.)/,
                    priority: 10,
                  },
                ],
              },
            },
          },
        }),
  },
}))
