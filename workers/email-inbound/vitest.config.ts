import { cloudflareTest } from '@cloudflare/vitest-plugin'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [
    cloudflareTest({
      miniflare: {
        bindings: {
          INBOUND_READ_TOKEN: 'test-read-token',
          // Keep the Durable Objects' own trace export off: the suite must never reach the network.
          // test/telemetry.test.ts passes an explicit endpoint to the handlers it exercises.
          OTLP_EXPORT_ENDPOINT: '',
        },
      },
      wrangler: {
        configPath: './wrangler.jsonc',
      },
    }),
  ],
})
