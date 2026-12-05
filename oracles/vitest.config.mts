import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    include: ['**/*.oracle.test.ts'],
    testTimeout: 120_000,
  },
})
