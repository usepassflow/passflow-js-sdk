/// <reference types="vitest" />
import { configDefaults, defineConfig } from 'vitest/config'
import path from 'path'
import tsconfigPaths from 'vite-tsconfig-paths'

export default defineConfig({
  plugins: [
    // Ensure tests use the main tsconfig, not the build one
    tsconfigPaths({ projects: ['tsconfig.json'] }),
  ],
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./tests/setup.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'lcov', 'html'],
      include: [
        'lib/services/**/*.ts',
        'lib/passflow.ts',
        'lib/storage/**/*.ts',
        'lib/token/**/*.ts',
        'lib/store.ts',
      ],
      exclude: [
        '**/node_modules/**',
        '**/dist/**',
        '**/tests/**',
        '**/*.test.ts',
        '**/index.ts',
      ],
      thresholds: {
        lines: 70,
        functions: 60, // Lower threshold for functions - passflow.ts has many delegation methods
        branches: 65,
        statements: 70,
      },
    },
    // Type-level tests: `expectTypeOf` checks nothing at run time, so these files also go
    // through tsc on every `pnpm test`.
    typecheck: {
      enabled: true,
      include: ['tests/**/*-types.test.ts'],
      tsconfig: 'tsconfig.json',
    },
    testTimeout: 10000,
    hookTimeout: 10000,
    include: ['**/tests/**/*.test.ts'],
    // Session sandboxes under ai-docs/ hold copies of tests/; never collect them.
    exclude: [...configDefaults.exclude, 'ai-docs/**'],
  },
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './lib'),
    }
  }
})
