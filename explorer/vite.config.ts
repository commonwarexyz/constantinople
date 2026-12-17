import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'node:url';

// https://vite.dev/config/
export default defineConfig({
    plugins: [react()],
    optimizeDeps: {
        exclude: ['@exowarexyz/qmdb'],
    },
    server: {
        port: 5173,
        strictPort: false,
        // The linked QMDB package loads its Wasm module from its distribution directory.
        fs: {
            allow: [
                fileURLToPath(new URL('.', import.meta.url)),
                fileURLToPath(new URL('.', import.meta.resolve('@exowarexyz/qmdb'))),
            ],
        },
    },
});
