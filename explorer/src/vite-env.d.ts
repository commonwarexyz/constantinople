/// <reference types="vite/client" />

interface ImportMetaEnv {
    readonly VITE_INDEXER_URL?: string;
    readonly VITE_SIMPLEX_VERIFICATION_MATERIAL?: string;
    readonly VITE_SIMPLEX_CONSENSUS_DOMAIN?: string;
}

interface ImportMeta {
    readonly env: ImportMetaEnv;
}
