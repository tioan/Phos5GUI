/// <reference types="vite/client" />

/** True in a Windows build (`TAURI_ENV_PLATFORM=windows`), see vite.config.ts. */
declare const __WINDOWS__: boolean;

/** False in a Windows build: no Wi-Fi or BLE features there, see vite.config.ts. */
declare const __WIRELESS__: boolean;
