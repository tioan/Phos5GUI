import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// @ts-expect-error process is a nodejs global
const host = process.env.TAURI_DEV_HOST;

// https://vite.dev/config/
export default defineConfig(async () => ({
  plugins: [react(), tailwindcss()],

  // Build-time platform flags. The Tauri CLI sets TAURI_ENV_PLATFORM for the
  // frontend build ("windows", "darwin", "linux", ...); code behind a false
  // flag is dropped from the bundle.
  define: {
    // @ts-expect-error process is a nodejs global
    __WINDOWS__: JSON.stringify(process.env.TAURI_ENV_PLATFORM === "windows"),
    // Wi-Fi and BLE (BWM dialogs) exist on macOS and Linux only.
    // @ts-expect-error process is a nodejs global
    __WIRELESS__: JSON.stringify(process.env.TAURI_ENV_PLATFORM !== "windows"),
  },

  // Vite options tailored for Tauri development and only applied in `tauri dev` or `tauri build`
  //
  // 1. prevent Vite from obscuring rust errors
  clearScreen: false,
  // 2. tauri expects a fixed port, fail if that port is not available
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host
      ? {
          protocol: "ws",
          host,
          port: 1421,
        }
      : undefined,
    watch: {
      // 3. tell Vite to ignore watching `src-tauri`
      ignored: ["**/src-tauri/**"],
    },
  },
}));
