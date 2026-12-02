import solid from "@solidjs/vite-plugin"
import tailwindcss from "@tailwindcss/vite"
import { defineConfig } from "vitest/config"

export default defineConfig({
  resolve: { tsconfigPaths: true },
  plugins: [solid(), tailwindcss()],
  build: {
    // The Go server embeds this directory. Each build empties it, and
    // public/.gitkeep, which every build copies in, keeps the placeholder
    // git tracks there.
    outDir: "../server/internal/webui/dist",
    emptyOutDir: true,
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    // vitest turns a CSS module into an empty string unless it is listed
    // here, ?raw included, and the token and style guard tests read the
    // stylesheet's text.
    css: { include: [/\.css\?raw$/] },
  },
})
