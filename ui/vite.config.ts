import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  base: "/neosco-launcher/",
  plugins: [react(), tailwindcss()],
  build: { assetsInlineLimit: 0, license: { fileName: "assets/licenses.txt" } },
});
