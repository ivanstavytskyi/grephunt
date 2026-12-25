/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Geist Variable", "Geist", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["Geist Mono Variable", "Geist Mono", "ui-monospace", "monospace"],
      },
      // Neutral white, mirroring ARTEX's default shadcn theme (:root / light): every step
      // is fully desaturated — oklch chroma 0 — so the UI carries no hue of its own and
      // severity colours are the only chromatic signal on screen.
      colors: {
        ink: {
          bg: "#ffffff", // oklch(1 0 0) — background
          panel: "#fafafa", // oklch(0.985 0 0) — cards, sidebar
          raised: "#f0f0f0", // oklch(0.97 0 0), nudged darker so hover/active still registers
          line: "#e5e5e5", // oklch(0.922 0 0) — border / input
          text: "#0a0a0a", // oklch(0.145 0 0) — foreground
          muted: "#737373", // oklch(0.556 0 0) — muted-foreground
        },
        // Light-mode primary is a near-black neutral, not a hue: accents read as darkness.
        signal: "#171717", // oklch(0.205 0 0) — primary
      },
    },
  },
  plugins: [],
};
