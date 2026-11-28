/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  // tile-<tone> is built from a prop, so Tailwind cannot see it in the source.
  safelist: ["btn-paper", "btn-sky", "btn-clay", "btn-primary", "btn-secondary", "tile-paper", "tile-blue", "tile-sky", "tile-mist", "tile-clay"],
  theme: {
    // Flat, square-ish UI: one small radius, no shadows (docs/ui-system.md).
    borderRadius: { none: "0", DEFAULT: "4px" },
    boxShadow: { none: "none" },
    colors: {
      transparent: "transparent",
      current: "currentColor",
      blue: "#2A6F97",
      sky: "#89C2D9",
      mist: "#D0E2E8",
      clay: "#C17C5A",
      paper: "#FAF3E0",
      ink: "#14303F",
      "clay-tint": "#F1DDD2",
      line: "#B7CDD6",
    },
    extend: {
      fontFamily: {
        serif: ['"Source Serif 4"', "Georgia", "serif"],
        sans: ['"IBM Plex Sans"', "system-ui", "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "monospace"],
      },
    },
  },
  plugins: [],
};
