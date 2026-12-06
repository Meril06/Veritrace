/** @type {import('tailwindcss').Config} */
// Patchwork-style dark system (Stitch export): tonal surfaces, mint primary, amber for attention.
// The old token names (paper, ink, blue, sky, mist, clay, line) still exist so every page keeps working;
// they now point at the new palette. New code should prefer the `s0..s5`, `on`, `pri`, `acc` names.
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  safelist: ["btn-paper", "btn-sky", "btn-clay", "btn-primary", "btn-secondary", "tile-paper", "tile-blue", "tile-sky", "tile-mist", "tile-clay"],
  theme: {
    borderRadius: { none: "0", sm: "4px", DEFAULT: "8px", md: "12px", lg: "16px", xl: "24px", "2xl": "28px", full: "9999px" },
    boxShadow: {
      none: "none",
      sm: "0 1px 2px rgba(0,0,0,.35)",
      DEFAULT: "0 1px 2px rgba(0,0,0,.35), 0 8px 24px -12px rgba(0,0,0,.55)",
      lg: "0 2px 4px rgba(0,0,0,.4), 0 24px 48px -20px rgba(0,0,0,.7)",
      ring: "0 0 0 1px rgba(139,214,182,.45)",
    },
    colors: {
      transparent: "transparent",
      current: "currentColor",
      white: "#fff",
      // surfaces, darkest to lightest
      s0: "#0E0E0D", s1: "#131412", s2: "#1B1C1A", s3: "#1F201E", s4: "#2A2A28", s5: "#343533",
      on: "#E4E2DF", "on-var": "#BEC9C2", outline: "#89938D", "outline-var": "#3F4944",
      pri: "#8BD6B6", "on-pri": "#003828", "pri-c": "#065F46", "on-pri-c": "#8BD6B7",
      acc: "#D97706", "on-acc": "#2A2A2A", "acc-soft": "#FFB77D",
      err: "#FFB4AB", "err-c": "#93000A", "on-err-c": "#FFDAD6",
      ok: "#BCFFE1", "on-ok": "#002116", "ok-c": "#00513B",
      // legacy names
      blue: "#8BD6B6",
      sky: "#5E9482",
      mist: "#1F201E",
      clay: "#D97706",
      paper: "#131412",
      ink: "#E4E2DF",
      "clay-tint": "#33260F",
      line: "#3F4944",
    },
    extend: {
      fontFamily: {
        serif: ['"Bricolage Grotesque Variable"', '"Bricolage Grotesque"', "system-ui", "sans-serif"],
        display: ['"Bricolage Grotesque Variable"', '"Bricolage Grotesque"', "system-ui", "sans-serif"],
        sans: ['"Work Sans"', "system-ui", "sans-serif"],
        mono: ['"Fira Code"', "ui-monospace", "monospace"],
      },
      keyframes: {
        "fade-up": { from: { opacity: 0, transform: "translateY(14px)" }, to: { opacity: 1, transform: "none" } },
        marquee: { from: { transform: "translateX(0)" }, to: { transform: "translateX(-50%)" } },
      },
      animation: { "fade-up": "fade-up .5s cubic-bezier(.2,0,0,1) both", marquee: "marquee 40s linear infinite" },
      transitionTimingFunction: { surface: "cubic-bezier(0.2, 0, 0, 1)" },
    },
  },
  plugins: [],
};
