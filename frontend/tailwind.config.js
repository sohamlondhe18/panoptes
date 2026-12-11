/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ["class"],
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: "var(--soc-bg)",
          sidebar: "var(--soc-sidebar)",
          card: "var(--soc-card)",
          border: "var(--soc-border)",
          primary: "var(--soc-primary)",
          secondary: "var(--soc-secondary)",
          success: "var(--soc-success)",
          warning: "var(--soc-warning)",
          danger: "var(--soc-danger)",
          text: "var(--soc-text)",
          muted: "var(--soc-muted)",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
