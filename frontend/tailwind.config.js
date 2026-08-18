/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        cyber: {
          dark: '#0B0F19',
          card: '#111827',
          border: '#1F2937',
          accent: '#06B6D4',
          neon: '#22D3EE',
          low: '#10B981',
          suspicious: '#F59E0B',
          high: '#EF4444',
        }
      }
    },
  },
  plugins: [],
}
