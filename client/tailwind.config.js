/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        signal: {
          50: '#f0f7ff',
          100: '#e0effe',
          200: '#bae0fd',
          300: '#7cc7fb',
          400: '#38a8f7',
          500: '#0f8beb',
          600: '#026dc7',
          700: '#0357a1',
          800: '#074a85',
          900: '#0c3f6e',
          950: '#082849',
        },
        quantum: {
          purple: '#8b5cf6',
          teal: '#14b8a6',
          emerald: '#10b981',
          dark: '#0f172a',
          slate: '#1e293b'
        }
      }
    },
  },
  plugins: [],
}

