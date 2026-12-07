/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      fontFamily: {
        sans: ['"IBM Plex Sans"', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      colors: {
        soc: {
          bg: '#0B0C0F',
          sidebar: '#101216',
          secondary: '#111318',
          card: '#15181E',
          panel: '#15181E',
          elevated: '#1C2028',
          surface: '#1C2028',
          border: '#232732',
          'border-strong': '#2F3543',
          text: '#ECEEF2',
          'text-secondary': '#9CA3AF',
          'text-muted': '#6B7280',
          accent: '#5E6AD2',
          cyan: '#2DD4BF',
          success: '#34D399',
          warning: '#FBBF24',
          high: '#FB923C',
          critical: '#F43F5E',
        },
      },
      transitionDuration: {
        150: '150ms',
        200: '200ms',
      },
    },
  },
  plugins: [],
}
