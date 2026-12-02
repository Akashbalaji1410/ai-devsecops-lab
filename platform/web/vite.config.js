import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// Apply copy edits to the existing deployment sources during the Vite build.
function portfolioCopy() {
  const edits = {
    '/src/App.jsx': [['Years of cybersecurity experience stated in resume', 'Years of cybersecurity experience']],
    '/src/components/AssessmentPanel.jsx': [
      ['One Pipeline.', 'One Pipeline'],
      ['Complete Security Visibility.', 'Complete Security Visibility'],
    ],
  };
  return {
    name: 'portfolio-copy',
    enforce: 'pre',
    transform(code, id) {
      const path = id.split('?')[0].replaceAll('\\', '/');
      const changes = Object.entries(edits).find(([suffix]) => path.endsWith(suffix))?.[1];
      if (!changes) return;
      for (const [before, after] of changes) {
        if (code.includes(before)) code = code.replace(before, after);
        else if (!code.includes(after)) this.error('Expected portfolio copy is missing: ' + before);
      }
      return { code, map: null };
    },
  };
}

export default defineConfig({
  plugins: [portfolioCopy(), react()],
  server: { proxy: { '/api': 'http://127.0.0.1:8000' } },
})
