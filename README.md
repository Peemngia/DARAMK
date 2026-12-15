# Site (Netlify static page + Netlify Function `/api/*`)
- Admin password: edit ADMIN_PASSWORD in netlify/functions/api.mjs, then change it from the admin panel (Security tab).
- AI assistant (Google Gemini): admin panel -> AI tab -> paste a Gemini API key. The key stays on the server (Netlify Blobs).
  Optional alternatives: GEMINI_API_KEY constant in api.mjs or a GEMINI_API_KEY environment variable.
- Keep the repo Private.
