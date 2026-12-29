// Supabase Edge Function: verifies Cloudflare Turnstile tokens server-side
// against https://challenges.cloudflare.com/turnstile/v0/siteverify using
// the `TURNSTILE_SECRET_KEY` Supabase secret.

const DEFAULT_BOOKING_URL = 'https://koalendar.com/e/hrelea';
const SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...CORS_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: CORS_HEADERS });
  }

  if (req.method !== 'POST') {
    return jsonResponse(405, { ok: false, error: 'Método no permitido.' });
  }

  const secret = String(Deno.env.get('TURNSTILE_SECRET_KEY') || '').trim();
  if (!secret) {
    return jsonResponse(500, {
      ok: false,
      error: 'Configuración del servidor incompleta (falta TURNSTILE_SECRET_KEY).',
    });
  }

  let body;
  try {
    body = await req.json();
  } catch {
    return jsonResponse(400, { ok: false, error: 'Cuerpo JSON no válido.' });
  }

  const token = typeof body?.token === 'string' ? body.token.trim() : '';
  if (!token || token.length > 4096) {
    return jsonResponse(400, { ok: false, error: 'Token Turnstile no válido o ausente.' });
  }

  const rawBookingUrl = String(Deno.env.get('BOOKING_URL') || '').trim();
  const redirectUrl = /^https:\/\/[^\s]+$/i.test(rawBookingUrl) ? rawBookingUrl : DEFAULT_BOOKING_URL;

  const formData = new URLSearchParams();
  formData.set('secret', secret);
  formData.set('response', token);

  const clientIp =
    req.headers.get('cf-connecting-ip') ||
    (req.headers.get('x-forwarded-for') || '').split(',')[0]?.trim();
  if (clientIp) {
    formData.set('remoteip', clientIp);
  }

  let verifyRes;
  try {
    verifyRes = await fetch(SITEVERIFY_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: formData.toString(),
    });
  } catch {
    return jsonResponse(502, {
      ok: false,
      error: 'No se pudo contactar con el servidor de Cloudflare Turnstile.',
    });
  }

  const result = await verifyRes.json().catch(() => null);
  if (!result || result.success !== true) {
    return jsonResponse(403, {
      ok: false,
      error: 'La verificación de seguridad ha fallado. Por favor, inténtalo de nuevo.',
      codes: Array.isArray(result?.['error-codes']) ? result['error-codes'] : ['verify-failed'],
    });
  }

  return jsonResponse(200, {
    ok: true,
    redirectUrl,
    action: typeof body?.action === 'string' ? body.action.slice(0, 60) : null,
  });
});
