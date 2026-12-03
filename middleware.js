// Proteção por usuário e senha (Basic Auth) para o dashboard da Siciliana.
// As credenciais NÃO ficam no código: são lidas das variáveis de ambiente
// BASIC_AUTH_USER e BASIC_AUTH_PASSWORD configuradas no painel da Vercel.

export const config = {
  matcher: '/:path*',
};

const next = () =>
  new Response(null, { headers: { 'x-middleware-next': '1' } });

const deny = () =>
  new Response('Acesso restrito', {
    status: 401,
    headers: {
      'WWW-Authenticate': 'Basic realm="Siciliana Dashboard", charset="UTF-8"',
      'Cache-Control': 'no-store',
    },
  });

export default function middleware(request) {
  const USER = process.env.BASIC_AUTH_USER;
  const PASS = process.env.BASIC_AUTH_PASSWORD;

  // Se as variáveis não estiverem configuradas, bloqueia tudo (nunca libera por engano).
  if (!USER || !PASS) return deny();

  const header = request.headers.get('authorization') || '';
  const [scheme, encoded] = header.split(' ');
  if (scheme !== 'Basic' || !encoded) return deny();

  let decoded = '';
  try {
    decoded = atob(encoded);
  } catch {
    return deny();
  }

  const sep = decoded.indexOf(':');
  const user = decoded.slice(0, sep);
  const pass = decoded.slice(sep + 1);

  if (sep > -1 && user === USER && pass === PASS) return next();
  return deny();
}
