import { NextRequest, NextResponse } from 'next/server';
import { verifySessionToken } from '@/lib/sessionToken';
import { SESSION_COOKIE_NAME } from '@/lib/session';

const PUBLIC_API_PREFIXES = ['/api/auth/login', '/api/public/'];
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function isPublicApi(pathname: string): boolean {
  return PUBLIC_API_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  // CSRF mitigation: for cookie-authenticated, state-changing admin API
  // calls, require the request to have actually originated from this app.
  if (
    MUTATING_METHODS.has(request.method) &&
    pathname.startsWith('/api/') &&
    !isPublicApi(pathname)
  ) {
    const origin = request.headers.get('origin');
    if (origin && origin !== request.nextUrl.origin) {
      return NextResponse.json({ error: 'Cross-origin request rejected' }, { status: 403 });
    }
  }

  const isAdminApi = pathname.startsWith('/api/') && !isPublicApi(pathname);
  const isAdminPage = pathname.startsWith('/admin');

  if (!isAdminApi && !isAdminPage) {
    return NextResponse.next();
  }

  const token = request.cookies.get(SESSION_COOKIE_NAME)?.value;
  const claims = token ? await verifySessionToken(token) : null;

  if (!claims) {
    if (isAdminApi) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
    }
    const loginUrl = new URL('/login', request.url);
    loginUrl.searchParams.set('next', pathname);
    return NextResponse.redirect(loginUrl);
  }

  // Never trust client-supplied values for these headers: strip whatever
  // the request came in with before stamping the verified identity.
  const requestHeaders = new Headers(request.headers);
  requestHeaders.delete('x-admin-id');
  requestHeaders.delete('x-admin-role');
  requestHeaders.set('x-admin-id', claims.adminId);
  requestHeaders.set('x-admin-role', claims.role);

  return NextResponse.next({ request: { headers: requestHeaders } });
}

export const config = {
  matcher: ['/admin/:path*', '/api/:path*'],
};
