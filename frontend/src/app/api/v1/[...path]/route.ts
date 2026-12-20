import { NextResponse, type NextRequest } from "next/server";
import { apiBase, currentToken } from "@/lib/session";

/**
 * Same-origin proxy to the Praman API. The bearer token lives in an httpOnly cookie, so the
 * browser never sees it; the API still validates it and enforces roles on every request.
 */
async function forward(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  const token = await currentToken();
  if (!token) return NextResponse.json({ detail: "authentication required" }, { status: 401 });
  const { path } = await context.params;
  const target = `${apiBase()}/api/v1/${path.map(encodeURIComponent).join("/")}${request.nextUrl.search}`;
  const hasBody = !["GET", "HEAD"].includes(request.method);
  let upstream: Response;
  try {
    upstream = await fetch(target, {
      method: request.method,
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: request.headers.get("accept") ?? "application/json",
        ...(hasBody ? { "Content-Type": "application/json" } : {}),
      },
      body: hasBody ? await request.text() : undefined,
      cache: "no-store",
    });
  } catch {
    return NextResponse.json({ detail: "the Praman API is unreachable" }, { status: 502 });
  }
  const headers = new Headers();
  for (const name of ["content-type", "content-disposition"]) {
    const value = upstream.headers.get(name);
    if (value) headers.set(name, value);
  }
  return new NextResponse(upstream.body, { status: upstream.status, headers });
}

export { forward as GET, forward as POST };
