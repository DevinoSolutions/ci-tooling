import { NextResponse } from "next/server";

export async function GET(req: Request) {
  const res = new NextResponse("<html></html>");
  // ruleid: csp-header-in-route-handler
  res.headers.set("Content-Security-Policy", "default-src 'self'");
  return res;
}

export async function POST() {
  // ruleid: csp-header-in-route-handler
  return new Response("x", { headers: { "Content-Security-Policy": "default-src 'none'" } });
}

export async function PUT() {
  const h = new Headers();
  // ruleid: csp-header-in-route-handler
  h.append("content-security-policy", "sandbox");
  return new Response("x", { headers: h });
}

export async function DELETE() {
  // ok: csp-header-in-route-handler
  return new Response("x", { headers: { "Content-Type": "text/plain", "X-Content-Type-Options": "nosniff" } });
}

// A helper that is not a route handler: not reported (the rule is about route handlers).
export function buildCsp() {
  // ok: csp-header-in-route-handler
  return new Headers({ "Content-Security-Policy": "default-src 'self'" });
}
