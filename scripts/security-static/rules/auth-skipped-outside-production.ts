declare const stripe: any;
declare const secret: string;
declare function handle(x: unknown): Response;

export async function webhook(req: Request, body: string) {
  // ruleid: auth-skipped-outside-production
  if (process.env.NODE_ENV !== "production") {
    return handle(await req.json());
  }
  const sig = req.headers.get("stripe-signature");
  const event = stripe.webhooks.constructEvent(body, sig, secret);
  return handle(event);
}

export async function middleware(req: Request) {
  // ruleid: auth-skipped-outside-production
  if (isLocalDev) return NextResponse.next();
  const session = await getSession(req);
  if (!session) return redirect("/login");
  return NextResponse.next();
}

export async function dev(req: Request) {
  // ruleid: auth-skipped-outside-production
  if (process.env.NODE_ENV === "development") return NextResponse.next();
  await verifyToken(req);
  return NextResponse.next();
}

export async function wrapped(req: Request) {
  // ruleid: auth-skipped-outside-production
  if (process.env.NODE_ENV === "production") {
    await verifySignature(req);
  }
  return handle(await req.json());
}

// ---- negatives ---------------------------------------------------------------------------

export function noVerifier() {
  // ok: auth-skipped-outside-production
  if (process.env.NODE_ENV !== "production") { console.log("debug"); }
  // ok: auth-skipped-outside-production
  if (process.env.NODE_ENV !== "production") return;
  doOtherThing();
}

export async function alwaysVerifies(req: Request) {
  await verifySignature(req);
  // ok: auth-skipped-outside-production
  if (process.env.NODE_ENV !== "production") {
    console.log("verified request");
  }
  return handle(await req.json());
}

export async function unrelatedFlag(req: Request, verbose: boolean) {
  // ok: auth-skipped-outside-production
  if (verbose) return handle(1);
  await verifySignature(req);
  return handle(2);
}
