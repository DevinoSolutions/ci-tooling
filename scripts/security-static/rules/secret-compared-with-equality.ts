export function check(req: Request, provided: string, header: string | null) {
  // ruleid: secret-compared-with-equality
  if (provided === process.env.API_SECRET) return true;
  // ruleid: secret-compared-with-equality
  if (provided !== process.env.CRON_TOKEN) return false;
  // ruleid: secret-compared-with-equality
  if (process.env.ADMIN_PASSWORD == provided) return true;
  // ruleid: secret-compared-with-equality
  if (req.headers.get("x-api-key") !== process.env.INTERNAL_API_KEY) return false;
  // ruleid: secret-compared-with-equality
  if (header != process.env.WEBHOOK_SECRET) return false;
  // ruleid: secret-compared-with-equality
  if (req.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) return false;
  // ruleid: secret-compared-with-equality
  if (header === "Bearer " + process.env.CRON_SECRET) return true;

  // ok: secret-compared-with-equality
  if (process.env.NODE_ENV === "production") return true;
  // ok: secret-compared-with-equality
  if (process.env.API_KEY === undefined) return false;
  // ok: secret-compared-with-equality
  if (process.env.API_KEY !== undefined) return false;
  // ok: secret-compared-with-equality
  if (process.env.FEATURE_KEY_ROTATION === "true") return true;
  // ok: secret-compared-with-equality
  if (provided === process.env.NEXT_PUBLIC_POSTHOG_KEY) return true;
  // ok: secret-compared-with-equality
  if (!process.env.API_SECRET) return false;
  // ok: secret-compared-with-equality
  if (provided === process.env.DATABASE_URL) return true;
  return false;
}
