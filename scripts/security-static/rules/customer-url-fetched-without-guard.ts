import axios from "axios";
import got from "got";
import * as undici from "undici";
import { db } from "./db";

declare const prisma: any;
declare const page: any;
declare function createReadUrl(key: string): Promise<{ url: string }>;
declare const LANDING_URL: string;
declare const navigator: any;
declare class ClipboardItem { constructor(x: any); }
declare function safeFetch(u: string): Promise<Response>;
declare function assertPublicUrl(u: string): string;

// ---- request-derived ---------------------------------------------------------------------

export async function POST(req: Request) {
  const body = await req.json();
  // ruleid: customer-url-fetched-without-guard
  const r = await fetch(body.url);
  return Response.json({ ok: r.ok });
}

export async function GET(request: Request) {
  const u = new URL(request.url).searchParams.get("target");
  // ruleid: customer-url-fetched-without-guard
  await fetch(u!);
  const { searchParams } = new URL(request.url);
  const t = searchParams.get("callbackUrl");
  // ruleid: customer-url-fetched-without-guard
  await axios.get(t!);
  return new Response("ok");
}

export function handler(req: any, res: any) {
  // ruleid: customer-url-fetched-without-guard
  got(req.body.website);
  // ruleid: customer-url-fetched-without-guard
  undici.request(req.query.url);
  // ruleid: customer-url-fetched-without-guard
  page.goto(req.body.webhookUrl);
  // ruleid: customer-url-fetched-without-guard
  axios({ url: req.params.image, method: "GET" });
  // ruleid: customer-url-fetched-without-guard
  axios.request({ url: req.body.imageUrl });
  const { url } = req.body;
  // ruleid: customer-url-fetched-without-guard
  fetch(`${url}/health`);
  res.end();
}

// ---- stored record -----------------------------------------------------------------------

export async function sync(id: string) {
  const site = await prisma.site.findUnique({ where: { id } });
  // ruleid: stored-url-fetched-without-guard
  await fetch(site.website);
  // ruleid: stored-url-fetched-without-guard
  await fetch(site.webhookUrl, { method: "POST" });
  const hook = await db.query.hooks.findFirst();
  // ruleid: stored-url-fetched-without-guard
  await axios.post(hook!.callbackUrl, {});
  const rows = await ctx.db.site.findMany();
  // ruleid: stored-url-fetched-without-guard
  await fetch(rows[0].imageUrl);
}

// ---- negatives ---------------------------------------------------------------------------

export async function negatives(req: any, id: string) {
  // ok: customer-url-fetched-without-guard
  await fetch("https://api.example.com/v1/things");
  // ok: customer-url-fetched-without-guard
  await fetch(process.env.INTERNAL_API_URL!);
  const body = await req.json();
  // ok: customer-url-fetched-without-guard
  await safeFetch(body.url);
  const site = await prisma.site.findUnique({ where: { id } });
  // ok: stored-url-fetched-without-guard
  await fetch(`https://api.example.com/sites/${site.id}`);
  // ok: stored-url-fetched-without-guard
  await fetch(process.env.INTERNAL_API_URL!);
  // A nested call that is not a record read is not a source of stored data.
  const markdownUrl = "/docs/page.md";
  await navigator.clipboard.write([
    new ClipboardItem({
      // ok: stored-url-fetched-without-guard
      "text/plain": fetch(markdownUrl).then((r) => r.text()),
    }),
  ]);
  const attachment = await prisma.attachment.findUnique({ where: { id } });
  const { url: readUrl } = await createReadUrl(attachment.fileKey);
  // ok: stored-url-fetched-without-guard
  await fetch(readUrl, { cache: "no-store" });
  const found = [1, 2].find((n) => n > 1);
  const cache = new Map<string, string>();
  const cachedUrl = cache.get("k");
  // ok: stored-url-fetched-without-guard
  await fetch(cachedUrl!);
  // ok: stored-url-fetched-without-guard
  await page.goto(`${LANDING_URL}${found}`);
  // ok: customer-url-fetched-without-guard
  await fetch("https://api.example.com/search?q=" + encodeURIComponent(body.q));
}
