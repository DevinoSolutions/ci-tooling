import { GetObjectCommand } from "@aws-sdk/client-s3";
import fs from "node:fs";

declare const s3: any;
declare const ct: string;
declare const p: string;
declare function mimeOf(p: string): string;

export async function GET(req: Request) {
  const obj = await s3.send(new GetObjectCommand({ Bucket: "b", Key: "k" }));
  // ruleid: user-file-served-inline
  return new Response(obj.Body as any, { headers: { "Content-Type": obj.ContentType! } });
}

export const POST = async (req: Request) => {
  const obj = await s3.send(new GetObjectCommand({ Bucket: "b", Key: "k" }));
  // ruleid: user-file-served-inline
  return new NextResponse(obj.Body as any, {
    headers: { "Content-Type": obj.ContentType!, "Content-Disposition": `inline; filename="${ct}"` },
  });
};

export async function PUT(req: Request) {
  const obj = await s3.send(new GetObjectCommand({ Bucket: "b", Key: "k" }));
  // ruleid: user-file-served-inline
  return new Response(obj.Body as any, { headers: { "Content-Disposition": "inline", "Content-Type": ct } });
}

export async function PATCH() {
  const buf = await fs.promises.readFile(p);
  // ruleid: user-file-served-inline
  return new Response(buf, { headers: { "Content-Type": mimeOf(p) } });
}

export async function viaHeaders() {
  const buf = await fs.promises.readFile(p);
  const h = new Headers();
  h.set("Content-Type", ct);
  // ruleid: user-file-served-inline
  return new Response(buf, { headers: h });
}

export function express(req: any, res: any) {
  const s = fs.createReadStream(p);
  res.setHeader("Content-Type", mimeOf(p));
  // ruleid: user-file-served-inline
  s.pipe(res);
}

export function expressSend(req: any, res: any) {
  const data = fs.readFileSync(p);
  res.setHeader("Content-Type", ct);
  // ruleid: user-file-served-inline
  res.send(data);
}

// ---- negatives ---------------------------------------------------------------------------

export async function attachment() {
  const obj = await s3.send(new GetObjectCommand({ Bucket: "b", Key: "k" }));
  // ok: user-file-served-inline
  return new Response(obj.Body as any, {
    headers: { "Content-Type": ct, "Content-Disposition": `attachment; filename="x"`, "X-Content-Type-Options": "nosniff" },
  });
}

export async function literalType() {
  const obj = await s3.send(new GetObjectCommand({ Bucket: "b", Key: "k" }));
  // ok: user-file-served-inline
  return new Response(obj.Body as any, { headers: { "Content-Type": "image/png" } });
}

export async function notFromStorage() {
  const x = JSON.stringify({ a: 1 });
  // ok: user-file-served-inline
  return new Response(x, { headers: { "Content-Type": ct } });
}

export async function headersAttachment() {
  const buf = await fs.promises.readFile(p);
  const h = new Headers();
  h.set("Content-Type", ct);
  h.set("Content-Disposition", "attachment");
  // ok: user-file-served-inline
  return new Response(buf, { headers: h });
}

export function expressAttachment(req: any, res: any) {
  const s = fs.createReadStream(p);
  res.setHeader("Content-Type", mimeOf(p));
  res.setHeader("Content-Disposition", "attachment");
  // ok: user-file-served-inline
  s.pipe(res);
}

export function expressLiteral(req: any, res: any) {
  const s = fs.createReadStream(p);
  res.setHeader("Content-Type", "application/pdf");
  // ok: user-file-served-inline
  s.pipe(res);
}
