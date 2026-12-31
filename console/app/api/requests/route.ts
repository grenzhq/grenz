import { forwardJson } from "@/lib/grenz";

export const dynamic = "force-dynamic";

export function GET(req: Request): Promise<Response> {
  const asked = new URL(req.url).searchParams;
  const query = new URLSearchParams();
  // Digits only; the proxy clamps the range.
  for (const key of ["limit", "before"]) {
    const value = asked.get(key);
    if (value && /^\d{1,15}$/.test(value)) query.set(key, value);
  }
  return forwardJson(`/console/requests?${query.toString()}`);
}
