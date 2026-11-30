// Inventory API for the rescue asset registry (example). Framework-free: each
// route maps a method and path to a handler over an in-memory store.

export type AssetKind = "watercraft" | "equipment";
export type AssetStatus = "ready" | "deployed" | "maintenance";

export interface Asset {
  id: number;
  kind: AssetKind;
  name: string;
  station: string;
  status: AssetStatus;
}

export interface Response {
  status: number;
  body: unknown;
}

export class Inventory {
  private assets = new Map<number, Asset>();
  private nextId = 1;

  list(station?: string): Asset[] {
    return [...this.assets.values()].filter((a) => !station || a.station === station);
  }

  add(input: Omit<Asset, "id" | "status"> & { status?: AssetStatus }): Asset {
    if (!input.name.trim()) throw new Error("name is required");
    if (input.kind !== "watercraft" && input.kind !== "equipment") throw new Error("kind must be watercraft or equipment");
    const asset: Asset = { id: this.nextId++, status: "ready", ...input };
    this.assets.set(asset.id, asset);
    return asset;
  }

  setStatus(id: number, status: AssetStatus): Asset | undefined {
    const a = this.assets.get(id);
    if (a) a.status = status;
    return a;
  }
}

export function handle(inv: Inventory, method: string, path: string, body?: unknown): Response {
  const url = new URL(path, "http://registry.local");
  if (method === "GET" && url.pathname === "/inventory") {
    return { status: 200, body: inv.list(url.searchParams.get("station") ?? undefined) };
  }
  if (method === "POST" && url.pathname === "/inventory") {
    try {
      return { status: 201, body: inv.add(body as Omit<Asset, "id">) };
    } catch (e) {
      return { status: 400, body: { error: (e as Error).message } };
    }
  }
  const m = /^\/inventory\/(\d+)\/status$/.exec(url.pathname);
  if (method === "PUT" && m) {
    const a = inv.setStatus(Number(m[1]), (body as { status: AssetStatus }).status);
    return a ? { status: 200, body: a } : { status: 404, body: { error: "not found" } };
  }
  return { status: 404, body: { error: "not found" } };
}
