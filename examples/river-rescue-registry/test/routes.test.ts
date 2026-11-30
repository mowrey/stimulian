import assert from "node:assert/strict";
import { test } from "node:test";
import { handle, Inventory } from "../src/routes.ts";

test("POST then GET /inventory", () => {
  const inv = new Inventory();
  const created = handle(inv, "POST", "/inventory", { kind: "watercraft", name: "Jon boat 1", station: "Elizabethtown" });
  assert.equal(created.status, 201);
  handle(inv, "POST", "/inventory", { kind: "equipment", name: "Throw bag", station: "Rosiclare" });
  assert.equal((handle(inv, "GET", "/inventory").body as unknown[]).length, 2);
  assert.deepEqual(handle(inv, "GET", "/inventory?station=Rosiclare").body, [
    { id: 2, kind: "equipment", name: "Throw bag", station: "Rosiclare", status: "ready" },
  ]);
});

test("bad input and unknown routes", () => {
  const inv = new Inventory();
  assert.equal(handle(inv, "POST", "/inventory", { kind: "car", name: "x", station: "y" }).status, 400);
  assert.equal(handle(inv, "PUT", "/inventory/9/status", { status: "deployed" }).status, 404);
  assert.equal(handle(inv, "DELETE", "/inventory").status, 404);
});

test("PUT /inventory/:id/status", () => {
  const inv = new Inventory();
  handle(inv, "POST", "/inventory", { kind: "watercraft", name: "Jon boat 1", station: "Elizabethtown" });
  const r = handle(inv, "PUT", "/inventory/1/status", { status: "deployed" });
  assert.equal(r.status, 200);
  assert.equal((r.body as { status: string }).status, "deployed");
});
