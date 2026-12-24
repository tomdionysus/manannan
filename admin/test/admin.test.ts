//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// The built plugin in a real browser, mounted by a console on another origin as Tir Admin's
// plugins.md has it, against the stand-in node: what each screen asks the admin API, and what it
// offers a caller by their scopes.

import { readFileSync } from "node:fs";
import { type Browser, type BrowserContext, chromium, type Page } from "playwright";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { ADMIN, BASE_PATH, KEYS, READ, RECORDS, SECRET, startStand, TOKEN } from "./stand.ts";

type Stand = { manifest: { contract: number; version: string; entry: string }; contract: number; root: ShadowRoot; asked: { acr?: string; maxAge?: number }[]; undo: () => void };
declare global {
	interface Window {
		stand: Stand;
	}
}

let stand: Awaited<ReturnType<typeof startStand>>;
let browser: Browser;
let context: BrowserContext;
let page: Page;
let faults: string[];

beforeAll(async () => {
	stand = await startStand();
	browser = await chromium.launch();
}, 60_000);

afterAll(async () => {
	await browser?.close();
	await stand?.stop();
});

beforeEach(async () => {
	stand.reset();
	context = await browser.newContext();
	page = await context.newPage();
	page.setDefaultTimeout(5_000);
	faults = [];
	page.on("pageerror", error => faults.push(String(error)));
});

afterEach(async () => {
	await context.close();
	expect(faults).toEqual([]);
});

const open = async (path = "") => {
	await page.goto(`${stand.console}${BASE_PATH}${path}`);
	await page.waitForFunction(() => window.stand !== undefined);
};
const table = (name: string) => page.getByRole("table", { name, exact: true });
const writes = () => stand.service.seen.filter(each => each.method !== "GET");
const ZONE = "/zones/example.com.";

describe("the plugin", () => {
	it("is named by its manifest, with this release and a file name of its content", async () => {
		await open();
		const { manifest, contract } = await page.evaluate(() => ({ manifest: window.stand.manifest, contract: window.stand.contract }));
		const release = /^project\(Manannan VERSION (\d+\.\d+\.\d+)/m.exec(readFileSync(new URL("../../CMakeLists.txt", import.meta.url), "utf8"))?.[1];
		expect(contract).toBe(1);
		expect(manifest).toEqual({ contract: 1, version: release, entry: expect.stringMatching(/^\/admin\/plugin-[\w-]{8,}\.js$/) });
	});

	it("draws the overview, asking the node with the console's token alone", async () => {
		await open();
		await page.getByRole("region", { name: "This node", exact: true }).getByText("0.6.0", { exact: true }).waitFor();
		expect(new Set(stand.service.seen.map(each => each.authorization))).toEqual(new Set([`Bearer ${TOKEN}`]));
	});

	it("shows no section whose scope the caller lacks", async () => {
		stand.service.scopes = [];
		await open();
		await page.getByRole("link", { name: "Overview", exact: true }).waitFor();
		expect(await page.getByRole("link", { name: "Zones", exact: true }).count()).toBe(0);
	});

	it("keeps every address under the console's base path, from the zones to a zone", async () => {
		await open("/zones");
		await table("Zones").getByRole("link", { name: "example.com.", exact: true }).click();
		await table("Record sets").getByRole("row", { name: /www\.example\.com\./ }).waitFor();
		expect(new URL(page.url()).pathname).toBe(`${BASE_PATH}${ZONE}`);
	});

	it("asks the node for a list in the order a column is sorted by", async () => {
		await open("/zones");
		await table("Zones").getByRole("row", { name: /example\.com\./ }).waitFor();
		await table("Zones").getByRole("button", { name: "Zone", exact: true }).click();
		await expect.poll(() => stand.service.seen.some(each => each.path === "/api/v1/zones?sort=name")).toBe(true);
	});

	it("offers a reader no change", async () => {
		await open(ZONE);
		await table("Record sets").getByRole("row", { name: /www\.example\.com\./ }).waitFor();
		await table("Update keys").getByRole("row", { name: /acme\.example\.com\./ }).waitFor();
		expect(await page.getByRole("button", { name: /^(Write|Delete|Make key|Delete zone|Roll)$/ }).count()).toBe(0);
	});

	it("asks the console to sign on again on a 401, at the level and age the node names", async () => {
		stand.service.refusal = 'Bearer error="insufficient_user_authentication", acr_values="urn:lugh:acr:phr", max_age="300"';
		await open();
		await page.waitForFunction(() => window.stand.asked.length > 0);
		expect(await page.evaluate(() => window.stand.asked[0])).toEqual({ acr: "urn:lugh:acr:phr", maxAge: 300 });
	});

	it("leaves nothing drawn once taken away", async () => {
		await open();
		await page.getByRole("link", { name: "Overview", exact: true }).waitFor();
		await page.evaluate(() => window.stand.undo());
		expect(await page.evaluate(() => window.stand.root.childElementCount)).toBe(0);
	});

	it("says so where there is no such page", async () => {
		await open("/nothing/here");
		await page.getByRole("heading", { name: "Not here" }).waitFor();
	});
});

describe("a zone's records", () => {
	beforeEach(() => {
		stand.service.scopes = [READ, RECORDS];
	});

	it("writes a record set as one UPSERT batch against the zone as read, and reads it again", async () => {
		await open(ZONE);
		const form = page.getByRole("form", { name: "Record set" });
		await form.getByLabel("Name").fill("mail.example.com.");
		await form.getByLabel("Type").fill("mx");
		await form.getByLabel("TTL").fill("600");
		await form.getByLabel("Records, one a line").fill("10 mx1.example.com.\n\n20 mx2.example.com.\n");
		await form.getByRole("button", { name: "Write" }).click();
		await table("Record sets").getByRole("row", { name: /mail\.example\.com\./ }).waitFor();
		expect(writes()).toEqual([expect.objectContaining({ method: "POST", path: "/api/v1/zones/example.com./changes", ifMatch: '"1"' })]);
		expect(stand.service.bodies).toEqual([
			{ changes: [{ action: "UPSERT", record_set: { name: "mail.example.com.", type: "MX", ttl: 600, records: ["10 mx1.example.com.", "20 mx2.example.com."] } }] },
		]);
	});

	it("deletes a whole set only once confirmed, and never offers to touch the zone's own", async () => {
		await open(ZONE);
		const www = table("Record sets").getByRole("row", { name: /www\.example\.com\./ });
		await www.getByRole("button", { name: "Delete" }).click();
		await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();
		expect(writes()).toEqual([]);
		expect(await table("Record sets").getByRole("row", { name: /SOA/ }).getByRole("button").count()).toBe(0);
		await www.getByRole("button", { name: "Delete" }).click();
		await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
		await expect.poll(() => stand.service.sets.some(set => set.name === "www.example.com.")).toBe(false);
		expect(stand.service.bodies).toEqual([{ changes: [{ action: "DELETE", record_set: { name: "www.example.com.", type: "A", ttl: 300, records: ["192.0.2.10"] } }] }]);
	});

	it("shows the zone's DS records to copy to its parent", async () => {
		await open(ZONE);
		await page.getByRole("region", { name: "DNSSEC" }).getByText("example.com. 3600 IN DS 12345 15 2 ABCDEF").waitFor();
	});
});

describe("a zone's update keys", () => {
	beforeEach(() => {
		stand.service.scopes = [READ, KEYS];
	});

	it("shows a new key's secret once, and forgets it when done", async () => {
		await open(ZONE);
		const form = page.getByRole("form", { name: "New key" });
		await form.getByLabel("Name").fill("ddns.example.com.");
		await form.getByRole("button", { name: "Make key" }).click();
		await page.getByText(SECRET, { exact: true }).waitFor();
		await table("Update keys").getByRole("row", { name: /ddns\.example\.com\./ }).waitFor();
		expect(stand.service.bodies).toEqual([{ name: "ddns.example.com." }]);
		await page.getByRole("button", { name: "Done" }).click();
		expect(await page.getByText(SECRET, { exact: true }).count()).toBe(0);
	});

	it("stages a roll, says which nodes it waits on, and commits it", async () => {
		await open(ZONE);
		await table("Update keys").getByRole("row", { name: /acme\.example\.com\./ }).getByRole("button", { name: "Roll" }).click();
		await page.getByRole("button", { name: "Stage roll" }).click();
		await page.getByText("Waiting on node-2.").waitFor();
		await page.getByRole("button", { name: "Commit" }).click();
		await page.getByRole("button", { name: "Stage roll" }).waitFor();
		const key = "/api/v1/zones/example.com./keys/acme.example.com./roll";
		expect(writes().map(each => each.path)).toEqual([key, `${key}/commit`]);
		expect(stand.service.bodies).toEqual([{ external: false }]);
	});
});

describe("the cluster", () => {
	beforeEach(() => {
		stand.service.scopes = [READ, ADMIN];
	});

	it("retires a node only once confirmed", async () => {
		await open("/nodes");
		await table("Nodes").getByRole("row", { name: /node-1/ }).getByRole("button", { name: "Retire" }).click();
		await page.getByRole("dialog").getByRole("button", { name: "Retire" }).click();
		await page.getByText("Retirement of node-1 asked.").waitFor();
		expect(writes().map(each => `${each.method} ${each.path}`)).toEqual(["POST /api/v1/nodes/node-1/retire"]);
	});

	it("asks for a kept upstream record to be removed", async () => {
		await open("/upstreams");
		await table("Upstreams").getByRole("row", { name: /node-1\.example\.net/ }).getByRole("button", { name: "Remove" }).click();
		await page.getByRole("dialog").getByRole("button", { name: "Remove" }).click();
		await page.getByText("Removal asked.").waitFor();
		expect(writes().map(each => `${each.method} ${each.path}`)).toEqual(["DELETE /api/v1/upstreams/aws_route53/records/d1"]);
	});

	it("shows how a removed record's deletion stands, and offers no second removal", async () => {
		await open("/upstreams");
		const old = table("Upstreams").getByRole("row", { name: /old\.example\.net/ });
		await old.getByText("owed: failed: AccessDenied", { exact: true }).waitFor();
		expect(await old.getByRole("button").count()).toBe(0);
	});

	it("sets a registry's settings whole, and sends nothing that is not JSON", async () => {
		await open("/upstreams");
		await table("Registries").getByRole("row", { name: /aws_route53/ }).getByRole("button", { name: "Edit" }).click();
		const form = page.getByRole("form", { name: "Registry settings" });
		await form.getByLabel("Settings every node shares, as JSON").fill('{"ttl": 60');
		await form.getByRole("button", { name: "Save settings" }).click();
		await page.getByRole("region", { name: "Registries", exact: true }).getByRole("alert").waitFor();
		expect(writes()).toEqual([]);
		await form.getByLabel("Settings every node shares, as JSON").fill('{"ttl": 60}');
		await form.getByRole("button", { name: "Save settings" }).click();
		await table("Registries").getByText('{"ttl":60}', { exact: true }).waitFor();
		expect(writes().map(each => `${each.method} ${each.path}`)).toEqual(["PUT /api/v1/upstreams/aws_route53"]);
		expect(stand.service.bodies).toEqual([{ settings: { ttl: 60 } }]);
	});

	it("says why a registry with records is not removed", async () => {
		await open("/upstreams");
		await table("Registries").getByRole("row", { name: /aws_route53/ }).getByRole("button", { name: "Remove" }).click();
		await page.getByRole("dialog").getByRole("button", { name: "Remove" }).click();
		await page.getByText(/has records: remove each of them first/).waitFor();
	});

	it("adds a record bound to the node chosen", async () => {
		await open("/upstreams");
		const form = page.getByRole("form", { name: "New upstream record" });
		await form.getByLabel("Registry").fill("aws_route53");
		await form.getByLabel("Node that keeps it").fill("node-1");
		await form.getByLabel("Record, as JSON").fill('{"name": "new.example.net", "hosted_zone_id": "Z1"}');
		await form.getByRole("button", { name: "Add record" }).click();
		await table("Upstreams").getByRole("row", { name: /new\.example\.net/ }).waitFor();
		expect(writes().map(each => `${each.method} ${each.path}`)).toEqual(["POST /api/v1/upstreams/aws_route53/records"]);
		expect(stand.service.bodies).toEqual([{ node: "node-1", record: { name: "new.example.net", hosted_zone_id: "Z1" } }]);
	});

	it("offers a reader no change to a registry or its records", async () => {
		stand.service.scopes = [READ];
		await open("/upstreams");
		await table("Registries").getByRole("row", { name: /aws_route53/ }).waitFor();
		await table("Upstreams").getByRole("row", { name: /node-1\.example\.net/ }).waitFor();
		expect(await page.getByRole("button", { name: /^(Edit|Remove|Save settings|Add record)$/ }).count()).toBe(0);
	});

	it("reads the audit", async () => {
		await open("/audit");
		await table("Audit").getByRole("row", { name: /zone\.create/ }).waitFor();
	});
});
