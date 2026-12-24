//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// Two origins on this machine: a node's, which serves the built plugin, its manifest and a stand-in
// for the admin API kept in memory, shaped as docs/running.md and openapi.json have it; and a
// console's, whose page loads the plugin by its manifest and mounts it in a shadow root as Tir Admin's
// console does. The daemon's own answers are tested in the C++ suite; this is what the screens ask.

import { existsSync, readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { extname } from "node:path";
import { fileURLToPath } from "node:url";

const built = (path: string) => fileURLToPath(new URL(`../build/${path}`, import.meta.url));
const TYPES: Record<string, string> = { ".js": "text/javascript", ".json": "application/json" };

export const TOKEN = "the-console-token";
export const BASE_PATH = "/c/local/manannan";
export const READ = "manannan:read";
export const RECORDS = "manannan:records.write";
export const KEYS = "manannan:keys.write";
export const ADMIN = "manannan:admin";
export const SECRET = "c2VjcmV0LW9uY2U=";

const MEMBER = { failure_domain: "site-a", capabilities: ["inbound"], incarnation: "a1", path_class: "public", vote: "voting", reachable: true, state: "present", absent_for_ms: null };
const DANNAN: Record<string, unknown> = {
	"/api/v1/cluster": { id: "dns", items: [{ id: "node-1", address: "192.0.2.1:7447", state: "up", version: "0.6.0" }], next: null },
	"/api/v1/node": { id: "node-1", version: "0.6.0", uptime_s: 3600, checks: [{ name: "store", ok: true, detail: null }] },
	"/api/v1/dannan/members": { items: [{ ...MEMBER, id: "node-1" }], next: null },
};

type RecordSet = { name: string; type: string; ttl: number; records: string[]; internal?: boolean };
type Registry = { plugin: string; settings: Record<string, unknown>; secrets: string[] };
type Upstream = { plugin: string; digest: string; node: string; record: string; state: "kept" | "removed"; owed?: boolean; outcome?: string; evidence?: string };
type Key = { name: string; zone: string; subtree: string; lifetime: number; algorithm: string; update: boolean; roll: "none" | "waiting" };

// What the node holds and how it treats the next requests; a test sets and reads it.
export type Service = {
	scopes: string[];
	// The WWW-Authenticate of a 401 to every request, when set.
	refusal: string | undefined;
	// Each request to the API, as method, path with its query, and If-Match.
	seen: { method: string; path: string; ifMatch?: string; authorization?: string }[];
	// The bodies of the writes, in order.
	bodies: unknown[];
	serial: number;
	sets: RecordSet[];
	keys: Key[];
	registries: Registry[];
	upstreams: Upstream[];
};

export function fresh(): Omit<Service, "seen" | "bodies"> {
	return {
		scopes: [READ],
		refusal: undefined,
		serial: 1,
		sets: [
			{ name: "example.com.", type: "SOA", ttl: 3600, records: ["ns1.example.com. hostmaster.example.com. 1 7200 900 1209600 300"], internal: true },
			{ name: "www.example.com.", type: "A", ttl: 300, records: ["192.0.2.10"] },
		],
		keys: [{ name: "acme.example.com.", zone: "example.com.", subtree: "_acme-challenge.example.com.", lifetime: 0, algorithm: "hmac-sha256", update: true, roll: "none" }],
		registries: [{ plugin: "aws_route53", settings: { ttl: 300 }, secrets: ["secret_access_key"] }],
		upstreams: [
			{ plugin: "aws_route53", digest: "d1", node: "node-1", record: "{name: node-1.example.net}", state: "kept" },
			{ plugin: "aws_route53", digest: "d2", node: "node-9", record: "{name: old.example.net}", state: "removed", owed: true, outcome: "failed", evidence: "AccessDenied" },
		],
	};
}

const CONSOLE_PAGE = (service: string) => `<!doctype html><html lang="en"><head><title>Console</title><link rel="icon" href="data:,"></head><body><div id="place"></div>
<script type="module">
	const service = ${JSON.stringify(service)};
	const manifest = await (await fetch(service + "/.well-known/tir-admin.json")).json();
	const { default: plugin } = await import(service + manifest.entry);
	const root = document.getElementById("place").attachShadow({ mode: "open" });
	const asked = [];
	const undo = plugin.mount(root, {
		basePath: ${JSON.stringify(BASE_PATH)},
		apiBase: service,
		cluster: { id: "local", title: "Local" },
		account: { name: "Ada" },
		accessToken: async () => ${JSON.stringify(TOKEN)},
		reauthenticate: (acr, maxAge) => asked.push({ acr, maxAge }),
		log: { info() {}, error() {} },
	});
	window.stand = { manifest, contract: plugin.contract, root, asked, undo };
</script></body></html>`;

async function listen(handler: (request: IncomingMessage, response: ServerResponse) => void): Promise<{ origin: string; server: Server }> {
	const server = createServer(handler);
	await new Promise<void>((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
	return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, server };
}

function json(response: ServerResponse, status: number, body: unknown, etag?: string) {
	response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", ...(etag ? { ETag: etag } : {}) }).end(JSON.stringify(body));
}

function file(response: ServerResponse, path: string) {
	if (!existsSync(path)) return void response.writeHead(404).end();
	response.writeHead(200, { "Content-Type": TYPES[extname(path)] ?? "application/octet-stream" }).end(readFileSync(path));
}

async function bodyOf(request: IncomingMessage): Promise<unknown> {
	let text = "";
	for await (const chunk of request) text += chunk;
	return text ? JSON.parse(text) : undefined;
}

const page = <T>(items: T[]) => ({ items, next: null });

export async function startStand() {
	const service: Service = { ...fresh(), seen: [], bodies: [] };
	const etag = () => `"${service.serial}"`;
	const zone = () => ({ name: "example.com.", primary: "ns1.example.com.", ttl: 3600, dnssec: true, nsec: false, record_sets: service.sets.length });
	const keyOut = ({ roll: _, ...key }: Key) => key;

	const node = await listen(async (request, response) => {
		const url = new URL(request.url ?? "/", "http://127.0.0.1");
		const path = url.pathname;
		response.setHeader("Access-Control-Allow-Origin", request.headers.origin === front.origin ? front.origin : "null");
		response.setHeader("Vary", "Origin");
		response.setHeader("Access-Control-Expose-Headers", "ETag, WWW-Authenticate");
		if (request.method === "OPTIONS") {
			return void response.writeHead(204, { "Access-Control-Allow-Headers": "Authorization, Content-Type, If-Match", "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE" }).end();
		}
		if (path === "/.well-known/tir-admin.json") return file(response, built("plugin/tir-admin.json"));
		if (path.startsWith("/admin/plugin-")) return file(response, built(`plugin/${path.slice("/admin/".length)}`));

		const method = request.method ?? "GET";
		const ifMatch = request.headers["if-match"] as string | undefined;
		service.seen.push({ method, path: path + url.search, ifMatch, authorization: request.headers.authorization });
		if (service.refusal !== undefined || request.headers.authorization !== `Bearer ${TOKEN}`) {
			response.setHeader("WWW-Authenticate", service.refusal ?? 'Bearer realm="manannan"');
			return json(response, 401, { error: { code: service.refusal?.includes("insufficient") ? "step_up_required" : "unauthorized", message: "Sign on again" } });
		}
		const body = method === "GET" ? undefined : await bodyOf(request);
		if (body !== undefined) service.bodies.push(body);
		const route = `${method} ${path}`;
		const keyPath = /^\/api\/v1\/zones\/example\.com\.\/keys\/([^/]+)(\/roll(\/commit|\/abort)?)?$/.exec(path);

		if (route === "GET /api/v1/whoami") return json(response, 200, { subject: "person-1", name: "Ada", scopes: service.scopes });
		if (method === "GET" && path in DANNAN) return json(response, 200, DANNAN[path]);
		if (route === "GET /api/v1/zones") return json(response, 200, page([zone()]));
		if (route === "GET /api/v1/zones/example.com.") return json(response, 200, zone(), etag());
		if (route === "GET /api/v1/zones/example.com./recordsets") return json(response, 200, page(service.sets));
		if (route === "GET /api/v1/zones/example.com./dnssec") {
			return json(response, 200, { signing: true, nsec: false, keys: [], ds: ["example.com. 3600 IN DS 12345 15 2 ABCDEF"], signed_until: 1800000000, threshold: 2 });
		}
		if (route === "POST /api/v1/zones/example.com./changes") {
			if (ifMatch !== etag()) return json(response, 412, { error: { code: "precondition_failed", message: "The zone has changed" } });
			for (const { action, record_set: set } of (body as { changes: { action: string; record_set: RecordSet }[] }).changes) {
				service.sets = service.sets.filter(each => each.name !== set.name || each.type !== set.type);
				if (action !== "DELETE") service.sets.push(set);
			}
			service.serial += 1;
			return json(response, 201, { id: "batch-1", status: "PENDING", behind: ["node-2"] });
		}
		if (route === "GET /api/v1/zones/example.com./keys") return json(response, 200, page(service.keys.map(keyOut)));
		if (route === "POST /api/v1/zones/example.com./keys") {
			const asked = body as { name: string; subtree?: string };
			const key: Key = { name: asked.name, zone: "example.com.", subtree: asked.subtree ?? "example.com.", lifetime: 0, algorithm: "hmac-sha256", update: true, roll: "none" };
			service.keys.push(key);
			return json(response, 201, { ...keyOut(key), secret: SECRET });
		}
		if (keyPath) {
			const key = service.keys.find(each => each.name === decodeURIComponent(keyPath[1]!));
			if (!key) return json(response, 404, { error: { code: "not_found", message: "no such key" } });
			const roll = () => ({ key: key.name, zone: key.zone, state: key.roll, ...(key.roll === "waiting" ? { next_id: "n1", outstanding: { "node-2": "unseen" } } : { outstanding: {} }) });
			if (method === "DELETE" && !keyPath[2]) {
				service.keys = service.keys.filter(each => each !== key);
				return void response.writeHead(204).end();
			}
			if (method === "GET" && keyPath[2] && !keyPath[3]) return json(response, 200, roll());
			if (method === "POST" && keyPath[2] && !keyPath[3]) {
				key.roll = "waiting";
				return json(response, 202, { ...roll(), ...((body as { external?: boolean }).external ? { secret: SECRET } : {}) });
			}
			if (method === "POST" && keyPath[3]) {
				key.roll = "none";
				return json(response, 200, roll());
			}
		}
		if (route === "GET /api/v1/nodes") {
			return json(response, 200, page([{ id: "node-1", ipv4: "192.0.2.1", ipv6: null, observed_ns: 1797148800000000000, active: true, public: true, serves: true, health: 3 }]));
		}
		if (route === "POST /api/v1/nodes/node-1/retire") return json(response, 202, { node: "node-1", id: "r1", expires: 1797148860, answered: [], waiting: ["node-2"], needed: 1 });
		if (route === "GET /api/v1/registries") return json(response, 200, page(service.registries));
		if (route === "GET /api/v1/upstreams") return json(response, 200, page(service.upstreams));
		if (route === "PUT /api/v1/upstreams/aws_route53") {
			const { settings } = body as { settings: Record<string, unknown> };
			service.registries[0]!.settings = settings;
			return json(response, 200, { plugin: "aws_route53", settings });
		}
		if (route === "DELETE /api/v1/upstreams/aws_route53") {
			return json(response, 409, { error: { code: "manannan.has_records", message: "the registry aws_route53 has records: remove each of them first" } });
		}
		if (route === "POST /api/v1/upstreams/aws_route53/records") {
			const { node: bound, record } = body as { node: string; record: unknown };
			service.upstreams.push({ plugin: "aws_route53", digest: "d3", node: bound, record: JSON.stringify(record), state: "kept" });
			return json(response, 201, { plugin: "aws_route53", digest: "d3", node: bound });
		}
		if (route === "DELETE /api/v1/upstreams/aws_route53/records/d1") return void response.writeHead(204).end();
		if (route === "GET /api/v1/audit") return json(response, 200, page([{ id: "a1", at_ns: 1797148800000000000, who: "person-1", action: "zone.create", target: "example.com." }]));
		json(response, 404, { error: { code: "not_found", message: `no ${route}` } });
	});
	const front: Awaited<ReturnType<typeof listen>> = await listen((_, response) => void response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(CONSOLE_PAGE(node.origin)));

	return {
		node: node.origin,
		console: front.origin,
		service,
		reset() {
			Object.assign(service, fresh(), { seen: [], bodies: [] });
		},
		async stop() {
			for (const { server } of [front, node]) {
				server.closeAllConnections();
				await new Promise(resolve => server.close(resolve));
			}
		},
	};
}
