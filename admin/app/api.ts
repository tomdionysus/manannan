//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// Manannan's admin API as the screens ask it, over the library's client (docs/running.md, "The admin
// API"; the shapes are those of /api/v1/openapi.json).

import { ApiClient, listParams, type ListQuery, type Page, type Versioned } from "tir-admin-ui";

export type Caller = { subject: string; name: string | null; scopes: string[] };
export type Zone = { name: string; primary?: string; contact?: string; ttl?: number; ns?: string[]; dnssec?: boolean; nsec?: boolean; record_sets?: number; reseed_pending?: number };
export type RecordSet = { name: string; type: string; ttl?: number; records?: string[]; nodes?: string[]; internal?: boolean; view?: string };
export type Batch = { id: string; status: "PENDING" | "INSYNC" | "SUPERSEDED"; behind?: string[] };
export type Dnssec = { signing: boolean; nsec: boolean; keys: { role: string; key_tag: number; algorithm: number; node: string; dnskey: string }[]; ds: string[]; signed_until?: number };
export type UpdateKey = { name: string; zone: string; subtree: string; lifetime: number; algorithm: string; update: boolean; nodes?: string[] };
export type KeyRequest = { name: string; subtree?: string; lifetime?: number; algorithm?: string; update?: boolean };
export type Roll = { key: string; zone: string; state: "none" | "waiting" | "stopped" | "aborting"; next_id?: string; outstanding: Record<string, string>; secret?: string };
export type Node = { id: string; ipv4: string | null; ipv6: string | null; observed_ns: number | null; active: boolean; public: boolean; serves: boolean; health: number };
export type RetireAsk = { node: string; id: string; expires: number; answered: string[]; waiting: string[]; needed: number };
export type Upstream = { plugin: string; digest: string; node: string; record: string; state: "kept" | "removed"; owed?: boolean; outcome?: string; evidence?: string };
// A registry in the store: its shared settings, and the names of the secret ones each node sets for itself.
export type Registry = { plugin: string; settings: Record<string, unknown>; secrets: string[] };
export type AuditEntry = { id: string; at_ns: number; who: string; action: string; target: string; detail?: string };
export type Status = Record<string, unknown> & { node?: string; version?: string; nodes?: { known: number; active: number; serving: number }; zones?: number; repairs?: string[] };

const part = (text: string) => encodeURIComponent(text);

// A list's path with its page and query, as the contract's lists take them.
function listed(path: string, cursor: string | undefined, query: ListQuery): string {
	const params = new URLSearchParams(listParams(query));
	if (cursor !== undefined) params.set("cursor", cursor);
	const text = params.toString();
	return text ? `${path}?${text}` : path;
}

export class ManannanApi extends ApiClient {
	private page = async <T>(path: string, cursor: string | undefined, query: ListQuery, signal?: AbortSignal) =>
		(await this.send<Page<T>>("GET", listed(path, cursor, query), undefined, undefined, signal)).value;

	// The caller, and what they may do here, as the node itself says.
	whoami = async () => (await this.send<Caller>("GET", "/api/v1/whoami")).value;
	status = async () => (await this.send<Status>("GET", "/api/v1/status")).value;

	zones = (cursor: string | undefined, query: ListQuery, signal?: AbortSignal) => this.page<Zone>("/api/v1/zones", cursor, query, signal);
	zone = (name: string): Promise<Versioned<Zone>> => this.send<Zone>("GET", `/api/v1/zones/${part(name)}`);
	createZone = (zone: Zone) => this.change<Zone>("POST", "/api/v1/zones", zone);
	removeZone = (name: string, etag: string) => this.change("DELETE", `/api/v1/zones/${part(name)}`, undefined, etag);

	recordSets = (zone: string, cursor: string | undefined, query: ListQuery, signal?: AbortSignal) =>
		this.page<RecordSet>(`/api/v1/zones/${part(zone)}/recordsets`, cursor, query, signal);
	// One batch, whole or not at all, against the zone as it was read.
	submit = (zone: string, changes: { action: "CREATE" | "UPSERT" | "DELETE"; record_set: RecordSet }[], etag: string) =>
		this.change<Batch>("POST", `/api/v1/zones/${part(zone)}/changes`, { changes }, etag);
	dnssec = async (zone: string) => (await this.send<Dnssec>("GET", `/api/v1/zones/${part(zone)}/dnssec`)).value;

	keys = (zone: string, cursor: string | undefined, query: ListQuery, signal?: AbortSignal) => this.page<UpdateKey>(`/api/v1/zones/${part(zone)}/keys`, cursor, query, signal);
	makeKey = (zone: string, key: KeyRequest) => this.change<UpdateKey & { secret: string }>("POST", `/api/v1/zones/${part(zone)}/keys`, key);
	removeKey = (zone: string, key: string) => this.change("DELETE", `/api/v1/zones/${part(zone)}/keys/${part(key)}`);
	roll = async (zone: string, key: string) => (await this.send<Roll>("GET", `/api/v1/zones/${part(zone)}/keys/${part(key)}/roll`)).value;
	stageRoll = (zone: string, key: string, external: boolean) => this.change<Roll>("POST", `/api/v1/zones/${part(zone)}/keys/${part(key)}/roll`, { external });
	commitRoll = (zone: string, key: string) => this.change<Roll>("POST", `/api/v1/zones/${part(zone)}/keys/${part(key)}/roll/commit`);
	abortRoll = (zone: string, key: string) => this.change<Roll>("POST", `/api/v1/zones/${part(zone)}/keys/${part(key)}/roll/abort`);
	rollEvery = () => this.change<unknown>("POST", "/api/v1/keys/roll");

	nodes = (cursor: string | undefined, query: ListQuery, signal?: AbortSignal) => this.page<Node>("/api/v1/nodes", cursor, query, signal);
	retireAsk = async (node: string) => (await this.send<RetireAsk>("GET", `/api/v1/nodes/${part(node)}/retire`)).value;
	retire = (node: string) => this.change<RetireAsk>("POST", `/api/v1/nodes/${part(node)}/retire`);
	forget = (node: string) => this.change<unknown>("POST", `/api/v1/nodes/${part(node)}/forget`);

	upstreams = (cursor: string | undefined, query: ListQuery, signal?: AbortSignal) => this.page<Upstream>("/api/v1/upstreams", cursor, query, signal);
	registries = (cursor: string | undefined, query: ListQuery, signal?: AbortSignal) => this.page<Registry>("/api/v1/registries", cursor, query, signal);
	// The settings whole: a registry new to the store is founded, one there has its settings replaced.
	putRegistry = (plugin: string, settings: unknown) => this.change("PUT", `/api/v1/upstreams/${part(plugin)}`, { settings });
	removeRegistry = (plugin: string) => this.change("DELETE", `/api/v1/upstreams/${part(plugin)}`);
	addUpstream = (plugin: string, node: string, record: unknown) => this.change("POST", `/api/v1/upstreams/${part(plugin)}/records`, { node, record });
	removeUpstream = (record: Upstream) => this.change("DELETE", `/api/v1/upstreams/${part(record.plugin)}/records/${part(record.digest)}`);

	audit = (cursor: string | undefined, query: ListQuery, signal?: AbortSignal) => this.page<AuditEntry>("/api/v1/audit", cursor, query, signal);
}
