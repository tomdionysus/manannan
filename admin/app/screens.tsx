//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// The screens as one route table: they ask the library's contexts for the node and do not know how
// it is reached; `copy` is the root's way to the clipboard. A change is offered only to a caller whose
// scopes allow it, and the node checks again: scopes imply nothing, so each change names its own.

import { useState, type FormEvent } from "react";
import { Link, Outlet, useParams, type RouteObject } from "react-router";
import {
	AdminShell,
	type Column,
	type Copy,
	DataTable,
	dannanRoutes,
	dannanSections,
	DetailPanel,
	Messages,
	noQuery,
	Overview,
	SecretOnce,
	StatusPill,
	useAct,
	useApi,
	useConfirm,
	useCursorPages,
	useLoad,
	visible,
	when,
} from "tir-admin-ui";
import type { AuditEntry, Caller, ManannanApi, Node, RecordSet, Registry, Roll, Upstream, UpdateKey, Zone } from "./api.ts";

const SERVICE = "manannan";
const READ = "manannan:read";
const RECORDS = "manannan:records.write";
const KEYS = "manannan:keys.write";
const ADMIN = "manannan:admin";

const SECTIONS = [
	{ to: "/", label: "Overview" },
	{ to: "/zones", label: "Zones", scope: READ },
	{ to: "/nodes", label: "Nodes", scope: READ },
	{ to: "/upstreams", label: "Upstreams", scope: READ },
	{ to: "/audit", label: "Audit", scope: READ },
	...dannanSections(SERVICE).map(section => ({ ...section, to: `/${section.to}` })),
];

// The caller as the node said, read once by the layout and handed down.
function useCaller(): Caller | undefined {
	const api = useApi<ManannanApi>();
	return useLoad(() => api.whoami(), [api]).value;
}

const may = (caller: Caller | undefined, scope: string) => caller?.scopes.includes(scope) ?? false;
const lines = (text: string) =>
	text
		.split("\n")
		.map(line => line.trim())
		.filter(line => line !== "");
const nanos = (ns: number | null | undefined) => (ns ? when(new Date(ns / 1e6).toISOString()) : "");

function Layout() {
	const caller = useCaller();
	const scopes = caller?.scopes ?? [];
	return (
		<AdminShell embedded brand="Manannan" sections={visible(SECTIONS, scopes)} scopes={scopes} account={{ name: caller?.name ?? caller?.subject ?? "" }}>
			<Outlet />
		</AdminShell>
	);
}

function Header({ title, children }: { title: string; children?: React.ReactNode }) {
	return (
		<div className="page-header">
			<h2>{title}</h2>
			{children && <div className="actions">{children}</div>}
		</div>
	);
}

function Zones() {
	const api = useApi<ManannanApi>();
	const caller = useCaller();
	const pages = useCursorPages((cursor, query, signal) => api.zones(cursor, query, signal), [api]);
	const { act, error, message, busy } = useAct(pages.reload);
	const [name, setName] = useState("");
	const create = (event: FormEvent) => {
		event.preventDefault();
		act(() => api.createZone({ name }), `Zone ${name} made.`).then(made => made && setName(""));
	};
	const columns: Column<Zone>[] = [
		{ key: "name", label: "Zone", sortable: true, render: zone => <Link to={`/zones/${encodeURIComponent(zone.name)}`}>{zone.name}</Link> },
		{ key: "record_sets", label: "Record sets" },
		{ key: "dnssec", label: "DNSSEC", render: zone => (zone.dnssec ? "signed" : "") },
	];
	return (
		<div className="page">
			<Header title="Zones" />
			<Messages loadError={pages.error} error={error} message={message} />
			{may(caller, ADMIN) && (
				<form className="form-grid panel" onSubmit={create} aria-label="New zone">
					<label className="field">
						Name
						<input value={name} onChange={e => setName(e.target.value)} required placeholder="example.com." />
					</label>
					<div className="form-actions">
						<button type="submit" className="btn primary" disabled={busy}>
							Make zone
						</button>
					</div>
				</form>
			)}
			<DataTable label="Zones" columns={columns} rows={pages.items} rowKey={zone => zone.name} paging={pages} ordering={pages.ordering} searching={pages.searching} busy={pages.busy} empty="No zones." />
		</div>
	);
}

// One zone: its record sets, changed in batches against the zone as read; its DNSSEC; its update keys.
function ZoneScreen({ copy }: { copy: Copy }) {
	const { zone = "" } = useParams();
	const api = useApi<ManannanApi>();
	const caller = useCaller();
	const read = useLoad(() => api.zone(zone), [api, zone]);
	const sets = useCursorPages((cursor, query, signal) => api.recordSets(zone, cursor, query, signal), [api, zone]);
	const dnssec = useLoad(() => api.dnssec(zone), [api, zone]);
	const after = async () => {
		await read.reload();
		await sets.reload();
	};
	const { act, error, message, busy } = useAct(after);
	const { ask, dialog } = useConfirm();
	const [edit, setEdit] = useState({ name: "", type: "A", ttl: "300", records: "" });
	const etag = read.value?.etag ?? "";
	const writer = may(caller, RECORDS);

	const upsert = (event: FormEvent) => {
		event.preventDefault();
		const set: RecordSet = { name: edit.name, type: edit.type, ttl: Number(edit.ttl), records: lines(edit.records) };
		act(() => api.submit(zone, [{ action: "UPSERT", record_set: set }], etag), `${set.name} ${set.type} written.`);
	};
	const remove = (set: RecordSet) =>
		ask(`Delete ${set.name} ${set.type}?`, "Every record in the set goes, on every node.", "Delete", () =>
			act(() => api.submit(zone, [{ action: "DELETE", record_set: set }], etag), `${set.name} ${set.type} deleted.`),
		);
	const removeZone = () =>
		ask(`Delete the zone ${zone}?`, "Its record sets, keys and signing keys go with it, on every node. This cannot be undone.", "Delete zone", () =>
			act(() => api.removeZone(zone, etag), `Zone ${zone} deleted.`),
		);

	const columns: Column<RecordSet>[] = [
		{ key: "name", label: "Name", sortable: true },
		{ key: "type", label: "Type", sortable: true },
		{ key: "ttl", label: "TTL" },
		{ key: "records", label: "Records", render: set => <span className="mono">{(set.records ?? []).join("\n")}</span> },
		{
			key: "actions",
			label: "",
			render: set =>
				writer && !set.internal ? (
					<span className="actions">
						<button type="button" className="btn" onClick={() => setEdit({ name: set.name, type: set.type, ttl: String(set.ttl ?? 300), records: (set.records ?? []).join("\n") })}>
							Edit
						</button>
						<button type="button" className="btn danger" onClick={() => remove(set)} disabled={busy}>
							Delete
						</button>
					</span>
				) : null,
		},
	];

	return (
		<div className="page">
			<Header title={zone}>
				{may(caller, ADMIN) && (
					<button type="button" className="btn danger" onClick={removeZone} disabled={busy || !etag}>
						Delete zone
					</button>
				)}
			</Header>
			<Messages loadError={read.error ?? sets.error} error={error} message={message} />
			{dialog}
			{writer && (
				<form className="form-grid panel" onSubmit={upsert} aria-label="Record set">
					<label className="field">
						Name
						<input value={edit.name} onChange={e => setEdit({ ...edit, name: e.target.value })} required />
					</label>
					<label className="field">
						Type
						<input value={edit.type} onChange={e => setEdit({ ...edit, type: e.target.value.toUpperCase() })} required />
					</label>
					<label className="field">
						TTL
						<input value={edit.ttl} onChange={e => setEdit({ ...edit, ttl: e.target.value })} inputMode="numeric" required />
					</label>
					<label className="field">
						Records, one a line
						<textarea value={edit.records} onChange={e => setEdit({ ...edit, records: e.target.value })} required />
					</label>
					<div className="form-actions">
						<button type="submit" className="btn primary" disabled={busy || !etag}>
							Write
						</button>
					</div>
				</form>
			)}
			<DataTable label="Record sets" columns={columns} rows={sets.items} rowKey={set => `${set.name} ${set.type} ${set.view ?? ""}`} paging={sets} ordering={sets.ordering} searching={sets.searching} busy={sets.busy} empty="No record sets." />
			{dnssec.value?.signing && (
				<div role="region" aria-label="DNSSEC">
					<DetailPanel
						title="DNSSEC"
						onCopy={copy}
						details={[
							{ label: "Denial", value: dnssec.value.nsec ? "NSEC" : "NSEC3" },
							...dnssec.value.ds.map((ds, i) => ({ label: `DS ${i + 1}`, value: ds, copy: ds, mono: true })),
							...(dnssec.value.signed_until ? [{ label: "Signed until", value: when(new Date(dnssec.value.signed_until * 1000).toISOString()) }] : []),
						]}
					/>
				</div>
			)}
			<Keys zone={zone} caller={caller} />
		</div>
	);
}

// A zone's TSIG keys for dynamic update: a new key's secret is shown once; a roll is staged, committed
// once every node holds the next secret, or aborted.
function Keys({ zone, caller }: { zone: string; caller: Caller | undefined }) {
	const api = useApi<ManannanApi>();
	const pages = useCursorPages((cursor, query, signal) => api.keys(zone, cursor, query, signal), [api, zone]);
	const { act, error, message, busy } = useAct(pages.reload);
	const { ask, dialog } = useConfirm();
	const [secret, setSecret] = useState<string | undefined>(undefined);
	const [form, setForm] = useState({ name: "", subtree: "" });
	const [open, setOpen] = useState<string | undefined>(undefined);
	const writer = may(caller, KEYS);

	const make = (event: FormEvent) => {
		event.preventDefault();
		act(async () => {
			const made = await api.makeKey(zone, { name: form.name, ...(form.subtree ? { subtree: form.subtree } : {}) });
			setSecret(made.secret);
			setForm({ name: "", subtree: "" });
		}, `Key ${form.name} made.`);
	};
	const remove = (key: UpdateKey) => ask(`Delete the key ${key.name}?`, "Updates signed with it are refused from now on.", "Delete", () => act(() => api.removeKey(zone, key.name), `Key ${key.name} deleted.`));

	const columns: Column<UpdateKey>[] = [
		{ key: "name", label: "Key", sortable: true },
		{ key: "subtree", label: "Subtree" },
		{ key: "algorithm", label: "Algorithm" },
		{
			key: "actions",
			label: "",
			render: key =>
				writer ? (
					<span className="actions">
						<button type="button" className="btn" onClick={() => setOpen(open === key.name ? undefined : key.name)}>
							Roll
						</button>
						<button type="button" className="btn danger" onClick={() => remove(key)} disabled={busy}>
							Delete
						</button>
					</span>
				) : null,
		},
	];

	return (
		<section className="panel" aria-label="Update keys">
			<h3>Update keys</h3>
			<Messages loadError={pages.error} error={error} message={message} />
			{dialog}
			<SecretOnce label="The key's secret, shown once:" secret={secret} onDone={() => setSecret(undefined)} />
			{writer && (
				<form className="form-grid" onSubmit={make} aria-label="New key">
					<label className="field">
						Name
						<input value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} required />
					</label>
					<label className="field">
						Subtree
						<input value={form.subtree} onChange={e => setForm({ ...form, subtree: e.target.value })} placeholder={zone} />
					</label>
					<div className="form-actions">
						<button type="submit" className="btn primary" disabled={busy}>
							Make key
						</button>
					</div>
				</form>
			)}
			<DataTable
				label="Update keys"
				columns={columns}
				rows={pages.items}
				rowKey={key => key.name}
				paging={pages}
				ordering={pages.ordering}
				busy={pages.busy}
				expanded={key => (open === key.name ? <KeyRoll zone={zone} name={key.name} /> : undefined)}
				empty="No update keys."
			/>
		</section>
	);
}

function KeyRoll({ zone, name }: { zone: string; name: string }) {
	const api = useApi<ManannanApi>();
	const roll = useLoad(() => api.roll(zone, name), [api, zone, name]);
	const { act, error, message, busy } = useAct(roll.reload);
	const [secret, setSecret] = useState<string | undefined>(undefined);
	const state = roll.value?.state;
	const stage = (external: boolean) =>
		act(async () => {
			const staged: Roll = await api.stageRoll(zone, name, external);
			setSecret(staged.secret);
		}, "Roll staged.");
	return (
		<div aria-label={`Roll of ${name}`}>
			<Messages loadError={roll.error} error={error} message={message} />
			<SecretOnce label="The next secret, shown once:" secret={secret} onDone={() => setSecret(undefined)} />
			{state && <StatusPill state={state} tones={{ none: "unknown", waiting: "warn", stopped: "bad", aborting: "warn" }} />}
			{roll.value && Object.keys(roll.value.outstanding).length > 0 && <p className="muted">Waiting on {Object.keys(roll.value.outstanding).join(", ")}.</p>}
			<div className="form-actions">
				{state === "none" && (
					<>
						<button type="button" className="btn primary" onClick={() => stage(false)} disabled={busy}>
							Stage roll
						</button>
						<button type="button" className="btn" onClick={() => stage(true)} disabled={busy}>
							Stage with the secret shown
						</button>
					</>
				)}
				{state === "waiting" && (
					<button type="button" className="btn primary" onClick={() => act(() => api.commitRoll(zone, name), "Roll committed.")} disabled={busy}>
						Commit
					</button>
				)}
				{(state === "waiting" || state === "stopped") && (
					<button type="button" className="btn danger" onClick={() => act(() => api.abortRoll(zone, name), "Roll aborted.")} disabled={busy}>
						Abort
					</button>
				)}
			</div>
		</div>
	);
}

const HEALTH: Record<string, "good" | "warn" | "bad" | "unknown"> = { "0": "unknown", "1": "bad", "2": "warn", "3": "good" };

// The cluster's nodes. Retiring one asks the others, and is done when enough of them answer; forgetting
// one takes a node that is gone for good out of the cluster's view.
function Nodes() {
	const api = useApi<ManannanApi>();
	const caller = useCaller();
	const pages = useCursorPages((cursor, query, signal) => api.nodes(cursor, query, signal), [api]);
	const { act, error, message, busy } = useAct(pages.reload);
	const { ask, dialog } = useConfirm();
	const admin = may(caller, ADMIN);
	const retire = (node: Node) =>
		ask(`Retire ${node.id}?`, "The other nodes are asked, and the node stops serving once enough of them agree.", "Retire", () =>
			act(() => api.retire(node.id), `Retirement of ${node.id} asked.`),
		);
	const forget = (node: Node) =>
		ask(`Forget ${node.id}?`, "Only for a node that is gone for good: it is taken out of the cluster's view.", "Forget", () => act(() => api.forget(node.id), `${node.id} forgotten.`));
	const columns: Column<Node>[] = [
		{ key: "id", label: "Node", sortable: true },
		{ key: "health", label: "Health", render: node => <StatusPill state={String(node.health)} tones={HEALTH} label={["unknown", "down", "degraded", "up"][node.health] ?? String(node.health)} /> },
		{ key: "ipv4", label: "IPv4" },
		{ key: "ipv6", label: "IPv6" },
		{ key: "serves", label: "Serves", render: node => (node.serves ? "yes" : "no") },
		{ key: "observed_ns", label: "Seen", render: node => nanos(node.observed_ns) },
		{
			key: "actions",
			label: "",
			render: node =>
				admin ? (
					<span className="actions">
						<button type="button" className="btn" onClick={() => retire(node)} disabled={busy}>
							Retire
						</button>
						<button type="button" className="btn danger" onClick={() => forget(node)} disabled={busy}>
							Forget
						</button>
					</span>
				) : null,
		},
	];
	return (
		<div className="page">
			<Header title="Nodes" />
			<Messages loadError={pages.error} error={error} message={message} />
			{dialog}
			<DataTable label="Nodes" columns={columns} rows={pages.items} rowKey={node => node.id} paging={pages} ordering={pages.ordering} busy={pages.busy} empty="No nodes." />
		</div>
	);
}

// The registries outside, and the records kept at them: the settings every node shares, and each record
// bound to the one node that writes and deletes it there.
function Upstreams() {
	const api = useApi<ManannanApi>();
	const caller = useCaller();
	const registries = useCursorPages((cursor, query, signal) => api.registries(cursor, query, signal), [api]);
	const admin = may(caller, ADMIN);
	return (
		<div className="page">
			<Header title="Upstreams" />
			<Registries pages={registries} admin={admin} />
			<UpstreamRecords plugins={(registries.items ?? []).map(registry => registry.plugin)} admin={admin} />
		</div>
	);
}

type RegistryPages = ReturnType<typeof useCursorPages<Registry>>;

function Registries({ pages, admin }: { pages: RegistryPages; admin: boolean }) {
	const api = useApi<ManannanApi>();
	const { act, error, message, busy } = useAct(pages.reload);
	const { ask, dialog } = useConfirm();
	const [edit, setEdit] = useState({ plugin: "", settings: "{}" });
	const save = (event: FormEvent) => {
		event.preventDefault();
		act(async () => api.putRegistry(edit.plugin, JSON.parse(edit.settings)), `Settings of ${edit.plugin} saved.`);
	};
	const remove = (registry: Registry) =>
		ask(`Remove the registry ${registry.plugin}?`, "Its shared settings go from the store. It is refused while the registry has records.", "Remove", () =>
			act(() => api.removeRegistry(registry.plugin), `${registry.plugin} removed.`),
		);
	const columns: Column<Registry>[] = [
		{ key: "plugin", label: "Registry", sortable: true },
		{ key: "settings", label: "Settings", render: registry => <span className="mono">{JSON.stringify(registry.settings)}</span> },
		{ key: "secrets", label: "Set on each node", render: registry => registry.secrets.join(", ") },
		{
			key: "actions",
			label: "",
			render: registry =>
				admin ? (
					<span className="actions">
						<button type="button" className="btn" onClick={() => setEdit({ plugin: registry.plugin, settings: JSON.stringify(registry.settings, null, 2) })}>
							Edit
						</button>
						<button type="button" className="btn danger" onClick={() => remove(registry)} disabled={busy}>
							Remove
						</button>
					</span>
				) : null,
		},
	];
	return (
		<section className="panel" aria-label="Registries">
			<h3>Registries</h3>
			<Messages loadError={pages.error} error={error} message={message} />
			{dialog}
			{admin && (
				<form className="form-grid" onSubmit={save} aria-label="Registry settings">
					<label className="field">
						Registry
						<input value={edit.plugin} onChange={e => setEdit({ ...edit, plugin: e.target.value })} required placeholder="aws_route53" />
					</label>
					<label className="field">
						Settings every node shares, as JSON
						<textarea value={edit.settings} onChange={e => setEdit({ ...edit, settings: e.target.value })} required />
					</label>
					<div className="form-actions">
						<button type="submit" className="btn primary" disabled={busy}>
							Save settings
						</button>
					</div>
				</form>
			)}
			<DataTable label="Registries" columns={columns} rows={pages.items} rowKey={registry => registry.plugin} paging={pages} ordering={pages.ordering} searching={pages.searching} busy={pages.busy} empty="No registries." />
		</section>
	);
}

// How a removed record's deletion at its registry stands.
const deletion = (record: Upstream) => (record.state === "kept" ? "" : [record.owed ? "owed" : "settled", record.outcome, record.evidence].filter(Boolean).join(": "));

function UpstreamRecords({ plugins, admin }: { plugins: string[]; admin: boolean }) {
	const api = useApi<ManannanApi>();
	const pages = useCursorPages((cursor, query, signal) => api.upstreams(cursor, query, signal), [api]);
	const nodes = useLoad(() => api.nodes(undefined, noQuery), [api]);
	const { act, error, message, busy } = useAct(pages.reload);
	const { ask, dialog } = useConfirm();
	const [form, setForm] = useState({ plugin: "", node: "", record: "" });
	const add = (event: FormEvent) => {
		event.preventDefault();
		act(async () => {
			await api.addUpstream(form.plugin, form.node, JSON.parse(form.record));
			setForm({ ...form, record: "" });
		}, "Record added.");
	};
	const remove = (record: Upstream) =>
		ask(`Remove ${record.record}?`, `Node ${record.node} deletes it at ${record.plugin}. No other node does: if that node is gone for good, delete it there yourself.`, "Remove", () =>
			act(() => api.removeUpstream(record), "Removal asked."),
		);
	const columns: Column<Upstream>[] = [
		{ key: "plugin", label: "Registry", sortable: true },
		{ key: "record", label: "Record", render: record => <span className="mono">{record.record}</span> },
		{ key: "node", label: "Node", sortable: true },
		{ key: "state", label: "State", render: record => <StatusPill state={record.state} tones={{ kept: "good", removed: "unknown" }} /> },
		{ key: "owed", label: "Deletion", render: deletion },
		{
			key: "actions",
			label: "",
			render: record =>
				admin && record.state === "kept" ? (
					<button type="button" className="btn danger" onClick={() => remove(record)} disabled={busy}>
						Remove
					</button>
				) : null,
		},
	];
	return (
		<section className="panel" aria-label="Upstream records">
			<h3>Records</h3>
			<Messages loadError={pages.error ?? nodes.error} error={error} message={message} />
			{dialog}
			{admin && (
				<form className="form-grid" onSubmit={add} aria-label="New upstream record">
					<label className="field">
						Registry
						<input value={form.plugin} onChange={e => setForm({ ...form, plugin: e.target.value })} list="upstream-registries" required />
					</label>
					<datalist id="upstream-registries">
						{plugins.map(plugin => (
							<option key={plugin} value={plugin} />
						))}
					</datalist>
					<label className="field">
						Node that keeps it
						<input value={form.node} onChange={e => setForm({ ...form, node: e.target.value })} list="upstream-nodes" required />
					</label>
					<datalist id="upstream-nodes">
						{(nodes.value?.items ?? []).map(node => (
							<option key={node.id} value={node.id}>
								{node.ipv4 ?? node.ipv6 ?? ""}
							</option>
						))}
					</datalist>
					<label className="field">
						Record, as JSON
						<textarea value={form.record} onChange={e => setForm({ ...form, record: e.target.value })} required placeholder={'{"name": "home.example.com", "hosted_zone_id": "Z1"}'} />
					</label>
					<div className="form-actions">
						<button type="submit" className="btn primary" disabled={busy}>
							Add record
						</button>
					</div>
				</form>
			)}
			<DataTable label="Upstreams" columns={columns} rows={pages.items} rowKey={record => `${record.plugin}/${record.digest}/${record.state}`} paging={pages} ordering={pages.ordering} searching={pages.searching} busy={pages.busy} empty="No records." />
		</section>
	);
}

function Audit() {
	const api = useApi<ManannanApi>();
	const pages = useCursorPages((cursor, query, signal) => api.audit(cursor, query, signal), [api]);
	const columns: Column<AuditEntry>[] = [
		{ key: "at_ns", label: "When", sortable: true, render: entry => nanos(entry.at_ns) },
		{ key: "who", label: "Who" },
		{ key: "action", label: "Action" },
		{ key: "target", label: "Target" },
		{ key: "detail", label: "Detail" },
	];
	return (
		<div className="page">
			<Header title="Audit" />
			<Messages loadError={pages.error} />
			<DataTable label="Audit" columns={columns} rows={pages.items} rowKey={entry => entry.id} paging={pages} ordering={pages.ordering} searching={pages.searching} busy={pages.busy} empty="Nothing yet." />
		</div>
	);
}

function NotFound() {
	return (
		<div className="page">
			<Header title="Not here" />
			<p className="muted">
				There is no such page. <Link to="/">Overview</Link>
			</p>
		</div>
	);
}

export function screens(copy: Copy): RouteObject[] {
	return [
		{
			element: <Layout />,
			children: [
				{ index: true, element: <Overview service={SERVICE} copy={copy} dannan /> },
				{ path: "zones", element: <Zones /> },
				{ path: "zones/:zone", element: <ZoneScreen copy={copy} /> },
				{ path: "nodes", element: <Nodes /> },
				{ path: "upstreams", element: <Upstreams /> },
				{ path: "audit", element: <Audit /> },
				...dannanRoutes(SERVICE, { copy }),
				{ path: "*", element: <NotFound /> },
			],
		},
	];
}
