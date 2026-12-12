/* SPDX-License-Identifier: GPL-3.0-or-later */
import { CspPolicies, ImageAndCssSrc } from "@main/csp";
import { IpcMainInvokeEvent } from "electron";
import { randomUUID } from "crypto";
import { createServer, IncomingMessage, ServerResponse } from "http";
import { AddressInfo } from "net";

const ALLOWED_HOST = "cdn.discordapp.com";
const MAX_ATTACHMENT_BYTES = 30 * 1024 * 1024;

/** Fetch only Discord CDN attachment objects; never expose a general-purpose fetch IPC. */
export async function fetchEncryptedAttachment(_event: IpcMainInvokeEvent, rawUrl: string): Promise<Uint8Array> {
    if (typeof rawUrl !== "string" || rawUrl.length > 8192) throw new Error("Invalid attachment URL.");
    let url: URL;
    try { url = new URL(rawUrl); } catch { throw new Error("Invalid attachment URL."); }
    if (url.protocol !== "https:" || url.hostname !== ALLOWED_HOST || !url.pathname.startsWith("/attachments/"))
        throw new Error("Only https://cdn.discordapp.com/attachments/ URLs are allowed.");
    for (let redirect = 0; redirect <= 3; redirect++) {
        const response = await fetch(url, { redirect: "manual", headers: { "User-Agent": "Discord-Client" } });
        if (response.status >= 300 && response.status < 400) {
            const location = response.headers.get("location");
            if (!location || redirect === 3) throw new Error("Discord CDN redirect limit reached.");
            const next = new URL(location, url);
            if (next.protocol !== "https:" || next.hostname !== ALLOWED_HOST || !next.pathname.startsWith("/attachments/"))
                throw new Error("Discord CDN redirected to an unapproved host.");
            url = next;
            continue;
        }
        if (!response.ok) throw new Error(`Discord CDN returned HTTP ${response.status}. The attachment URL may have expired; reload the message to refresh it.`);
        const declaredLength = Number(response.headers.get("content-length") ?? 0);
        if (declaredLength > MAX_ATTACHMENT_BYTES) throw new Error("Encrypted image exceeds the 30 MB download limit.");
        const data = new Uint8Array(await response.arrayBuffer());
        if (data.byteLength > MAX_ATTACHMENT_BYTES) throw new Error("Encrypted image exceeds the 30 MB download limit.");
        return data;
    }
    throw new Error("Could not download the Discord attachment.");
}

CspPolicies["http://127.0.0.1:*"] = ImageAndCssSrc;
interface Entry { token: string; mime: string; data: Buffer; }
const byKey = new Map<string, Entry>();
const byToken = new Map<string, Entry>();
let serverPromise: Promise<number> | undefined;

function handle(req: IncomingMessage, res: ServerResponse) {
    let parts: string[];
    try { parts = new URL(req.url ?? "/", "http://127.0.0.1").pathname.split("/").filter(Boolean); }
    catch { res.writeHead(400).end(); return; }
    const entry = parts[0] === "vcg" ? byToken.get(parts[1] ?? "") : undefined;
    if (!entry || (req.method !== "GET" && req.method !== "HEAD")) { res.writeHead(404).end(); return; }
    res.writeHead(200, {
        "Content-Type": entry.mime,
        "Content-Length": entry.data.length,
        "Cache-Control": "private, max-age=31536000, immutable",
        "Access-Control-Allow-Origin": "*",
        "Cross-Origin-Resource-Policy": "cross-origin",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox; default-src 'none'"
    });
    if (req.method === "HEAD") res.end();
    else res.end(entry.data);
}

function ensureServer(): Promise<number> {
    return serverPromise ??= new Promise<number>((resolve, reject) => {
        const server = createServer(handle);
        server.once("error", error => { serverPromise = undefined; reject(error); });
        server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port));
    });
}

function drop(key: string) {
    const existing = byKey.get(key);
    if (!existing) return;
    byToken.delete(existing.token);
    byKey.delete(key);
}

export async function registerDecryptedImage(_event: IpcMainInvokeEvent, key: string, mime: string, filename: string, bytes: Uint8Array): Promise<string> {
    if (typeof key !== "string" || !key || key.length > 256) throw new Error("Invalid image key.");
    if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > MAX_ATTACHMENT_BYTES) throw new Error("Invalid image data.");
    const port = await ensureServer();
    drop(key);
    const entry: Entry = {
        token: randomUUID(),
        mime: typeof mime === "string" && mime.startsWith("image/") ? mime : "image/png",
        data: Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    };
    byKey.set(key, entry);
    byToken.set(entry.token, entry);
    const safeName = encodeURIComponent(String(filename || "image").replace(/[\\/]/g, "_"));
    return `http://127.0.0.1:${port}/vcg/${entry.token}/${safeName}`;
}

export async function releaseDecryptedImage(_event: IpcMainInvokeEvent, key: string): Promise<void> { drop(String(key)); }
export async function clearDecryptedImages(_event: IpcMainInvokeEvent): Promise<void> { byKey.clear(); byToken.clear(); }

/* US-only KittyShop address autocomplete. */
const PHOTON = "https://photon.komoot.io/api/";
const CENSUS = "https://geocoding.geo.census.gov/geocoder/geographies/onelineaddress";

export interface PlaceAddress {
    line1: string;
    line2: string;
    city: string;
    region: string;
    postal: string;
    country: string;
}
export interface Suggestion { id: string; text: string; address: PlaceAddress; }

const asString = (value: unknown) => typeof value === "string" || typeof value === "number" ? String(value).trim() : "";
const labelFor = (a: PlaceAddress) => [a.line1, a.city, [a.region, a.postal].filter(Boolean).join(" "), a.country].filter(Boolean).join(", ");

function toSuggestion(feature: any): Suggestion | null {
    const p = feature?.properties;
    if (!p) return null;
    // Photon can return results from other countries, even with a countrycode filter.
    if (asString(p.countrycode).toUpperCase() !== "US") return null;
    const street = asString(p.street);
    const number = asString(p.housenumber);
    // Never substitute a business/place name for a street address.
    if (!street) return null;
    const address: PlaceAddress = {
        line1: [number, street].filter(Boolean).join(" "),
        line2: "",
        city: asString(p.city ?? p.town ?? p.village ?? p.locality ?? p.district ?? p.county),
        region: asString(p.state),
        postal: asString(p.postcode),
        country: "United States"
    };
    return { id: asString(p.osm_id) || labelFor(address), text: labelFor(address), address };
}

// Census provides USPS-style street and ZIP details for fully matched U.S. addresses.
// It is an optional enrichment, not a requirement for address search to succeed.
async function enrichWithCensus(suggestion: Suggestion): Promise<Suggestion> {
    const a = suggestion.address;
    if (!/^\d+\s/.test(a.line1) || !a.city || !a.region) return suggestion;
    try {
        const location = [a.line1, a.city, a.region, a.postal].filter(Boolean).join(", ");
        const url = `${CENSUS}?address=${encodeURIComponent(location)}&benchmark=Public_AR_Current&vintage=Current_Current&format=json`;
        const response = await fetch(url, { signal: AbortSignal.timeout(3500) });
        if (!response.ok) return suggestion;
        const json = await response.json();
        const match = json?.result?.addressMatches?.[0];
        if (!match) return suggestion;
        const parts = match.addressComponents ?? {};
        const house = asString(parts.fromAddress ?? parts.addressNumber);
        const street = [parts.preDirection, parts.preType, parts.streetName, parts.suffixType, parts.suffixDirection]
            .map(asString).filter(Boolean).join(" ");
        const result: PlaceAddress = {
            ...a,
            line1: house && street ? `${house} ${street}` : a.line1,
            city: asString(parts.city) || a.city,
            region: asString(parts.state) || a.region,
            postal: asString(parts.zip) || a.postal,
            country: "United States"
        };
        return { ...suggestion, address: result, text: labelFor(result) };
    } catch { return suggestion; }
}

export async function searchAddress(_event: IpcMainInvokeEvent, input: string): Promise<Suggestion[]> {
    if (typeof input !== "string" || input.trim().length < 3 || input.length > 200) return [];
    const query = input.trim();
    const url = `${PHOTON}?q=${encodeURIComponent(query)}&limit=15&lang=en&countrycode=US`;
    const response = await fetch(url, {
        headers: { "User-Agent": "KittyShop-Vencord-Plugin" },
        signal: AbortSignal.timeout(6000)
    });
    if (!response.ok) throw new Error(`Address service returned HTTP ${response.status}`);
    const data = await response.json();
    const seen = new Set<string>();
    const out: Suggestion[] = [];
    const requestedHouse = query.match(/^\s*(\d+[A-Za-z]?)\s+(.+)/);
    for (const feature of data?.features ?? []) {
        const suggestion = toSuggestion(feature);
        if (!suggestion) continue;
        // If the search includes a house number, don't silently select a different number.
        if (requestedHouse) {
            const existing = suggestion.address.line1.match(/^(\d+[A-Za-z]?)\s+/)?.[1];
            if (existing && existing.toLowerCase() !== requestedHouse[1].toLowerCase()) continue;
            if (!existing) suggestion.address.line1 = `${requestedHouse[1]} ${suggestion.address.line1}`;
            suggestion.text = labelFor(suggestion.address);
        }
        const unique = suggestion.address.line1.toLowerCase() + "|" + suggestion.address.city.toLowerCase() + "|" + suggestion.address.region.toLowerCase();
        if (seen.has(unique)) continue;
        seen.add(unique);
        out.push(suggestion);
        if (out.length >= 5) break;
    }
    // Attempt to obtain ZIP codes and standardized street addresses. Failed/unmatched
    // Census lookups simply leave those fields available for manual correction.
    return Promise.all(out.map(enrichWithCensus));
}
