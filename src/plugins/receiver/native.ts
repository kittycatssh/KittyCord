/* SPDX-License-Identifier: GPL-3.0-or-later */
import { CspPolicies, ImageAndCssSrc } from "@main/csp";
import { IpcMainInvokeEvent } from "electron";
import { randomUUID } from "crypto";
import { createServer, IncomingMessage, ServerResponse } from "http";
import { AddressInfo } from "net";

const ALLOWED_HOST = "cdn.discordapp.com";
const MAX_ATTACHMENT_BYTES = 30 * 1024 * 1024;

/* -------------------------------------------------------------------------- */
/*  Encrypted attachment download (unchanged)                                 */
/* -------------------------------------------------------------------------- */

/** Fetch only Discord CDN attachment objects; never expose a general-purpose fetch IPC. */
export async function fetchEncryptedAttachment(_event: IpcMainInvokeEvent, rawUrl: string): Promise<Uint8Array> {
    if (typeof rawUrl !== "string" || rawUrl.length > 8192)
        throw new Error("Invalid attachment URL.");

    let url: URL;
    try { url = new URL(rawUrl); } catch { throw new Error("Invalid attachment URL."); }
    if (url.protocol !== "https:" || url.hostname !== ALLOWED_HOST || !url.pathname.startsWith("/attachments/"))
        throw new Error("Only https://cdn.discordapp.com/attachments/ URLs are allowed.");

    // Follow redirects manually and revalidate every destination to prevent the
    // renderer from turning this IPC method into an arbitrary network fetch.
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

/* -------------------------------------------------------------------------- */
/*  Local loopback image server                                               */
/*                                                                            */
/*  Discord's own image components append query strings (?format=webp&...) to */
/*  attachment URLs, which cannot work on blob: URLs. Serving the decrypted    */
/*  bytes from http://127.0.0.1 gives Discord a normal URL it can decorate,    */
/*  so the stock renderer, mosaic and lightbox keep working untouched.         */
/* -------------------------------------------------------------------------- */

// The CSP header is applied when the Discord page loads. native.ts is loaded at
// startup in the main process, so registering here (with a wildcard port,
// because the server binds an ephemeral port) lets <img> load from loopback.
CspPolicies["http://127.0.0.1:*"] = ImageAndCssSrc;

interface Entry { token: string; mime: string; data: Buffer; }
const byKey = new Map<string, Entry>();     // attachment key -> entry
const byToken = new Map<string, Entry>();   // URL token -> entry
let serverPromise: Promise<number> | undefined;

function handle(req: IncomingMessage, res: ServerResponse) {
    // Query parameters (?format=webp&width=..) are deliberately ignored.
    let parts: string[];
    try { parts = new URL(req.url ?? "/", "http://127.0.0.1").pathname.split("/").filter(Boolean); }
    catch { res.writeHead(400).end(); return; }

    const entry = parts[0] === "vcg" ? byToken.get(parts[1] ?? "") : undefined;
    if (!entry || (req.method !== "GET" && req.method !== "HEAD")) {
        res.writeHead(404).end();
        return;
    }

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

/** Store decrypted image bytes and return a loopback URL Discord can render. */
export async function registerDecryptedImage(
    _event: IpcMainInvokeEvent,
    key: string,
    mime: string,
    filename: string,
    bytes: Uint8Array
): Promise<string> {
    if (typeof key !== "string" || !key || key.length > 256) throw new Error("Invalid image key.");
    if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > MAX_ATTACHMENT_BYTES)
        throw new Error("Invalid image data.");

    const port = await ensureServer();
    drop(key);

    const entry: Entry = {
        token: randomUUID(),
        mime: typeof mime === "string" && mime.startsWith("image/") ? mime : "image/png",
        data: Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    };
    byKey.set(key, entry);
    byToken.set(entry.token, entry);

    // Keep a filename with its extension at the end so URL-sniffing code is happy.
    const safeName = encodeURIComponent(String(filename || "image").replace(/[\\/]/g, "_"));
    return `http://127.0.0.1:${port}/vcg/${entry.token}/${safeName}`;
}

export async function releaseDecryptedImage(_event: IpcMainInvokeEvent, key: string): Promise<void> {
    drop(String(key));
}

export async function clearDecryptedImages(_event: IpcMainInvokeEvent): Promise<void> {
    byKey.clear();
    byToken.clear();
}