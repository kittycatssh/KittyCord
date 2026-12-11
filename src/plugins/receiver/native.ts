/* SPDX-License-Identifier: GPL-3.0-or-later */
import { IpcMainInvokeEvent } from "electron";

const ALLOWED_HOST = "cdn.discordapp.com";
const MAX_ATTACHMENT_BYTES = 30 * 1024 * 1024;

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
