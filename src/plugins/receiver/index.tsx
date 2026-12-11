/* SPDX-License-Identifier: GPL-3.0-or-later */
import { updateMessage } from "@api/MessageUpdater";
import { definePluginSettings } from "@api/Settings";
import { Devs } from "@utils/constants";
import definePlugin, { OptionType, PluginNative } from "@utils/types";
import { ChannelStore, FluxDispatcher, MessageStore, SelectedChannelStore } from "@webpack/common";

import { decryptImage, decryptName, decryptText, getPassword, isEncryptedImageHeader, isEncryptedName, isEncryptedText } from "./crypto";

const Native = VencordNative.pluginHelpers.GuildCryptoReceiver as PluginNative<typeof import("./native")>;

const settings = definePluginSettings({
    guildId: { type: OptionType.STRING, description: "Only decrypt this guild's content.", default: "" },
    passwordUrl: { type: OptionType.STRING, description: "Same public raw GitHub password URL as Broadcaster.", default: "" },
    enabled: { type: OptionType.BOOLEAN, description: "Enable decryption in the selected guild.", default: true },
    decryptImages: { type: OptionType.BOOLEAN, description: "Replace encrypted .vcg attachments with the decrypted image.", default: true },
    decryptNames: { type: OptionType.BOOLEAN, description: "Restore encrypted channel and role names in API responses.", default: true }
});

const log = (...args: unknown[]) => console.error("[GuildCryptoReceiver]", ...args);
const guildId = () => settings.store.guildId.trim();
const enabled = () => settings.store.enabled && !!guildId();

/* -------------------------------------------------------------------------- */
/*  Channel / role name decryption (API response rewriting, unchanged)        */
/* -------------------------------------------------------------------------- */

let originalFetch: typeof window.fetch;
let fetchWrapped = false;
let fetchHookActive = false;
let wrappedFetch: typeof window.fetch;

async function restoreNames(value: any, password: string): Promise<any> {
    if (!value || typeof value !== "object") return value;
    if (Array.isArray(value)) return Promise.all(value.map(v => restoreNames(v, password)));
    const out = { ...value };
    if (typeof out.name === "string" && isEncryptedName(out.name)) {
        try { out.name = await decryptName(out.name, password); } catch { /* preserve ciphertext on wrong key */ }
    }
    for (const [key, child] of Object.entries(out)) if (child && typeof child === "object") out[key] = await restoreNames(child, password);
    return out;
}

function installFetchHook() {
    if (fetchWrapped) return;
    fetchWrapped = true;
    originalFetch = window.fetch;
    fetchHookActive = true;
    wrappedFetch = async function (this: typeof globalThis, input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
        const response = await originalFetch.call(this, input, init);
        if (!fetchHookActive) return response;
        if (!enabled() || !settings.store.decryptNames || !response.ok || !response.headers.get("content-type")?.includes("application/json")) return response;
        const url = input instanceof Request ? input.url : String(input);
        const path = new URL(url, location.origin).pathname;
        const gid = path.match(/^\/api\/v\d+\/guilds\/(\d+)(?:\/|$)/)?.[1];
        const channelId = path.match(/^\/api\/v\d+\/channels\/(\d+)\/?$/)?.[1];
        let targetGuild = gid;
        if (!targetGuild && channelId) {
            const channel = ChannelStore.getChannel(channelId);
            if (channel?.guild_id === guildId()) targetGuild = guildId();
        }
        if (targetGuild !== guildId()) return response;
        try {
            const json = await response.clone().json();
            const transformed = await restoreNames(json, await getPassword(settings.store.passwordUrl));
            const headers = new Headers(response.headers);
            headers.delete("content-length");
            return new Response(JSON.stringify(transformed), { status: response.status, statusText: response.statusText, headers });
        } catch (error) {
            log("Name decryption failed; original response retained.", error);
            return response;
        }
    };
    window.fetch = wrappedFetch;
}

/* -------------------------------------------------------------------------- */
/*  Message decryption                                                         */
/*                                                                            */
/*  Decrypted data is written back into Discord's message cache (content +    */
/*  attachments) so Discord renders it with its own components. Decrypted     */
/*  images are served from a loopback HTTP server in the native process,      */
/*  because Discord appends query strings (?format=webp...) that break blob:  */
/*  URLs. Original attachment ids and shapes are preserved.                   */
/* -------------------------------------------------------------------------- */

interface DecryptedImage {
    url: string;      // http://127.0.0.1:<port>/vcg/<token>/<name>
    name: string;
    mime: string;
    width: number;
    height: number;
    size: number;
}

const plainText = new Map<string, string>();           // ciphertext -> plaintext
const plainImages = new Map<string, DecryptedImage>(); // attachment key -> decrypted image
const originals = new Map<string, { channelId: string; content: string; attachments: any[]; }>();
const inFlight = new Set<string>();
const failures = new Map<string, number>();            // cache key -> time of last failure
const RETRY_AFTER_MS = 30_000;

const isVcg = (a: any) => !!a && typeof a.filename === "string" && a.filename.endsWith(".vcg") && typeof a.url === "string";
const recentlyFailed = (key: string) => (failures.get(key) ?? 0) > Date.now() - RETRY_AFTER_MS;

// Measured from a short-lived blob: URL (the page CSP always allows these),
// then revoked immediately; Discord itself only ever sees the loopback URL.
function measure(blob: Blob): Promise<{ width: number; height: number; }> {
    return new Promise((resolve, reject) => {
        const url = URL.createObjectURL(blob);
        const img = new Image();
        const done = () => URL.revokeObjectURL(url);
        img.onload = () => { done(); resolve({ width: img.naturalWidth || 1, height: img.naturalHeight || 1 }); };
        img.onerror = () => { done(); reject(new Error("Decrypted data is not a decodable image.")); };
        img.src = url;
    });
}

async function ensureText(ciphertext: string) {
    if (plainText.has(ciphertext) || recentlyFailed(ciphertext)) return;
    try {
        plainText.set(ciphertext, await decryptText(ciphertext, await getPassword(settings.store.passwordUrl)));
    } catch (error) {
        failures.set(ciphertext, Date.now());
        log("Text decryption failed (wrong password or corrupt message).", error);
    }
}

async function ensureImage(attachment: any) {
    const key = String(attachment.id ?? attachment.url);
    if (plainImages.has(key) || recentlyFailed(key)) return;
    try {
        const bytes = await Native.fetchEncryptedAttachment(attachment.url);
        const data = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
        if (!isEncryptedImageHeader(data)) throw new Error("Attachment is not a VCGIMG1 encrypted image.");
        const result = await decryptImage(data, await getPassword(settings.store.passwordUrl));
        const { width, height } = await measure(result.blob);

        const mime = result.mime.startsWith("image/") ? result.mime : "image/png";
        const name = result.name || attachment.filename.replace(/\.vcg$/, "");
        const url = await Native.registerDecryptedImage(
            key,
            mime,
            name,
            new Uint8Array(await result.blob.arrayBuffer())
        );

        plainImages.set(key, { url, name, mime, width, height, size: result.blob.size });
    } catch (error) {
        failures.set(key, Date.now());
        log(`Image decryption failed for ${attachment.filename}.`, error);
    }
}

async function processMessage(channelId: string, messageId: string) {
    if (!enabled() || inFlight.has(messageId)) return;
    if (ChannelStore.getChannel(channelId)?.guild_id !== guildId()) return;

    const initial = MessageStore.getMessage(channelId, messageId);
    if (!initial) return;
    const wantsText = isEncryptedText(initial.content);
    const wantsImages = settings.store.decryptImages && (initial.attachments ?? []).some(isVcg);
    if (!wantsText && !wantsImages) return;

    inFlight.add(messageId);
    try {
        // Phase 1: do all async work and fill the caches.
        await Promise.all([
            wantsText ? ensureText(initial.content) : undefined,
            ...(wantsImages ? initial.attachments.filter(isVcg).map(ensureImage) : [])
        ]);

        // Phase 2: re-read the message (it may have changed while we were
        // decrypting) and apply the cached results synchronously.
        const current = MessageStore.getMessage(channelId, messageId);
        if (!current) return;

        const fields: Record<string, any> = {};
        if (isEncryptedText(current.content) && plainText.has(current.content))
            fields.content = plainText.get(current.content);

        if (settings.store.decryptImages && (current.attachments ?? []).some(isVcg)) {
            let changed = false;
            const attachments = current.attachments.map((a: any) => {
                if (!isVcg(a)) return a;
                const image = plainImages.get(String(a.id ?? a.url));
                if (!image) return a;
                changed = true;
                // Keep Discord's original attachment id and every other field.
                return {
                    ...a,
                    filename: image.name,
                    url: image.url,
                    proxy_url: image.url,
                    content_type: image.mime,
                    width: image.width,
                    height: image.height,
                    size: image.size
                };
            });
            if (changed) fields.attachments = attachments;
        }

        if (!Object.keys(fields).length) return;
        if (!originals.has(messageId))
            originals.set(messageId, { channelId, content: current.content, attachments: current.attachments });
        updateMessage(channelId, messageId, fields);
    } catch (error) {
        log("Could not process message.", error);
    } finally {
        inFlight.delete(messageId);
    }
}

const schedule = (channelId?: string, messageId?: string) => {
    if (channelId && messageId) setTimeout(() => void processMessage(channelId, messageId), 0);
};

function sweepChannel(channelId?: string | null) {
    if (!channelId) return;
    for (const message of MessageStore.getMessages(channelId)?._array ?? [])
        schedule(channelId, message.id);
}

const onMessageEvent = (event: any) => schedule(event?.message?.channel_id ?? event?.channelId, event?.message?.id);
const onMessagesLoaded = (event: any) => {
    for (const message of event?.messages ?? []) schedule(event.channelId ?? message.channel_id, message.id);
};
const onChannelSelect = (event: any) => sweepChannel(event?.channelId ?? SelectedChannelStore.getChannelId());

const FLUX_HANDLERS: Array<[string, (event: any) => void]> = [
    ["MESSAGE_CREATE", onMessageEvent],
    ["MESSAGE_UPDATE", onMessageEvent],
    ["LOAD_MESSAGES_SUCCESS", onMessagesLoaded],
    ["CHANNEL_SELECT", onChannelSelect]
];

export default definePlugin({
    name: "GuildCryptoReceiver",
    description: "Decrypts guild messages, encrypted image attachments, and channel/role names locally.",
    authors: [Devs.Kitty],
    dependencies: ["MessageUpdaterAPI"],
    settings,
    start() {
        installFetchHook();
        for (const [type, handler] of FLUX_HANDLERS) FluxDispatcher.subscribe(type, handler);
        sweepChannel(SelectedChannelStore.getChannelId());
    },
    stop() {
        for (const [type, handler] of FLUX_HANDLERS) FluxDispatcher.unsubscribe(type, handler);

        // Put the original ciphertext / .vcg attachments back before dropping the images.
        for (const [messageId, original] of originals)
            updateMessage(original.channelId, messageId, { content: original.content, attachments: original.attachments });
        originals.clear();

        // Images stay served until now, i.e. until the receiver shuts down.
        void Native.clearDecryptedImages().catch(error => log("Could not clear decrypted images.", error));
        plainImages.clear();
        plainText.clear();
        failures.clear();
        inFlight.clear();

        fetchHookActive = false;
        if (fetchWrapped && window.fetch === wrappedFetch) window.fetch = originalFetch;
        fetchWrapped = false;
    }
});