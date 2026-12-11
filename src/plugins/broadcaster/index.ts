/* SPDX-License-Identifier: GPL-3.0-or-later */
import { definePluginSettings } from "@api/Settings";
import { Devs } from "@utils/constants";
import definePlugin, { OptionType } from "@utils/types";
import { ChannelStore, SelectedChannelStore } from "@webpack/common";
import { decryptName, encryptImage, encryptName, encryptText, getPassword, NAME_PREFIX, isEncryptedText } from "./crypto";

const settings = definePluginSettings({
    guildId: { type: OptionType.STRING, description: "Only encrypt this guild's content.", default: "" },
    passwordUrl: { type: OptionType.STRING, description: "Public raw GitHub URL containing the shared password.", default: "" },
    enabled: { type: OptionType.BOOLEAN, description: "Enable encryption in the selected guild.", default: true },
    encryptImages: { type: OptionType.BOOLEAN, description: "Encrypt image files selected or dropped into Discord.", default: true },
    encryptNames: { type: OptionType.BOOLEAN, description: "Encrypt channel and role names on create/rename API requests.", default: true }
});

const log = (...args: unknown[]) => console.error("[GuildCryptoBroadcaster]", ...args);
const guildId = () => settings.store.guildId.trim();
const enabled = () => settings.store.enabled && !!guildId();
let originalFetch: typeof window.fetch;
let fetchWrapped = false;
let fetchHookActive = false;
let wrappedFetch: typeof window.fetch;
let fileInputHandler: ((event: Event) => void) | undefined;
let fileTransferHandler: ((event: Event) => void) | undefined;
const encryptedFiles = new WeakSet<File>();

function routeGuild(url: string, method: string): { guildId: string; kind: "channel" | "role"; } | null {
    const path = new URL(url, location.origin).pathname;
    let match = path.match(/^\/api\/v\d+\/guilds\/(\d+)\/channels(?:\/\d+)?\/?$/);
    if (match && (method === "POST" || method === "PATCH")) return { guildId: match[1], kind: "channel" };
    match = path.match(/^\/api\/v\d+\/guilds\/(\d+)\/roles(?:\/\d+)?\/?$/);
    if (match && (method === "POST" || method === "PATCH")) return { guildId: match[1], kind: "role" };
    if (method === "PATCH") {
        match = path.match(/^\/api\/v\d+\/channels\/(\d+)\/?$/);
        if (match) {
            const channel = ChannelStore.getChannel(match[1]);
            if (channel?.guild_id) return { guildId: channel.guild_id, kind: "channel" };
        }
    }
    return null;
}

async function encryptRequestBody(url: string, method: string, body: BodyInit | null | undefined): Promise<BodyInit | null | undefined> {
    if (!enabled() || !settings.store.encryptNames || typeof body !== "string") return body;
    const route = routeGuild(url, method);
    if (!route || route.guildId !== guildId()) return body;
    let data: any;
    try { data = JSON.parse(body); } catch { return body; }
    if (typeof data.name === "string" && !data.name.startsWith(NAME_PREFIX)) {
        data.name = await encryptName(data.name, await getPassword(settings.store.passwordUrl));
        return JSON.stringify(data);
    }
    return body;
}

function installFetchHook() {
    if (fetchWrapped) return;
    fetchWrapped = true;
    originalFetch = window.fetch;
    fetchHookActive = true;
    wrappedFetch = async function (this: typeof globalThis, input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
        if (!fetchHookActive) return originalFetch.call(this, input, init);
        const requestUrl = input instanceof Request ? input.url : String(input);
        const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
        let nextInit = init;
        try {
            const body = init?.body ?? (input instanceof Request ? await input.clone().text() : undefined);
            const encrypted = await encryptRequestBody(requestUrl, method, body);
            if (encrypted !== body) nextInit = { ...init, method, body: encrypted };
        } catch (error) {
            log("Name encryption failed; request was blocked to avoid plaintext name leakage.", error);
            throw error;
        }
        const response = await originalFetch.call(this, input, nextInit);
        // The broadcaster keeps its own UI readable by decrypting encrypted names in API responses.
        const responsePath = new URL(requestUrl, location.origin).pathname;
        const responseGuild = responsePath.match(/^\/api\/v\d+\/guilds\/(\d+)(?:\/|$)/)?.[1]
            ?? (() => { const id = responsePath.match(/^\/api\/v\d+\/channels\/(\d+)\/?$/)?.[1]; return id ? ChannelStore.getChannel(id)?.guild_id : undefined; })();
        if (!enabled() || !settings.store.encryptNames || responseGuild !== guildId() || !response.ok || !response.headers.get("content-type")?.includes("application/json")) return response;
        try {
            const json = await response.clone().json();
            const password = await getPassword(settings.store.passwordUrl);
            const transformed = await decryptResponseNames(json, password);
            const headers = new Headers(response.headers);
            headers.delete("content-length");
            return new Response(JSON.stringify(transformed), { status: response.status, statusText: response.statusText, headers });
        } catch (error) {
            log("Could not restore local channel/role name response; passing original response.", error);
            return response;
        }
    };
    window.fetch = wrappedFetch;
}

async function decryptResponseNames(value: any, password: string): Promise<any> {
    if (!value || typeof value !== "object") return value;
    if (Array.isArray(value)) return Promise.all(value.map(v => decryptResponseNames(v, password)));
    const out = { ...value };
    if (typeof out.name === "string" && out.name.startsWith(NAME_PREFIX)) {
        try { out.name = await decryptName(out.name, password); } catch { /* keep ciphertext on mismatch */ }
    }
    for (const [key, child] of Object.entries(out)) if (child && typeof child === "object") out[key] = await decryptResponseNames(child, password);
    return out;
}

function installFileHook() {
    if (fileInputHandler || !settings.store.encryptImages) return;
    fileInputHandler = event => {
        const target = event.target;
        const selectedChannel = ChannelStore.getChannel(SelectedChannelStore.getChannelId());
        if (selectedChannel?.guild_id !== guildId()) return;
        if (!(target instanceof HTMLInputElement) || target.type !== "file" || !target.files?.length || !enabled()) return;
        const images = Array.from(target.files).filter(file => file.type.startsWith("image/") && !file.name.endsWith(".vcg"));
        if (!images.length) return;
        event.stopImmediatePropagation();
        event.preventDefault();
        void (async () => {
            try {
                const password = await getPassword(settings.store.passwordUrl);
                const transfer = new DataTransfer();
                for (const file of Array.from(target.files!)) {
                    const replacement = file.type.startsWith("image/") ? await encryptImage(file, password) : file;
                    encryptedFiles.add(replacement);
                    transfer.items.add(replacement);
                }
                target.files = transfer.files;
                target.dispatchEvent(new Event("input", { bubbles: true }));
                target.dispatchEvent(new Event("change", { bubbles: true }));
            } catch (error) {
                log("Image encryption failed; selection was not forwarded.", error);
                target.value = "";
            }
        })();
    };
    document.addEventListener("change", fileInputHandler, true);

    fileTransferHandler = event => {
        const selectedChannel = ChannelStore.getChannel(SelectedChannelStore.getChannelId());
        if (!enabled() || selectedChannel?.guild_id !== guildId()) return;
        const transfer = event instanceof DragEvent ? event.dataTransfer : event instanceof ClipboardEvent ? event.clipboardData : null;
        const files = transfer ? Array.from(transfer.files) : [];
        if (!files.some(file => file.type.startsWith("image/") && !file.name.endsWith(".vcg"))) return;
        const target = event.target;
        if (!(target instanceof EventTarget)) return;
        event.preventDefault();
        event.stopImmediatePropagation();
        void (async () => {
            try {
                const password = await getPassword(settings.store.passwordUrl);
                const replacement = new DataTransfer();
                for (const file of files) replacement.items.add(file.type.startsWith("image/") && !file.name.endsWith(".vcg") ? await encryptImage(file, password) : file);
                if (event.type === "drop") target.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: replacement }));
                else target.dispatchEvent(new ClipboardEvent("paste", { bubbles: true, cancelable: true, clipboardData: replacement }));
            } catch (error) { log("Dropped/pasted image encryption failed; event was discarded.", error); }
        })();
    };
    document.addEventListener("drop", fileTransferHandler, true);
    document.addEventListener("paste", fileTransferHandler, true);
}

export default definePlugin({
    name: "GuildCryptoBroadcaster",
    description: "Encrypts guild messages, image files, and channel/role names using a shared AES-256-GCM protocol.",
    authors: [Devs.Kitty],
    settings,
    start() {
        installFetchHook();
        installFileHook();
    },
    stop() {
        fetchHookActive = false;
        if (fetchWrapped && window.fetch === wrappedFetch) window.fetch = originalFetch;
        fetchWrapped = false;
        if (fileInputHandler) document.removeEventListener("change", fileInputHandler, true);
        if (fileTransferHandler) {
            document.removeEventListener("drop", fileTransferHandler, true);
            document.removeEventListener("paste", fileTransferHandler, true);
        }
        fileInputHandler = undefined;
        fileTransferHandler = undefined;
    },
async onBeforeMessageSend(channelId, message) {
    log("Pre-send hook fired.", {
        channelId,
        contentLength: message.content?.length,
        configuredGuild: guildId()
    });

    if (!enabled()) {
        log("Skipped: plugin disabled or guild ID missing.");
        return;
    }

    if (!message.content || isEncryptedText(message.content)) {
        log("Skipped: empty or already encrypted.");
        return;
    }

    const channel = ChannelStore.getChannel(channelId);

    if (channel?.guild_id !== guildId()) {
        log("Skipped: wrong guild.", {
            actualGuild: channel?.guild_id,
            configuredGuild: guildId()
        });
        return;
    }

    try {
        log("Fetching password...");
        const password = await getPassword(settings.store.passwordUrl);

        log("Encrypting message...");
        const encrypted = await encryptText(message.content, password);

        message.content = encrypted;

        log("Encryption successful.", {
            originalLength: message.content.length,
            encryptedPrefix: encrypted.slice(0, 8),
            encryptedLength: encrypted.length
        });
    } catch (error) {
        log("Message encryption failed; cancelling send.", error);
        return { cancel: true };
    }
}
});
