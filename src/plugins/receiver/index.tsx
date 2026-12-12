/* SPDX-License-Identifier: GPL-3.0-or-later */
import { updateMessage } from "@api/MessageUpdater";
import { definePluginSettings } from "@api/Settings";
import { Devs } from "@utils/constants";
import { sendMessage } from "@utils/discord";
import * as openpgp from "openpgp";
import definePlugin, { OptionType } from "@utils/types";
import { ChannelStore, createRoot, FluxDispatcher, MessageStore, NavigationRouter, React, RestAPI, SelectedChannelStore, UserStore } from "@webpack/common";

import { decryptImage, decryptName, decryptText, getPassword, isEncryptedImageHeader, isEncryptedName, isEncryptedText } from "./crypto";

// Keep this file at src/plugins/receiver/index.tsx, alongside crypto.ts and native.ts.
// The name must match the native helper registration generated for the receiver folder.
interface NativeAddressSuggestion {
    id: string;
    text: string;
    address: {
        line1: string;
        line2: string;
        city: string;
        region: string;
        postal: string;
        country: string;
    };
}

interface ReceiverNative {
    fetchEncryptedAttachment(url: string): Promise<Uint8Array>;
    registerDecryptedImage(key: string, mime: string, filename: string, bytes: Uint8Array): Promise<string>;
    releaseDecryptedImage(key: string): Promise<void>;
    clearDecryptedImages(): Promise<void>;
    searchAddress(input: string): Promise<NativeAddressSuggestion[]>;
}

function getNative(): ReceiverNative {
    const helpers = VencordNative.pluginHelpers.GuildCryptoReceiver;
    if (!helpers) throw new Error("GuildCryptoReceiver native helpers unavailable. Rebuild and restart Discord.");
    return helpers as unknown as ReceiverNative;
}

const settings = definePluginSettings({
    guildId: { type: OptionType.STRING, description: "Only decrypt this guild's content.", default: "" },
    passwordUrl: { type: OptionType.STRING, description: "Password URL for encrypted messages and the shop menu.", default: "" },
    enabled: { type: OptionType.BOOLEAN, description: "Enable decryption in the selected guild.", default: true },
    decryptImages: { type: OptionType.BOOLEAN, description: "Replace encrypted .vcg attachments with the decrypted image.", default: true },
    decryptNames: { type: OptionType.BOOLEAN, description: "Restore encrypted channel and role names in API responses.", default: true },
    shopName: { type: OptionType.STRING, description: "Shop name shown on the button and panel.", default: "KittyShop" }
});

const passwordUrl = () => settings.store.passwordUrl.trim();
const log = (...args: unknown[]) => console.error("[GuildCryptoReceiver + KittyShop]", ...args);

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
        const bytes = await getNative().fetchEncryptedAttachment(attachment.url);
        const data = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
        if (!isEncryptedImageHeader(data)) throw new Error("Attachment is not a VCGIMG1 encrypted image.");
        const result = await decryptImage(data, await getPassword(settings.store.passwordUrl));
        const { width, height } = await measure(result.blob);

        const mime = result.mime.startsWith("image/") ? result.mime : "image/png";
        const name = result.name || attachment.filename.replace(/\.vcg$/, "");
        const url = await getNative().registerDecryptedImage(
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


/* -------------------------------------------------------------------------- */
/*  End-to-end PGP encryption for order content                               */
/*  Never post the checkout plaintext to Discord.                             */
/* -------------------------------------------------------------------------- */

const ORDER_PGP_PUBLIC_KEY = `-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEaxwv3BYJKwYBBAHaRw8BAQdAQoVEKNEeS7D24o8LlJa3YRat2cRPz8Dn
hypqnBvULbfNHktpdHR5IDxjb250YWN0a2l0dHlAcHJvdG9uLm1lPsLAEwQT
FgoAhQWCaxwv3AMLCQcJEKe+ntq2DCBmRRQAAAAAABwAIHNhbHRAbm90YXRp
b25zLm9wZW5wZ3Bqcy5vcmdtd9ndYED/VD4uzoe6bMzs6iLxiknMVpoy8Rk4
v20FwAUVCggODAQWAAIBAhkBApsDAh4BFiEEcjse67oTy7+Np6sjp76e2rYM
IGYAAC5kAQDS/2DMD44z0LJLRgEL+g5zBQ/ck9X97H9MET+/w4X3WQEAy37O
15YzCJtKhEihERVXw/kOBxg/rYW4AtF+gyWTHQ/OOARrHC/cEgorBgEEAZdV
AQUBAQdAr605+KkZwJsZdFQ8lfWSPWWjgnD4ByMp0K9t1qP393ADAQgHwr4E
GBYKAHAFgmscL9wJEKe+ntq2DCBmRRQAAAAAABwAIHNhbHRAbm90YXRpb25z
Lm9wZW5wZ3Bqcy5vcmeYeS2z7eI7VhzSU8HMTaXyLcMYH6SkIBrmhqJH0azX
uQKbDBYhBHI7Huu6E8u/jaerI6e+ntq2DCBmAAAIvgD+PD2Rzfw66mzare6Y
sdQLGpwsAkTahQOJP43AVb+mOiUBALDqAO79O4Ti1Fi6a+jVXqQ+J8J6GI80
w9NH/3Y9h9IA
=n2q9
-----END PGP PUBLIC KEY BLOCK-----`;
const ORDER_PGP_FINGERPRINT = "723b1eebba13cbbf8da7ab23a7be9edab60c2066";
let orderKeyPromise: ReturnType<typeof openpgp.readKey> | undefined;

async function encryptOrder(plaintext: string): Promise<string> {
    const key = await (orderKeyPromise ??= openpgp.readKey({ armoredKey: ORDER_PGP_PUBLIC_KEY }));
    if (key.getFingerprint().toLowerCase() !== ORDER_PGP_FINGERPRINT)
        throw new Error("PGP recipient key fingerprint does not match the configured recipient.");
    const encrypted = await openpgp.encrypt({
        message: await openpgp.createMessage({ text: plaintext }),
        encryptionKeys: key,
        format: "armored"
    });
    if (typeof encrypted !== "string" || !encrypted.startsWith("-----BEGIN PGP MESSAGE-----"))
        throw new Error("PGP encryption did not return an armored message.");
    return encrypted;
}

// Render each encrypted payload as a Discord Markdown code block. For longer
// ciphertext, each part is fenced separately so no Discord message exceeds
// the 2,000-character limit. The fences are presentation only: to reconstruct
// the original armored PGP message, concatenate the contents of the blocks.
function pgpMessageParts(armored: string): string[] {
    const fence = "```";
    const wrap = (body: string) => `${fence}\n${body}\n${fence}`;
    if (wrap(armored).length <= 2000) return [wrap(armored)];

    const chunkSize = 1700;
    const chunks: string[] = [];
    for (let i = 0; i < armored.length; i += chunkSize)
        chunks.push(armored.slice(i, i + chunkSize));
    if (chunks.length > 20) throw new Error("Encrypted order is too long to send safely.");
    return chunks.map((chunk, index) =>
        `PGP encrypted order — part ${index + 1}/${chunks.length} (join code block contents without separators)\n${wrap(chunk)}`
    );
}

/* ============================= KittyShop ============================= */
const SHOP_GUILD_ID = "1580976219581714434";
const SHOP_CHANNEL_ID = "1580989992740724929";
const TICKET_PANEL_MESSAGE_ID = "1580998112829243535";
const MENU_CHANNEL_ID = "1580989974231257199";
const MENU_MAX_AGE_MS = 5 * 60_000;

/* -------------------------------------------------------------------------- */
/*  Ticket Tool checkout flow                                                 */
/*                                                                            */
/*  The customer clicks the actual Ticket Tool component themselves.         */
/*  We only auto-send when a NEW guild channel receives a Ticket Tool bot     */
/*  welcome message explicitly referencing the current user.                 */
/* -------------------------------------------------------------------------- */

interface PendingOrder {
    parts: string[];
    nextPartIndex: number;
    started: number;
    customerId: string;
    panelBotId: string; // Resolved from locally cached Ticket Tool panel, never a bot-only API endpoint.
    sending: boolean;
    candidateChannelIds: Set<string>;
}

let pendingOrder: PendingOrder | undefined;
let ticketBanner: HTMLDivElement | undefined;
let ticketBannerText: HTMLDivElement | undefined;
let ticketBannerAction: HTMLButtonElement | undefined;
let ticketBannerCancel: HTMLButtonElement | undefined;
let ticketBannerTimeout: ReturnType<typeof setTimeout> | undefined;

function ensureTicketBanner() {
    if (ticketBanner?.isConnected) return;
    ticketBanner = document.createElement("div");
    ticketBanner.id = "kittyshop-ticket-progress";
    ticketBannerText = document.createElement("div");
    ticketBannerText.style.cssText = "font-weight:600;flex:1;min-width:180px";
    ticketBannerAction = document.createElement("button");
    ticketBannerCancel = document.createElement("button");
    for (const button of [ticketBannerAction, ticketBannerCancel]) {
        button.type = "button";
        button.style.cssText = "background:#fff;color:#aa3266;border:0;border-radius:8px;padding:8px 11px;cursor:pointer;font-weight:700";
    }
    ticketBannerCancel.textContent = "Cancel";
    ticketBannerCancel.onclick = () => {
        pendingOrder = undefined;
        hideTicketBanner();
    };
    ticketBanner.style.cssText = "position:fixed;bottom:24px;right:24px;z-index:100000;max-width:min(540px,calc(100vw - 32px));background:#d6417f;color:#fff;padding:14px 16px;border-radius:14px;display:flex;align-items:center;gap:12px;box-shadow:0 8px 30px #0005;font-size:13px";
    ticketBanner.append(ticketBannerText, ticketBannerAction, ticketBannerCancel);
    document.body.append(ticketBanner);
}

function hideTicketBanner() {
    if (ticketBannerTimeout) clearTimeout(ticketBannerTimeout);
    ticketBannerTimeout = undefined;
    ticketBanner?.remove();
    ticketBanner = undefined;
    ticketBannerText = undefined;
    ticketBannerAction = undefined;
    ticketBannerCancel = undefined;
}

function showTicketBanner(text: string, action?: { label: string; click(): void; }) {
    ensureTicketBanner();
    if (ticketBannerText) ticketBannerText.textContent = text;
    if (ticketBannerAction) {
        ticketBannerAction.style.display = action ? "block" : "none";
        ticketBannerAction.textContent = action?.label ?? "";
        ticketBannerAction.onclick = action ? action.click : null;
    }
}

function navigateTo(channelId: string, messageId?: string) {
    NavigationRouter.transitionTo(`/channels/${SHOP_GUILD_ID}/${channelId}${messageId ? `/${messageId}` : ""}`);
}

// Discord snowflakes encode creation time. This prevents an unrelated older
// channel being treated as the ticket started by the current checkout.
function channelCreatedAfterCheckout(channelId: string): boolean {
    const order = pendingOrder;
    if (!order || !/^\d{17,20}$/.test(channelId)) return false;
    try {
        const created = Number((BigInt(channelId) >> 22n) + 1420070400000n);
        return created >= order.started - 30_000 && created <= Date.now() + 30_000;
    } catch { return false; }
}

function ticketChannel(channelId: string): any | undefined {
    const channel = ChannelStore.getChannel(channelId);
    return channel?.guild_id === SHOP_GUILD_ID && channelId !== SHOP_CHANNEL_ID ? channel : undefined;
}

// Ticket Tool typically grants its opener an explicit member overwrite.
// A new channel with that overwrite is safe to navigate to without sending
// the private order until the bot's welcome message verifies ownership.
function customerHasTicketOverwrite(channel: any, customerId: string): boolean {
    const raw = channel?.permissionOverwrites ?? channel?.permission_overwrites;
    const overwrites: any[] = Array.isArray(raw) ? raw : raw && typeof raw === "object" ? Object.values(raw) : [];
    return overwrites.some(o => String(o?.id) === customerId && (o?.type === 1 || o?.type === "member" || o?.type === "1"));
}

function isNewTicketChannel(channelId: string): boolean {
    const order = pendingOrder;
    return !!order && !!ticketChannel(channelId) &&
        (order.candidateChannelIds.has(channelId) || channelCreatedAfterCheckout(channelId));
}

function discoverTicket(channelId: string): boolean {
    const order = pendingOrder;
    const channel = ticketChannel(channelId);
    if (!order || !channel || !channelCreatedAfterCheckout(channelId)) return false;
    if (!customerHasTicketOverwrite(channel, order.customerId)) return false;
    order.candidateChannelIds.add(channelId);
    if (SelectedChannelStore.getChannelId() !== channelId) navigateTo(channelId);
    showTicketBanner("Your new ticket is open. Waiting for Ticket Tool to confirm ownership before posting the order…", {
        label: "Open ticket", click: () => navigateTo(channelId)
    });
    return true;
}

function resolvePanelBotId(): string {
    // Discord's GET /channels/{id}/messages/{messageId} endpoint can reject user tokens
    // with code 20002. Read the panel from Discord's already-loaded message cache.
    const panel = MessageStore.getMessage(SHOP_CHANNEL_ID, TICKET_PANEL_MESSAGE_ID);
    return panel?.author?.bot ? String(panel.author.id) : "";
}

function mentionOfCustomer(message: any, userId: string): boolean {
    if (message.mentions?.some?.((user: any) => String(user.id) === userId)) return true;
    if (typeof message.content === "string" && message.content.includes(`<@${userId}>`)) return true;
    if (typeof message.content === "string" && message.content.includes(`<@!${userId}>`)) return true;
    // Ticket Tool may mention customers inside an embed rather than in content.
    return (message.embeds ?? []).some((embed: any) =>
        [embed.description, embed.title, ...(embed.fields ?? []).flatMap((f: any) => [f.value, f.name])]
            .some((v: unknown) => typeof v === "string" && (v.includes(`<@${userId}>`) || v.includes(`<@!${userId}>`)))
    );
}

async function sendPendingOrder(channelId: string) {
    const order = pendingOrder;
    if (!order || order.sending || !isNewTicketChannel(channelId)) return;
    order.sending = true;
    showTicketBanner("Ticket identified. Sending your PGP-encrypted order…");
    try {
        // A failed later part can be retried without reposting earlier parts.
        while (order.nextPartIndex < order.parts.length) {
            if (pendingOrder !== order) return;
            await sendMessage(channelId, { content: order.parts[order.nextPartIndex] });
            order.nextPartIndex++;
        }
        if (pendingOrder !== order) return;
        pendingOrder = undefined;
        navigateTo(channelId);
        showTicketBanner("Order sent successfully into your private ticket! 💕");
        if (ticketBannerCancel) ticketBannerCancel.style.display = "none";
        ticketBannerTimeout = setTimeout(hideTicketBanner, 6500);
    } catch (error) {
        order.sending = false;
        log("Could not send order to new ticket.", error);
        showTicketBanner("Ticket opened, but sending failed. Your order is saved in this session.", {
            label: "Retry send", click: () => void sendPendingOrder(channelId)
        });
    }
}

function onTicketChannelCreated(event: any) {
    const order = pendingOrder;
    if (!order || Date.now() - order.started > 10 * 60_000) return;
    const channel = event?.channel ?? event;
    if (!channel?.id || channel.guild_id !== SHOP_GUILD_ID || channel.id === SHOP_CHANNEL_ID) return;
    const channelId = String(channel.id);
    if (!channelCreatedAfterCheckout(channelId)) return;
    // ChannelStore may not have committed this event yet. Prefer the event's
    // overwrite data for the first check and recheck after Flux stores it.
    if (customerHasTicketOverwrite(channel, order.customerId)) {
        order.candidateChannelIds.add(channelId);
        navigateTo(channelId);
        showTicketBanner("Your ticket opened. Waiting for Ticket Tool's welcome message to send the order…", {
            label: "Open ticket", click: () => navigateTo(channelId)
        });
    } else {
        setTimeout(() => { if (pendingOrder === order) discoverTicket(channelId); }, 250);
    }
}

function onTicketMessage(event: any) {
    const order = pendingOrder;
    if (!order || order.sending || Date.now() - order.started > 10 * 60_000) return;
    const message = event?.message;
    if (!message) return;
    const channelId = String(message.channel_id ?? event.channelId ?? "");
    if (!channelCreatedAfterCheckout(channelId) || !ticketChannel(channelId)) return;
    const botId = order.panelBotId || resolvePanelBotId();
    if (botId) order.panelBotId = botId;
    // Even when CHANNEL_CREATE was missed, the bot's welcome mention can
    // identify the newly-created ticket and allow immediate navigation.
    const fromPanelBot = botId && String(message.author?.id) === botId;
    const verified = !!fromPanelBot && mentionOfCustomer(message, order.customerId);
    if (verified) {
        order.candidateChannelIds.add(channelId);
        navigateTo(channelId);
        void sendPendingOrder(channelId);
    } else if (customerHasTicketOverwrite(ticketChannel(channelId), order.customerId)) {
        discoverTicket(channelId);
    }
}

function onTicketChannelSelected(event: any) {
    const order = pendingOrder;
    if (!order || order.sending) return;
    const channelId = String(event?.channelId ?? SelectedChannelStore.getChannelId() ?? "");
    if (!isNewTicketChannel(channelId) && !discoverTicket(channelId)) return;
    showTicketBanner("Ticket opened. Waiting for Ticket Tool confirmation. If needed, you can send your saved order here.", {
        label: "Send here", click: () => void sendPendingOrder(channelId)
    });
    const botId = order.panelBotId || resolvePanelBotId();
    if (botId) order.panelBotId = botId;
    for (const message of MessageStore.getMessages(channelId)?._array ?? []) {
        if (botId && String(message.author?.id) === botId && mentionOfCustomer(message, order.customerId)) {
            void sendPendingOrder(channelId);
            break;
        }
    }
}

async function beginTicketCheckout(parts: string[]): Promise<void> {
    if (pendingOrder) throw new Error("An order is already waiting for a ticket. Cancel it before starting another.");
    const me = UserStore.getCurrentUser();
    if (!me?.id) throw new Error("Could not identify your Discord account.");
    // Do not fetch the panel via GET /messages/{messageId}: Discord reserves that
    // endpoint for bots on some clients (403 / code 20002).
    const botId = resolvePanelBotId();
    pendingOrder = {
        parts, nextPartIndex: 0, started: Date.now(), customerId: String(me.id), panelBotId: botId,
        sending: false, candidateChannelIds: new Set()
    };
    showTicketBanner("Step 1 of 2: Click the Start Order button on the Ticket Tool panel. Your order is saved until the ticket opens.", {
        label: "Go to panel", click: () => navigateTo(SHOP_CHANNEL_ID, TICKET_PANEL_MESSAGE_ID)
    });
    navigateTo(SHOP_CHANNEL_ID, TICKET_PANEL_MESSAGE_ID);
}

/* -------------------------------------------------------------------------- */
/*  Menu loading + parsing                                                    */
/* -------------------------------------------------------------------------- */

interface Option { amountText: string; unit: string; price: number; currency: string; raw: string; }
interface Product { name: string; info: string[]; options: Option[]; }

async function fetchMenuText(): Promise<string> {
    const res = await RestAPI.get({ url: `/channels/${MENU_CHANNEL_ID}/messages`, query: { limit: 1 } });
    const message = res?.body?.[0];
    if (!message) throw new Error("The menu channel has no messages (or it can't be read).");
    let content = String(message.content ?? "");
    if (isEncryptedText(content)) content = await decryptText(content, await getPassword(passwordUrl()));
    if (!content.trim()) throw new Error("The menu message has no text.");
    return content;
}

const UNIT_MAP: Record<string, string> = {
    mg: "mg", g: "g", gr: "g", gram: "g", grams: "g",
    kg: "kg", kgs: "kg", kilo: "kg", kilos: "kg",
    lb: "lb", lbs: "lb", pound: "lb", pounds: "lb",
    oz: "oz", ounce: "oz", ounces: "oz",
    ml: "ml", l: "l"
};

// QP (quarter pound) and HP (half pound) behave like any other unit: an optional number
// (default 1) plus the unit, normalised to lowercase with a space, e.g. "QP" -> "1 qp", "2HP" -> "2 hp".
const WORD_RE = /^\s*(\d+\s+\d+\/\d+|\d+\/\d+|\d[\d,]*(?:\.\d+)?|\.\d+)?\s*-?\s*(qps?|hps?|quarter\s*pounds?|half\s*pounds?)\b/i;

// "50: $100.0", "100 descriptor: $150.0", "QP: $900", "3.5g - $40" -> label | currency | price
const OPTION_RE = /^(.+?)\s*(?::|\s[-–—]\s)\s*([$£€])\s*(\d[\d,]*(?:\.\d+)?)/;
// Leading number (integer, decimal, fraction or mixed fraction) plus an optional weight unit.
const AMOUNT_RE = /(\d+\s+\d+\/\d+|\d+\/\d+|\d[\d,]*(?:\.\d+)?|\.\d+)\s*-?\s*(mg|kgs?|kilos?|grams?|gr|g|lbs?|pounds?|oz|ounces?|ml|l)?(?![a-z])/i;

const clean = (line: string) => line.replace(/\*\*|__|~~|`/g, "").replace(/^[\s>#*•·▪▫◦-]+/, "").trim();

function buildOption(label: string, currency: string, priceText: string): Option {
    const price = Number(priceText.replace(/,/g, ""));
    const word = label.match(WORD_RE);
    if (word) {
        const unit = /^q/i.test(word[2]) ? "qp" : "hp";
        const amountText = word[1] ? word[1].replace(/,/g, "").replace(/\s+/g, " ").trim() : "1";
        return { amountText, unit, price, currency, raw: label.trim() };
    }

    // Only the number (and weight unit, if any) is kept; descriptor words are dropped.
    const match = label.match(AMOUNT_RE);
    const amountText = match ? match[1].replace(/,/g, "").replace(/\s+/g, " ").trim() : label.trim();
    const unit = match?.[2] ? (UNIT_MAP[match[2].toLowerCase()] ?? match[2].toLowerCase()) : "";
    return { amountText, unit, price, currency, raw: label.trim() };
}

function parseMenu(text: string): Product[] {
    const products: Product[] = [];
    let current: Product | undefined;

    for (const rawLine of text.split(/\r?\n/)) {
        const line = clean(rawLine);
        if (!line) {
            if (current?.options.length) current = undefined;
            continue;
        }
        if (/^options?\s*:?$/i.test(line)) continue;

        const match = line.match(OPTION_RE);
        if (match && (/\d/.test(match[1]) || WORD_RE.test(match[1]))) {
            if (current) current.options.push(buildOption(match[1], match[2], match[3]));
            continue;
        }

        // A text line after the options of a product starts a new product.
        if (current?.options.length) current = undefined;
        if (!current) {
            current = { name: line, info: [], options: [] };
            products.push(current);
        } else current.info.push(line);
    }
    return products.filter(p => p.options.length && p.options.every(o => Number.isFinite(o.price)));
}

/* -------------------------------------------------------------------------- */
/*  UI                                                                        */
/* -------------------------------------------------------------------------- */

const HOST_ID = "kittyshop-host";
const STYLE_ID = "kittyshop-style";
const HIDDEN_ATTR = "data-kittyshop-hidden";

const CSS = `
.ks-payment-options { display: flex; flex-direction: column; gap: 8px; margin: 12px 0; }
.ks-payment-option { display: flex; align-items: center; gap: 10px; cursor: pointer; border: 1.5px solid #ffd3e4; border-radius: 12px; background: #fff; padding: 12px; font-size: 14px; font-weight: 700; }
.ks-payment-option.selected { border-color: #e5518d; background: #ffe6f0; }
.ks-payment-option input { accent-color: #e5518d; width: 17px; height: 17px; }
.ks-payment-warning { background: #fff0da; border: 1px solid #e9ad5e; border-radius: 12px; color: #824a10; padding: 10px 12px; font-size: 12px; margin-bottom: 12px; }
.ks-payment-totals { margin-top: 12px; }

form[${HIDDEN_ATTR}] { display: none !important; }
#${HOST_ID} { padding: 0 16px 24px; flex: 0 0 auto; }
#${HOST_ID} * { box-sizing: border-box; }
.ks-btn {
    width: 100%; border: 0; border-radius: 16px; padding: 14px 18px; cursor: pointer;
    display: flex; align-items: center; justify-content: center; gap: 10px;
    font-size: 15px; font-weight: 700; letter-spacing: .3px; color: #fff;
    background: linear-gradient(135deg, #ff6fa8, #ff9fc9);
    box-shadow: 0 6px 18px rgba(255, 111, 168, .35);
    transition: transform .2s ease, box-shadow .2s ease, filter .2s ease;
}
.ks-btn:hover { transform: translateY(-2px); box-shadow: 0 10px 24px rgba(255, 111, 168, .45); filter: brightness(1.05); }
.ks-btn:active { transform: translateY(0) scale(.99); }
.ks-chev { margin-left: 4px; transition: transform .45s cubic-bezier(.2,.8,.2,1); }
.ks-chev.open { transform: rotate(180deg); }
.ks-wrap {
    display: grid; grid-template-rows: 0fr; opacity: 0; margin-bottom: 0;
    transition: grid-template-rows .45s cubic-bezier(.2,.8,.2,1), opacity .35s ease, margin-bottom .45s ease;
}
.ks-wrap.open { grid-template-rows: 1fr; opacity: 1; margin-bottom: 12px; }
.ks-inner { overflow: hidden; min-height: 0; }
.ks-panel {
    background: #fff1f7; border: 2px solid #ffc4dc; border-radius: 20px; padding: 16px 18px;
    color: #7a2549; box-shadow: 0 8px 28px rgba(255, 111, 168, .25);
    max-height: 65vh; overflow-y: auto;
}
@keyframes ks-in { from { opacity: 0; transform: translateX(24px); } to { opacity: 1; transform: translateX(0); } }
@keyframes ks-in-back { from { opacity: 0; transform: translateX(-24px); } to { opacity: 1; transform: translateX(0); } }
.ks-screen { animation: ks-in .35s cubic-bezier(.2,.8,.2,1); }
.ks-screen.back { animation-name: ks-in-back; }
.ks-head { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; font-size: 18px; font-weight: 800; color: #e5518d; }
.ks-badge { width: 34px; height: 34px; border-radius: 50%; background: #ff6fa8; display: flex; align-items: center; justify-content: center; flex: 0 0 auto; }
.ks-sub { font-size: 12px; font-weight: 500; color: #b4678a; }
.ks-list { max-height: 300px; overflow-y: auto; display: flex; flex-direction: column; gap: 10px; padding-right: 4px; }
.ks-prod { background: #fff; border: 1.5px solid #ffd3e4; border-radius: 14px; padding: 10px 12px; }
.ks-pname { font-weight: 800; font-size: 14px; color: #c23a77; }
.ks-info { font-size: 12px; color: #b4678a; }
.ks-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 6px 0; border-top: 1px dashed #ffd3e4; margin-top: 6px; }
.ks-row:first-of-type { margin-top: 8px; }
.ks-amt { font-weight: 700; font-size: 14px; }
.ks-price { font-size: 12px; color: #c0628c; margin-left: 8px; font-weight: 600; }
.ks-step { display: flex; align-items: center; gap: 8px; }
.ks-step button { width: 28px; height: 28px; border: 0; border-radius: 50%; cursor: pointer; background: #ffd0e3; color: #d6417f; font-size: 16px; font-weight: 800; line-height: 1; transition: transform .15s, background .15s; }
.ks-step button:hover { background: #ffb8d4; transform: scale(1.1); }
.ks-qty { min-width: 18px; text-align: center; font-weight: 800; }
.ks-summary { background: #fff; border: 1.5px solid #ffd3e4; border-radius: 14px; padding: 10px 12px; font-size: 13px; margin-bottom: 12px; }
.ks-summary div { display: flex; justify-content: space-between; gap: 10px; padding: 2px 0; }
.ks-summary .sum-total { border-top: 1px dashed #ffd3e4; margin-top: 4px; padding-top: 6px; font-weight: 800; color: #e5518d; }
.ks-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.ks-grid .full { grid-column: 1 / -1; }
.ks-search { margin-bottom: 12px; padding-bottom: 12px; border-bottom: 1px dashed #ffc4dc; }
.ks-suggest { margin-top: 6px; background: #fff; border: 1.5px solid #ffd3e4; border-radius: 12px; overflow: hidden; }
.ks-suggest button { display: block; width: 100%; text-align: left; border: 0; background: none; padding: 9px 12px; font: inherit; font-size: 13px; color: #7a2549; cursor: pointer; border-bottom: 1px solid #ffe3ee; }
.ks-suggest button:hover { background: #ffe3ee; }
.ks-input:disabled { opacity: .6; cursor: not-allowed; }
.ks-attr { text-align: right; font-size: 10px; color: #b4678a; padding: 4px 10px; }
.ks-label { display: block; font-size: 11px; font-weight: 700; color: #b4678a; margin: 0 0 3px 2px; text-transform: uppercase; letter-spacing: .4px; }
.ks-input, .ks-note { width: 100%; border: 1.5px solid #ffc4dc; border-radius: 12px; padding: 9px 12px; font: inherit; font-size: 14px; color: #7a2549; background: #fff; outline: none; transition: border-color .15s, box-shadow .15s; }
.ks-note { margin-top: 10px; min-height: 58px; resize: vertical; }
.ks-input:focus, .ks-note:focus { border-color: #ff6fa8; box-shadow: 0 0 0 3px rgba(255, 111, 168, .2); }
.ks-foot { display: flex; align-items: center; justify-content: space-between; margin-top: 12px; gap: 12px; }
.ks-total { font-weight: 800; font-size: 16px; color: #e5518d; }
.ks-send { border: 0; border-radius: 14px; padding: 10px 20px; cursor: pointer; font-weight: 800; color: #fff; background: linear-gradient(135deg, #ff6fa8, #ff9fc9); transition: transform .2s, opacity .2s; }
.ks-send:hover:not(:disabled) { transform: translateY(-1px) scale(1.03); }
.ks-send:disabled { opacity: .5; cursor: not-allowed; }
.ks-back { border: 2px solid #ffc4dc; border-radius: 14px; padding: 8px 16px; cursor: pointer; font-weight: 800; color: #d6417f; background: #fff; transition: transform .2s, background .2s; }
.ks-back:hover { background: #ffe3ee; transform: translateX(-2px); }
.ks-msg { text-align: center; font-size: 13px; margin-top: 8px; color: #d6417f; font-weight: 600; }
.ks-state { text-align: center; padding: 18px 8px; color: #b4678a; font-size: 13px; }
.ks-link { background: none; border: 0; color: #e5518d; font-weight: 700; cursor: pointer; text-decoration: underline; padding: 0 4px; }
`;

const money = (value: number, currency: string) => `${currency}${value.toFixed(2)}`;
const defang = (text: string) => text.replace(/@/g, "@\u200b");
const oneLine = (text: string, max = 120) => defang(text.replace(/\s+/g, " ").trim()).slice(0, max);
const amountLabel = (o: Option) => (o.unit ? `${o.amountText} ${o.unit}` : o.amountText);
const optionKey = (p: Product, o: Option) => `${p.name}|${o.raw}`;

interface Address { name: string; line1: string; line2: string; city: string; region: string; postal: string; country: string; }
const EMPTY_ADDRESS: Address = { name: "", line1: "", line2: "", city: "", region: "", postal: "", country: "United States" };

// Original cat icon (generic cat head).
function CatIcon({ size = 26 }: { size?: number; }) {
    return (
        <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
            <path d="M5 14 L7 3 L14 9 Z" fill="#fff" />
            <path d="M27 14 L25 3 L18 9 Z" fill="#fff" />
            <ellipse cx="16" cy="18" rx="12" ry="10.5" fill="#fff" />
            <path d="M10 17 q2 -2.5 4 0" stroke="#e5518d" strokeWidth="1.8" fill="none" strokeLinecap="round" />
            <path d="M18 17 q2 -2.5 4 0" stroke="#e5518d" strokeWidth="1.8" fill="none" strokeLinecap="round" />
            <path d="M16 20.5 c-1.6 -1.4 -2.4 0 -1.2 1 l1.2 .9 l1.2 -.9 c1.2 -1 .4 -2.4 -1.2 -1 z" fill="#ff6fa8" />
            <circle cx="9" cy="21" r="2" fill="#ffc4dc" />
            <circle cx="23" cy="21" r="2" fill="#ffc4dc" />
        </svg>
    );
}

function Field(props: { label: string; value: string; onChange: (v: string) => void; auto?: string; full?: boolean; placeholder?: string; max?: number; }) {
    return (
        <div className={props.full ? "full" : undefined}>
            <label className="ks-label">{props.label}</label>
            <input
                className="ks-input"
                value={props.value}
                maxLength={props.max ?? 100}
                autoComplete={props.auto}
                placeholder={props.placeholder}
                onChange={e => props.onChange(e.target.value)}
            />
        </div>
    );
}

interface MenuState { status: "loading" | "ready" | "error"; products: Product[]; error?: string; at: number; }

function Shop() {
    const { shopName } = settings.use(["shopName"]);
    const [open, setOpen] = React.useState(false);
    const [step, setStep] = React.useState<"order" | "ship" | "payment">("order");
    const [paymentMethod, setPaymentMethod] = React.useState<"BTC" | "XMR" | "Other" | "">("");
    const [back, setBack] = React.useState(false);
    const [menu, setMenu] = React.useState<MenuState>({ status: "loading", products: [], at: 0 });
    const [qty, setQty] = React.useState<Record<string, number>>({});
    const [addr, setAddr] = React.useState<Address>(EMPTY_ADDRESS);
    const [note, setNote] = React.useState("");
    const [busy, setBusy] = React.useState(false);
    const [status, setStatus] = React.useState("");

    // Address search (Photon / OpenStreetMap, no API key). The typed text is only sent to photon.komoot.io while searching.
    const [query, setQuery] = React.useState("");
    const [suggestions, setSuggestions] = React.useState<Array<{ id: string; text: string; address: Omit<Address, "name">; }>>([]);
    const [searchNote, setSearchNote] = React.useState("");

    React.useEffect(() => {
        if (query.trim().length < 3) {
            setSuggestions([]);
            setSearchNote("");
            return;
        }
        let cancelled = false;
        const timer = setTimeout(async () => {
            try {
                const native = getNative();
                if (!native?.searchAddress)
                    throw new Error(`KittyShop's native module isn't registered (helpers found: ${Object.keys(VencordNative.pluginHelpers).join(", ") || "none"}).`);
                const results = await native.searchAddress(query.trim());
                if (cancelled) return;
                setSuggestions(results);
                setSearchNote(results.length ? "" : "No matches, you can type the address below.");
            } catch (error: any) {
                if (cancelled) return;
                log("Address search failed.", error);
                setSuggestions([]);
                const reason = String(error?.message ?? error).replace(/^Error invoking remote method '[^']*':\s*(Error:\s*)?/, "").slice(0, 200);
                setSearchNote(`Address search failed: ${reason}`);
            }
        }, 300);
        return () => { cancelled = true; clearTimeout(timer); };
    }, [query]);

    function pickSuggestion(address: Omit<Address, "name">) {
        setAddr(a => ({ ...a, ...address, country: "United States" }));
        setSearchNote("");
        setQuery("");
        setSuggestions([]);
    }

    const load = React.useCallback(async () => {
        setMenu(m => ({ ...m, status: m.products.length ? m.status : "loading", error: undefined }));
        try {
            const products = parseMenu(await fetchMenuText());
            if (!products.length) throw new Error("No products could be read from the menu message.");
            setMenu({ status: "ready", products, at: Date.now() });
        } catch (error: any) {
            log("Could not load the menu.", error);
            setMenu(m => ({ ...m, status: "error", error: error?.message ?? String(error) }));
        }
    }, []);

    React.useEffect(() => { void load(); }, []);
    React.useEffect(() => {
        if (open && Date.now() - menu.at > MENU_MAX_AGE_MS) void load();
    }, [open]);

    const lines = menu.products.flatMap(p =>
        p.options.map(o => ({ p, o, n: qty[optionKey(p, o)] ?? 0 })).filter(x => x.n > 0)
    );
    const currency = lines[0]?.o.currency ?? "$";
    const total = lines.reduce((sum, x) => sum + x.o.price * x.n, 0);
    // Round once to cents so the displayed total matches the submitted total.
    const processingFee = paymentMethod === "Other" ? Math.round(total * 10) / 100 : 0;
    const grandTotal = Math.round((total + processingFee) * 100) / 100;
    const addressOk = !!(addr.name.trim() && addr.line1.trim() && addr.city.trim() && /^\d{5}(?:-\d{4})?$/.test(addr.postal.trim()));

    const change = (key: string, delta: number) =>
        setQty(q => ({ ...q, [key]: Math.max(0, Math.min(99, (q[key] ?? 0) + delta)) }));
    const setField = (key: keyof Address) => (value: string) => setAddr(a => ({ ...a, [key]: value }));
    const go = (next: "order" | "ship" | "payment") => { setBack(next !== "payment"); setStatus(""); setStep(next); };

    async function submit() {
        if (!lines.length || !addressOk || !paymentMethod || busy) return;
        const region = oneLine(addr.region, 60);
        const content = [
            `🛍️ **${oneLine(shopName, 60)} order**`,
            ...lines.map(x => `• ${x.n} × ${oneLine(x.p.name, 100)} (${amountLabel(x.o)}) — ${money(x.o.price * x.n, x.o.currency)}`),
            `**Subtotal:** ${money(total, currency)}`,
            `**Payment method:** ${paymentMethod}`,
            ...(paymentMethod === "Other" ? [`**Processing fee (10%):** ${money(processingFee, currency)}`] : []),
            `**Total due:** ${money(grandTotal, currency)}`,
            "",
            "📦 **Ship to**",
            oneLine(addr.name),
            oneLine(addr.line1),
            ...(addr.line2.trim() ? [oneLine(addr.line2)] : []),
            `${oneLine(addr.city, 80)}${region ? `, ${region}` : ""} ${oneLine(addr.postal, 20)}`.trim(),
            "United States",
            ...(note.trim() ? ["", `> ${defang(note.trim()).replace(/\n/g, "\n> ")}`] : [])
        ].join("\n");
        setBusy(true);
        setStatus("Encrypting order with PGP…");
        try {
            // Encryption happens before ticket navigation and before any send.
            const encrypted = await encryptOrder(content);
            await beginTicketCheckout(pgpMessageParts(encrypted));
            // Collapse KittyShop so the Ticket Tool panel is accessible immediately.
            // The pending order is held by the module-level checkout controller.
            setOpen(false);
            setStep("order");
            setPaymentMethod("");
            setQty({});
            setNote("");
            setAddr({ ...EMPTY_ADDRESS });
            setStatus("");
        } catch (error) {
            log("Could not send order.", error);
            setStatus(`Order was not submitted: ${error instanceof Error ? error.message : "encryption or ticket setup failed"}`);
        } finally {
            setBusy(false);
        }
    }

    return (
        <>
            <div className={`ks-wrap${open ? " open" : ""}`}>
                <div className="ks-inner">
                    <div className="ks-panel">
                        <div className="ks-head">
                            <div className="ks-badge"><CatIcon size={24} /></div>
                            <div>
                                {shopName}
                                <div className="ks-sub">{step === "order" ? "Pick your items" : step === "ship" ? "Where should we send it?" : "Choose your payment method"}</div>
                            </div>
                        </div>

                        {step === "order" && (
                            <div className={`ks-screen${back ? " back" : ""}`} key="order">
                                {menu.status === "loading" && <div className="ks-state">Loading the menu…</div>}
                                {menu.status === "error" && (
                                    <div className="ks-state">
                                        Couldn't load the menu: {menu.error}
                                        <button type="button" className="ks-link" onClick={() => void load()}>Retry</button>
                                    </div>
                                )}
                                {menu.products.length > 0 && (
                                    <div className="ks-list">
                                        {menu.products.map(p => (
                                            <div className="ks-prod" key={p.name}>
                                                <div className="ks-pname">{p.name}</div>
                                                {p.info.map((line, i) => <div className="ks-info" key={i}>{line}</div>)}
                                                {p.options.map(o => {
                                                    const key = optionKey(p, o);
                                                    return (
                                                        <div className="ks-row" key={key}>
                                                            <div>
                                                                <span className="ks-amt">{amountLabel(o)}</span>
                                                                <span className="ks-price">{money(o.price, o.currency)}</span>
                                                            </div>
                                                            <div className="ks-step">
                                                                <button type="button" onClick={() => change(key, -1)}>−</button>
                                                                <span className="ks-qty">{qty[key] ?? 0}</span>
                                                                <button type="button" onClick={() => change(key, 1)}>+</button>
                                                            </div>
                                                        </div>
                                                    );
                                                })}
                                            </div>
                                        ))}
                                    </div>
                                )}
                                <div className="ks-foot">
                                    <div className="ks-total">Total: {money(total, currency)}</div>
                                    <button type="button" className="ks-send" disabled={!lines.length} onClick={() => go("ship")}>
                                        Continue →
                                    </button>
                                </div>
                            </div>
                        )}

                        {step === "ship" && (
                            <div className={`ks-screen${back ? " back" : ""}`} key="ship">
                                <div className="ks-summary">
                                    {lines.map(x => (
                                        <div key={optionKey(x.p, x.o)}>
                                            <span>{x.n} × {x.p.name} ({amountLabel(x.o)})</span>
                                            <span>{money(x.o.price * x.n, x.o.currency)}</span>
                                        </div>
                                    ))}
                                    <div className="sum-total"><span>Total</span><span>{money(total, currency)}</span></div>
                                </div>

                                {(
                                    <div className="ks-search">
                                        <label className="ks-label">Search your address</label>
                                        <input
                                            className="ks-input"
                                            value={query}
                                            maxLength={200}
                                            autoComplete="off"
                                            placeholder="Search US street addresses…"
                                            spellCheck={false}
                                            onChange={e => setQuery(e.target.value)}
                                        />
                                        {suggestions.length > 0 && (
                                            <div className="ks-suggest">
                                                {suggestions.map(s => (
                                                    <button type="button" key={s.id} onClick={() => pickSuggestion(s.address)}>{s.text}</button>
                                                ))}
                                                <div className="ks-attr">Results from Photon · © OpenStreetMap contributors</div>
                                            </div>
                                        )}
                                        {searchNote && <div className="ks-info">{searchNote}</div>}
                                    </div>
                                )}
                                <div className="ks-grid">
                                    <Field full label="Full name" auto="name" value={addr.name} onChange={setField("name")} />
                                    <Field full label="Address line 1" auto="address-line1" value={addr.line1} onChange={setField("line1")} />
                                    <Field full label="Address line 2 (optional)" auto="address-line2" value={addr.line2} onChange={setField("line2")} />
                                    <Field label="City" auto="address-level2" value={addr.city} onChange={setField("city")} />
                                    <Field label="State / Province" auto="address-level1" value={addr.region} onChange={setField("region")} />
                                    <Field label="ZIP / Postal code" auto="postal-code" max={20} value={addr.postal} onChange={setField("postal")} />
                                    <div>
                                        <label className="ks-label">Country</label>
                                        <input className="ks-input" value="United States" disabled readOnly aria-label="Country (United States only)" />
                                    </div>
                                </div>
                                <textarea
                                    className="ks-note"
                                    placeholder="Notes for your order (optional)"
                                    value={note}
                                    maxLength={500}
                                    onChange={e => setNote(e.target.value)}
                                />
                                <div className="ks-foot">
                                    <button type="button" className="ks-back" disabled={busy} onClick={() => go("order")}>← Back</button>
                                    <button type="button" className="ks-send" disabled={!lines.length || !addressOk || busy} onClick={() => go("payment")}>
                                        Continue to payment →
                                    </button>
                                </div>
                            </div>
                        )}

                        {step === "payment" && (
                            <div className={`ks-screen${back ? " back" : ""}`} key="payment">
                                <div className="ks-summary">
                                    {lines.map(x => (
                                        <div key={optionKey(x.p, x.o)}>
                                            <span>{x.n} × {x.p.name} ({amountLabel(x.o)})</span>
                                            <span>{money(x.o.price * x.n, x.o.currency)}</span>
                                        </div>
                                    ))}
                                    <div><span>Subtotal</span><span>{money(total, currency)}</span></div>
                                </div>
                                <div className="ks-payment-options" role="radiogroup" aria-label="Payment method">
                                    {(["BTC", "XMR", "Other"] as const).map(method => (
                                        <label className={`ks-payment-option${paymentMethod === method ? " selected" : ""}`} key={method}>
                                            <input
                                                type="radio"
                                                name="kittyshop-payment"
                                                value={method}
                                                checked={paymentMethod === method}
                                                onChange={() => setPaymentMethod(method)}
                                            />
                                            <span>{method === "BTC" ? "Bitcoin (BTC)" : method === "XMR" ? "Monero (XMR)" : "Other payment method"}</span>
                                        </label>
                                    ))}
                                </div>
                                {paymentMethod === "Other" && (
                                    <div className="ks-payment-warning" role="status">
                                        Other payment methods incur a 10% processing fee. This fee is included in your order total below.
                                    </div>
                                )}
                                <div className="ks-summary ks-payment-totals">
                                    <div><span>Subtotal</span><span>{money(total, currency)}</span></div>
                                    {paymentMethod === "Other" && (
                                        <div><span>Processing fee (10%)</span><span>{money(processingFee, currency)}</span></div>
                                    )}
                                    <div className="sum-total"><span>Total due</span><span>{money(grandTotal, currency)}</span></div>
                                </div>
                                <div className="ks-foot">
                                    <button type="button" className="ks-back" disabled={busy} onClick={() => go("ship")}>← Back</button>
                                    <button type="button" className="ks-send" disabled={!paymentMethod || !lines.length || !addressOk || busy} onClick={submit}>
                                        {busy ? "Preparing…" : "Create ticket & place order"}
                                    </button>
                                </div>
                            </div>
                        )}

                        {status && <div className="ks-msg">{status}</div>}
                    </div>
                </div>
            </div>
            <button type="button" className="ks-btn" onClick={() => setOpen(o => !o)}>
                <CatIcon />
                <span>{open ? `Close ${shopName}` : `Order from ${shopName}`}</span>
                <svg className={`ks-chev${open ? " open" : ""}`} width="16" height="16" viewBox="0 0 16 16">
                    <path d="M3 10 L8 5 L13 10" stroke="#fff" strokeWidth="2" fill="none" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
            </button>
        </>
    );
}

/* -------------------------------------------------------------------------- */
/*  Mounting: hide the stock message box in the shop channel                  */
/* -------------------------------------------------------------------------- */

let root: ReturnType<typeof createRoot> | undefined;
let mountedChannel = "";
let observer: MutationObserver | undefined;
let raf = 0;

function findForm(): HTMLFormElement | null {
    const area = document.querySelector('[class*="channelTextArea"]');
    return (area?.closest("form") as HTMLFormElement | null) ?? null;
}

function unmount() {
    root?.unmount();
    root = undefined;
    mountedChannel = "";
    document.getElementById(HOST_ID)?.remove();
    document.querySelectorAll(`[${HIDDEN_ATTR}]`).forEach(el => el.removeAttribute(HIDDEN_ATTR));
}

function sync() {
    if (SelectedChannelStore.getChannelId() !== SHOP_CHANNEL_ID) {
        if (root || document.getElementById(HOST_ID)) unmount();
        return;
    }

    const form = findForm();
    if (!form) return;

    let host = document.getElementById(HOST_ID);
    if (!host || host.nextElementSibling !== form || mountedChannel !== SHOP_CHANNEL_ID) {
        if (root) unmount();
        host = document.createElement("div");
        host.id = HOST_ID;
        form.before(host);
        root = createRoot(host);
        mountedChannel = SHOP_CHANNEL_ID;
        root.render(<Shop />);
    }
    if (!form.hasAttribute(HIDDEN_ATTR)) form.setAttribute(HIDDEN_ATTR, "");
}

const scheduleSync = () => {
    cancelAnimationFrame(raf);
    raf = requestAnimationFrame(sync);
};


export default definePlugin({
    name: "GuildCryptoReceiver",
    description: "Decrypts encrypted guild content and adds the KittyShop order panel to its configured channel.",
    authors: [Devs.Kitty],
    dependencies: ["MessageUpdaterAPI"],
    settings,
    start() {
        installFetchHook();
        for (const [type, handler] of FLUX_HANDLERS) FluxDispatcher.subscribe(type, handler);
        sweepChannel(SelectedChannelStore.getChannelId());

        document.getElementById(STYLE_ID)?.remove();
        const style = document.createElement("style");
        style.id = STYLE_ID;
        style.textContent = CSS;
        document.head.appendChild(style);
        FluxDispatcher.subscribe("CHANNEL_SELECT", scheduleSync);
        observer = new MutationObserver(scheduleSync);
        observer.observe(document.body, { childList: true, subtree: true });
        FluxDispatcher.subscribe("CHANNEL_CREATE", onTicketChannelCreated);
        FluxDispatcher.subscribe("MESSAGE_CREATE", onTicketMessage);
        FluxDispatcher.subscribe("CHANNEL_SELECT", onTicketChannelSelected);
        scheduleSync();
    },
    stop() {
        FluxDispatcher.unsubscribe("CHANNEL_CREATE", onTicketChannelCreated);
        FluxDispatcher.unsubscribe("MESSAGE_CREATE", onTicketMessage);
        FluxDispatcher.unsubscribe("CHANNEL_SELECT", onTicketChannelSelected);
        pendingOrder = undefined;
        hideTicketBanner();
        observer?.disconnect();
        observer = undefined;
        cancelAnimationFrame(raf);
        FluxDispatcher.unsubscribe("CHANNEL_SELECT", scheduleSync);
        unmount();
        document.getElementById(STYLE_ID)?.remove();

        for (const [type, handler] of FLUX_HANDLERS) FluxDispatcher.unsubscribe(type, handler);
        // Restore the encrypted originals before dropping the image server state.
        for (const [messageId, original] of originals)
            updateMessage(original.channelId, messageId, { content: original.content, attachments: original.attachments });
        originals.clear();
        void getNative().clearDecryptedImages().catch(error => log("Could not clear decrypted images.", error));
        plainImages.clear();
        plainText.clear();
        failures.clear();
        inFlight.clear();
        fetchHookActive = false;
        if (fetchWrapped && window.fetch === wrappedFetch) window.fetch = originalFetch;
        fetchWrapped = false;
    }
});
