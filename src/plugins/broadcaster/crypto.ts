/* SPDX-License-Identifier: GPL-3.0-or-later
 * Shared wire protocol for Guild Crypto Broadcaster and Receiver.
 */
export const TEXT_PREFIX = "⟦VCG1⟧"; // Old, uncompressed messages
export const TEXT_COMPRESSED_PREFIX = "⟦VCG2C⟧"; // New, compressed messages
export const TEXT_RAW_PREFIX = "⟦VCG2⟧"; // New, uncompressed fallback
export const NAME_PREFIX = "⟦VCG1N⟧";
export const IMAGE_MAGIC = new TextEncoder().encode("VCGIMG1");
const KDF_SALT = new TextEncoder().encode("vencord-guild-crypto-v1");
const enc = new TextEncoder();
const dec = new TextDecoder();

let cachedPassword = "";
let cachedUrl = "";
let cachedAt = 0;

export async function getPassword(url: string): Promise<string> {
    url = url.trim();
    if (!url) throw new Error("Configure the public raw GitHub password URL first.");
    if (cachedPassword && cachedUrl === url && Date.now() - cachedAt < 60_000) return cachedPassword;
    const response = await fetch(url, { cache: "no-store", credentials: "omit" });
    if (!response.ok) throw new Error(`Password fetch failed: HTTP ${response.status}`);
    const password = (await response.text()).trim();
    if (!password) throw new Error("The GitHub password file is empty.");
    cachedPassword = password;
    cachedUrl = url;
    cachedAt = Date.now();
    return password;
}

// PBKDF2 at 250k iterations is slow; derive once per password and reuse the key so
// loading a channel full of encrypted messages does not stall the UI.
let cachedKey: { password: string; key: Promise<CryptoKey>; } | undefined;
function keyFor(password: string): Promise<CryptoKey> {
    if (cachedKey?.password === password) return cachedKey.key;
    const key = (async () => {
        const material = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
        return crypto.subtle.deriveKey(
            { name: "PBKDF2", salt: KDF_SALT, iterations: 250_000, hash: "SHA-256" },
            material,
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
    })();
    cachedKey = { password, key };
    key.catch(() => { if (cachedKey?.key === key) cachedKey = undefined; });
    return key;
}

function toBase64(bytes: Uint8Array): string {
    let binary = "";
    const step = 0x8000;
    for (let i = 0; i < bytes.length; i += step)
        binary += String.fromCharCode(...bytes.subarray(i, i + step));
    return btoa(binary);
}
function fromBase64(value: string): Uint8Array {
    const raw = atob(value);
    return Uint8Array.from(raw, c => c.charCodeAt(0));
}

async function encryptBytes(data: Uint8Array, password: string): Promise<Uint8Array> {
    const key = await keyFor(password);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data as BufferSource));
    const out = new Uint8Array(iv.length + encrypted.length);
    out.set(iv);
    out.set(encrypted, iv.length);
    return out;
}
async function decryptBytes(data: Uint8Array, password: string): Promise<Uint8Array> {
    if (data.length < 29) throw new Error("Ciphertext is truncated.");
    const key = await keyFor(password);
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.subarray(0, 12) as BufferSource }, key, data.subarray(12) as BufferSource);
    return new Uint8Array(plain);
}


export async function encryptText(value: string, password: string): Promise<string> {
    const original = enc.encode(value);
    const compressed = await compressBytes(original);

    // Only use compression if it actually reduces the size.
    const useCompressed = compressed.length < original.length;
    const payload = useCompressed ? compressed : original;

    const encrypted = await encryptBytes(payload, password);

    return (
        (useCompressed ? TEXT_COMPRESSED_PREFIX : TEXT_RAW_PREFIX) +
        toBase64(encrypted)
    );
}


export async function decryptText(value: string, password: string): Promise<string> {
    let payload: string;
    let compressed = false;

    if (value.startsWith(TEXT_COMPRESSED_PREFIX)) {
        payload = value.slice(TEXT_COMPRESSED_PREFIX.length);
        compressed = true;
    } else if (value.startsWith(TEXT_RAW_PREFIX)) {
        payload = value.slice(TEXT_RAW_PREFIX.length);
    } else if (value.startsWith(TEXT_PREFIX)) {
        // Backward compatibility with existing VCG1 messages.
        payload = value.slice(TEXT_PREFIX.length);
    } else {
        return value;
    }

    const decrypted = await decryptBytes(fromBase64(payload), password);
    const original = compressed
        ? await decompressBytes(decrypted)
        : decrypted;

    return dec.decode(original);
}

export async function encryptName(value: string, password: string): Promise<string> {
    return NAME_PREFIX + toBase64(await encryptBytes(enc.encode(value), password));
}
export async function decryptName(value: string, password: string): Promise<string> {
    if (!value.startsWith(NAME_PREFIX)) return value;
    return dec.decode(await decryptBytes(fromBase64(value.slice(NAME_PREFIX.length)), password));
}

const MIME_EXT: Record<string, string> = {
    "image/png": "png",
    "image/jpeg": "jpg",
    "image/gif": "gif",
    "image/webp": "webp",
    "image/avif": "avif",
    "image/bmp": "bmp",
    "image/svg+xml": "svg"
};

function randomName(): string {
    return Array.from(crypto.getRandomValues(new Uint8Array(12)), b => b.toString(16).padStart(2, "0")).join("");
}

// Binary image wire format: magic[7] | mimeLen[u16] | nameLen[u16] | metadata | IV[12] | AES-GCM bytes.
// The original filename and timestamp are never uploaded: both the uploaded file name and the
// name stored in the header are random.
export async function encryptImage(file: File, password: string): Promise<File> {
    if (!file.type.startsWith("image/")) return file;
    const base = randomName();
    const mime = enc.encode(file.type || "application/octet-stream");
    const name = enc.encode(`${base}.${MIME_EXT[file.type] ?? "bin"}`);
    const encrypted = await encryptBytes(new Uint8Array(await file.arrayBuffer()), password);
    const header = new Uint8Array(IMAGE_MAGIC.length + 4 + mime.length + name.length);
    header.set(IMAGE_MAGIC, 0);
    const view = new DataView(header.buffer);
    view.setUint16(7, mime.length);
    view.setUint16(9, name.length);
    header.set(mime, 11);
    header.set(name, 11 + mime.length);
    const packed = new Uint8Array(header.length + encrypted.length);
    packed.set(header);
    packed.set(encrypted, header.length);
    return new File([packed], `${base}.vcg`, { type: "application/octet-stream" });
}

export async function decryptImage(data: ArrayBuffer, password: string): Promise<{ blob: Blob; name: string; mime: string; }> {
    const bytes = new Uint8Array(data);
    if (bytes.length < 7 + 4 + 12 + 16 || !IMAGE_MAGIC.every((b, i) => bytes[i] === b))
        throw new Error("Not a Guild Crypto image.");
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const mimeLen = view.getUint16(7);
    const nameLen = view.getUint16(9);
    const metadataEnd = 11 + mimeLen + nameLen;
    if (metadataEnd + 28 > bytes.length) throw new Error("Encrypted image header is truncated.");
    const mime = dec.decode(bytes.subarray(11, 11 + mimeLen));
    const name = dec.decode(bytes.subarray(11 + mimeLen, metadataEnd));
    const plain = await decryptBytes(bytes.subarray(metadataEnd), password);
    return { blob: new Blob([plain as BlobPart], { type: mime }), name, mime };
}

export function isEncryptedImageHeader(data: ArrayBuffer): boolean {
    const bytes = new Uint8Array(data);
    return bytes.length >= IMAGE_MAGIC.length && IMAGE_MAGIC.every((b, i) => bytes[i] === b);
}

export function isEncryptedText(value: unknown): value is string {
    return typeof value === "string" && (
        value.startsWith(TEXT_PREFIX) ||
        value.startsWith(TEXT_COMPRESSED_PREFIX) ||
        value.startsWith(TEXT_RAW_PREFIX)
    );
}
export function isEncryptedName(value: unknown): value is string {
    return typeof value === "string" && value.startsWith(NAME_PREFIX);
}

export async function transformGuildNames(value: any, guildId: string, password: string, mode: "encrypt" | "decrypt"): Promise<any> {
    if (!value || typeof value !== "object") return value;
    const transform = mode === "encrypt" ? encryptName : decryptName;
    const out = Array.isArray(value) ? [...value] : { ...value };
    if (Array.isArray(out)) {
        for (let i = 0; i < out.length; i++) out[i] = await transformGuildNames(out[i], guildId, password, mode);
        return out;
    }
    const objectGuild = String(out.guild_id ?? out.guildId ?? out.id ?? "");
    const isGuildObject = objectGuild === guildId || String(out.guild_id ?? out.guildId ?? "") === guildId;
    if (typeof out.name === "string" && (isGuildObject || out.guild_id === guildId || out.guildId === guildId)) {
        if (mode === "encrypt" && !isEncryptedName(out.name)) out.name = await transform(out.name, password);
        if (mode === "decrypt" && isEncryptedName(out.name)) out.name = await transform(out.name, password);
    }
    for (const [key, child] of Object.entries(out)) {
        if (child && typeof child === "object") out[key] = await transformGuildNames(child, guildId, password, mode);
    }
    return out;
}


async function compressBytes(input: Uint8Array): Promise<Uint8Array> {
    const stream = new Blob([input as BlobPart])
        .stream()
        .pipeThrough(new CompressionStream("deflate"));

    return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function decompressBytes(input: Uint8Array): Promise<Uint8Array> {
    const stream = new Blob([input as BlobPart])
        .stream()
        .pipeThrough(new DecompressionStream("deflate"));

    return new Uint8Array(await new Response(stream).arrayBuffer());
}