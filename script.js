
/* =========================================
   SECURE QR GENERATOR V3
   AES-256-GCM + SUPABASE
   No visible login or signup
========================================= */

// SUPABASE CONFIG
const SUPABASE_URL = "https://okbriydpndiwlkjacyps.supabase.co";
const SUPABASE_KEY = "sb_publishable_Hm8dDWFSl1Wd-A9W-umYAQ_RGd3SOSz";

const db = window.supabase.createClient(
    SUPABASE_URL,
    SUPABASE_KEY
);

let currentQR = null;
let scanner = null;
let activeObjectURL = null;

// HELPERS
function el(id) {
    return document.getElementById(id);
}

function showMessage(id, message, error = false) {
    const element = el(id);
    if (!element) return;

    element.textContent = message;
    element.classList.toggle("error", error);
}

function getHistory() {
    try {
        return JSON.parse(localStorage.getItem("secureQRHistory") || "[]");
    } catch {
        return [];
    }
}

function saveHistory(item) {
    const history = getHistory().filter(old => old.id !== item.id);
    history.unshift(item);

    localStorage.setItem(
        "secureQRHistory",
        JSON.stringify(history.slice(0, 50))
    );

    loadHistory();
}

// BACKGROUND ANONYMOUS SESSION
// No login form or account details are shown.
// Supabase anonymous sign-in is used internally for database permissions.

async function ensureAnonymousSession() {
    const { data, error } = await db.auth.getSession();

    if (error) throw error;

    if (data.session) return data.session;

    const result = await db.auth.signInAnonymously();

    if (result.error) {
        throw new Error(
            "Anonymous access is not enabled in Supabase. Enable Anonymous Sign-ins in Authentication settings."
        );
    }

    return result.data.session;
}

// CONTENT TYPE
el("contentType").addEventListener("change", () => {
    const type = el("contentType").value;

    el("textArea").classList.toggle("hidden", type !== "text");
    el("urlArea").classList.toggle("hidden", type !== "url");
    el("fileArea").classList.toggle("hidden", type !== "file");
});

el("qrFile").addEventListener("change", event => {
    const file = event.target.files[0];
    el("selectedFile").textContent = file ? file.name : "";
});

el("qrImage").addEventListener("change", scanQRFile);

// ENCRYPTION
async function deriveKey(password, salt) {
    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(password),
        "PBKDF2",
        false,
        ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt,
            iterations: 250000,
            hash: "SHA-256"
        },
        keyMaterial,
        {
            name: "AES-GCM",
            length: 256
        },
        false,
        ["encrypt", "decrypt"]
    );
}

function toBase64(bytes) {
    let binary = "";
    const chunkSize = 0x8000;

    for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(
            ...bytes.subarray(i, i + chunkSize)
        );
    }

    return btoa(binary);
}

function fromBase64(value) {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }

    return bytes;
}

async function encryptContent(data, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(password, salt);

    const encrypted = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        data
    );

    return {
        salt: toBase64(salt),
        iv: toBase64(iv),
        encrypted
    };
}

// GENERATE QR
async function generateQR() {
    const button = el("generateBtn");

    if (!window.crypto?.subtle) {
        return showMessage(
            "message",
            "Please use HTTPS or localhost.",
            true
        );
    }

    const password = el("qrPassword").value;
    const confirm = el("confirmPassword").value;
    const type = el("contentType").value;

    if (password.length < 8) {
        return showMessage(
            "message",
            "Password must contain at least 8 characters.",
            true
        );
    }

    if (password !== confirm) {
        return showMessage("message", "Passwords do not match.", true);
    }

    let data;
    let fileName = "secure-content";
    let mimeType = "text/plain";

    try {
        if (type === "text") {
            const value = el("qrContent").value;

            if (!value.trim()) throw new Error("Enter your message.");

            data = new TextEncoder().encode(value);
        }

        if (type === "url") {
            const value = el("qrUrl").value.trim();

            if (!value) throw new Error("Enter a website URL.");

            const parsed = new URL(value);

            if (!["http:", "https:"].includes(parsed.protocol)) {
                throw new Error("Only HTTP and HTTPS URLs are allowed.");
            }

            data = new TextEncoder().encode(parsed.href);
            mimeType = "text/plain";
            fileName = "website-link.txt";
        }

        if (type === "file") {
            const file = el("qrFile").files[0];

            if (!file) throw new Error("Select a file first.");

            if (file.size > 25 * 1024 * 1024) {
                throw new Error("Maximum file size is 25 MB.");
            }

            data = await file.arrayBuffer();
            fileName = file.name;
            mimeType = file.type || "application/octet-stream";
        }

        button.disabled = true;
        button.textContent = "Encrypting and uploading...";

        // Create internal anonymous session
        const session = await ensureAnonymousSession();
        const ownerId = session.user.id;

        // Encrypt in browser
        const encrypted = await encryptContent(data, password);

        const id = crypto.randomUUID();
        const path = `${ownerId}/${id}.bin`;

        const encryptedBlob = new Blob(
            [encrypted.encrypted],
            { type: "application/octet-stream" }
        );

        // Upload encrypted file
        const { error: uploadError } = await db.storage
            .from("encrypted-files")
            .upload(path, encryptedBlob, {
                contentType: "application/octet-stream",
                upsert: false
            });

        if (uploadError) throw uploadError;

        // Save metadata only. Never save the password.
        const record = {
            id,
            owner_id: ownerId,
            storage_path: path,
            salt: encrypted.salt,
            iv: encrypted.iv,
            content_type: type,
            file_name: fileName,
            mime_type: mimeType
        };

        const { error: saveError } = await db
            .from("secure_qr")
            .insert(record);

        if (saveError) {
            await db.storage
                .from("encrypted-files")
                .remove([path]);

            throw saveError;
        }

        // QR contains website URL + unique ID
        const qrURL = new URL(
            window.location.pathname,
            window.location.origin
        );

        qrURL.searchParams.set("qr", id);

        el("qrcode").innerHTML = "";

        new QRCode(el("qrcode"), {
            text: qrURL.href,
            width: 220,
            height: 220,
            correctLevel: QRCode.CorrectLevel.M
        });

        currentQR = id;
        el("qrPlaceholderText").textContent =
            "Your secure QR code is ready!";

        el("downloadBtn").disabled = false;

        saveHistory({
            id,
            file_name: fileName,
            content_type: type,
            created_at: new Date().toISOString()
        });

        showMessage("message", "Secure QR created successfully!");

        el("qrPassword").value = "";
        el("confirmPassword").value = "";

    } catch (error) {
        console.error(error);
        showMessage("message", error.message || "QR generation failed.", true);
    } finally {
        button.disabled = false;
        button.textContent = "Generate Secure QR →";
    }
}

// DOWNLOAD QR
function downloadQR() {
    const canvas = document.querySelector("#qrcode canvas");
    const image = document.querySelector("#qrcode img");

    let url;

    if (canvas) {
        url = canvas.toDataURL("image/png");
    } else if (image) {
        url = image.src;
    } else {
        return showMessage("message", "Generate a QR code first.", true);
    }

    const link = document.createElement("a");
    link.download = "Secure-QR.png";
    link.href = url;
    link.click();
}

// DECRYPT QR
async function decryptQR() {
    const id = new URLSearchParams(window.location.search).get("qr");
    const password = el("decryptPassword").value;
    const button = el("decryptBtn");

    if (!id) {
        return showMessage("decryptMessage", "Invalid QR link.", true);
    }

    if (!password) {
        return showMessage("decryptMessage", "Enter your password.", true);
    }

    try {
        button.disabled = true;
        button.textContent = "Unlocking...";

        await ensureAnonymousSession();

        const { data: record, error } = await db
            .from("secure_qr")
            .select("id,storage_path,salt,iv,content_type,file_name,mime_type")
            .eq("id", id)
            .single();

        if (error) throw error;

        const { data: encryptedFile, error: downloadError } = await db.storage
            .from("encrypted-files")
            .download(record.storage_path);

        if (downloadError) throw downloadError;

        const encryptedData = await encryptedFile.arrayBuffer();

        const key = await deriveKey(
            password,
            fromBase64(record.salt)
        );

        // Wrong password causes AES-GCM authentication failure
        const decrypted = await crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv: fromBase64(record.iv)
            },
            key,
            encryptedData
        );

        const blob = new Blob(
            [decrypted],
            { type: record.mime_type || "application/octet-stream" }
        );

        displayDecryptedContent(blob, record);

        showMessage("decryptMessage", "Content unlocked successfully!");

        el("decryptPassword").value = "";

    } catch (error) {
        console.error(error);
        el("decryptedResult").innerHTML = "";

        showMessage(
            "decryptMessage",
            "Access denied. Wrong password or unavailable QR content.",
            true
        );
    } finally {
        button.disabled = false;
        button.textContent = "Unlock Content →";
    }
}

// DISPLAY DECRYPTED CONTENT
function displayDecryptedContent(blob, record) {
    const result = el("decryptedResult");
    result.innerHTML = "";

    if (activeObjectURL) {
        URL.revokeObjectURL(activeObjectURL);
    }

    activeObjectURL = URL.createObjectURL(blob);

    const mime = record.mime_type || "";

    if (mime.startsWith("image/")) {
        const image = document.createElement("img");
        image.src = activeObjectURL;
        image.alt = "Decrypted image";
        image.className = "decrypted-image";
        result.appendChild(image);

    } else if (mime.startsWith("video/")) {
        const video = document.createElement("video");
        video.src = activeObjectURL;
        video.controls = true;
        video.className = "decrypted-media";
        result.appendChild(video);

    } else if (mime.startsWith("audio/")) {
        const audio = document.createElement("audio");
        audio.src = activeObjectURL;
        audio.controls = true;
        audio.className = "decrypted-media";
        result.appendChild(audio);

    } else if (mime === "application/pdf") {
        const frame = document.createElement("iframe");
        frame.src = activeObjectURL;
        frame.className = "pdf-viewer";
        frame.title = "Decrypted PDF";
        result.appendChild(frame);

    } else if (
        record.content_type === "text" ||
        record.content_type === "url" ||
        mime.startsWith("text/")
    ) {
        blob.text().then(text => {
            if (record.content_type === "url") {
                try {
                    const url = new URL(text);

                    if (["http:", "https:"].includes(url.protocol)) {
                        const link = document.createElement("a");
                        link.href = url.href;
                        link.target = "_blank";
                        link.rel = "noopener noreferrer";
                        link.textContent = url.href;
                        result.appendChild(link);
                        return;
                    }
                } catch {}
            }

            const output = document.createElement("pre");
            output.textContent = text;
            result.appendChild(output);
        });

    } else {
        const link = document.createElement("a");
        link.href = activeObjectURL;
        link.download = record.file_name || "secure-file";
        link.textContent = "↓ Download Decrypted File";
        result.appendChild(link);
    }
}

// CAMERA SCANNER
async function startScanner() {
    try {
        if (!window.Html5Qrcode) {
            throw new Error("Scanner library unavailable.");
        }

        if (scanner) await stopScanner();

        scanner = new Html5Qrcode("reader");

        await scanner.start(
            { facingMode: "environment" },
            { fps: 10, qrbox: 250 },
            decodedText => {
                handleScannedQR(decodedText);
                stopScanner();
            },
            () => {}
        );

        showMessage("scanStatus", "Camera scanner started.");

    } catch (error) {
        showMessage(
            "scanStatus",
            "Camera unavailable. Try uploading a QR image.",
            true
        );
    }
}

async function stopScanner() {
    if (!scanner) return;

    try {
        if (scanner.isScanning) {
            await scanner.stop();
        }

        await scanner.clear();
    } catch (error) {
        console.warn(error);
    }

    scanner = null;
}

// QR IMAGE SCAN
async function scanQRFile(event) {
    const file = event.target.files[0];
    if (!file) return;

    let imageScanner;

    try {
        imageScanner = new Html5Qrcode("reader");
        const decoded = await imageScanner.scanFile(file, true);

        handleScannedQR(decoded);
        showMessage("scanStatus", "QR scanned successfully.");

    } catch (error) {
        showMessage("scanStatus", "Unable to read this QR image.", true);
    } finally {
        if (imageScanner) {
            try {
                await imageScanner.clear();
            } catch {}
        }

        event.target.value = "";
    }
}

function handleScannedQR(value) {
    try {
        const url = new URL(value);

        if (
            url.origin === window.location.origin &&
            url.searchParams.has("qr")
        ) {
            window.location.href = url.href;
        } else {
            showMessage(
                "scanStatus",
                "This is not a valid Secure QR link.",
                true
            );
        }
    } catch {
        showMessage("scanStatus", "Invalid QR code.", true);
    }
}

// LOCAL HISTORY
function loadHistory() {
    const history = getHistory();
    const list = el("historyList");

    list.innerHTML = "";

    el("totalQRCount").textContent = history.length;
    el("historyCount").textContent = history.length;

    if (!history.length) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = "No QR history available.";
        list.appendChild(empty);
        return;
    }

    history.forEach(item => {
        const div = document.createElement("div");
        div.className = "history-item";

        const info = document.createElement("div");

        const title = document.createElement("h3");
        title.textContent = item.file_name || item.content_type;

        const date = document.createElement("p");
        date.className = "muted";
        date.textContent = new Date(item.created_at).toLocaleString();

        info.append(title, date);

        const button = document.createElement("button");
        button.textContent = "Open QR";
        button.onclick = () => {
            const url = new URL(window.location.href);
            url.search = "";
            url.hash = "";
            url.searchParams.set("qr", item.id);
            window.location.href = url.href;
        };

        div.append(info, button);
        list.appendChild(div);
    });
}

// LANGUAGE
const translations = {
    en: {
        dashboard: "Dashboard",
        generator: "Generate QR",
        scanner: "QR Scanner",
        history: "QR History",
        settings: "Settings"
    },
    ta: {
        dashboard: "முகப்பு",
        generator: "QR உருவாக்கு",
        scanner: "QR ஸ்கேனர்",
        history: "QR வரலாறு",
        settings: "அமைப்புகள்"
    },
    te: {
        dashboard: "డాష్‌బోర్డ్",
        generator: "QR సృష్టించండి",
        scanner: "QR స్కానర్",
        history: "QR చరిత్ర",
        settings: "సెట్టింగ్‌లు"
    },
    hi: {
        dashboard: "डैशबोर्ड",
        generator: "QR बनाएं",
        scanner: "QR स्कैनर",
        history: "QR इतिहास",
        settings: "सेटिंग्स"
    }
};

function changeLanguage() {
    const language = el("languageSelect").value;
    const words = translations[language];

    document.documentElement.lang = language;

    const links = document.querySelectorAll(".sidebar nav a");
    const keys = ["dashboard", "generator", "scanner", "history", "settings"];

    // Keep icons while changing only the text
    const icons = ["▦ ", "▣ ", "⌗ ", "◷ ", "⚙ "];

    links.forEach((link, index) => {
        if (keys[index]) {
            link.textContent = icons[index] + words[keys[index]];
        }
    });

    localStorage.setItem("secureQRLanguage", language);
}

// THEME
function changeTheme() {
    const theme = el("themeSelect").value;

    document.body.classList.toggle("light", theme === "light");

    localStorage.setItem("secureQRTheme", theme);
}

// SETTINGS EVENTS
el("languageSelect").addEventListener("change", changeLanguage);
el("themeSelect").addEventListener("change", changeTheme);

// INITIALIZATION
async function initializeApp() {
    const savedLanguage =
        localStorage.getItem("secureQRLanguage") || "en";

    const savedTheme =
        localStorage.getItem("secureQRTheme") || "dark";

    el("languageSelect").value = savedLanguage;
    el("themeSelect").value = savedTheme;

    changeLanguage();
    changeTheme();
    loadHistory();

    const params = new URLSearchParams(window.location.search);

    if (params.has("qr")) {
        el("decryptPanel").classList.remove("hidden");
        el("decryptFileName").textContent =
            "This content is password protected. Enter the correct password to unlock it.";

        setTimeout(() => {
            el("decryptPanel").scrollIntoView({
                behavior: "smooth",
                block: "center"
            });
        }, 300);
    } else {
        el("decryptPanel").classList.add("hidden");
    }
}

initializeApp();
