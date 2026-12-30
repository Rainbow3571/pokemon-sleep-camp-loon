"use strict";
// Pokémon Sleep 营地当前产出 / Camp Pending Drops for Loon
// 只读解密 api.sleep.pokemon.co.jp 的响应，不修改任何请求或响应，不上传数据。
// poklt = 当前已产出待领取的树果/食材；sppick = 服务器给出的技能结算记录与标记时间。
// 需要 Loon Build >= 988（$crypto.aes.decrypt / $utils.ungzip）。
// 触发路由：/auth/get-token、/auth/login（缓存 token/sid）、
// /api/support/pickup 请求侧（缓存请求体中的 sid）与响应侧（解密并发通知）。

var TOKEN_KEY = "pks_camp_token_v1";
var SID_KEY = "pks_camp_sid_v1";
var LAST_KEY = "pks_camp_signature_v1";

var BERRIES = {
    "1": "柿仔果", "2": "苹野果", "3": "橙橙果", "4": "萄葡果",
    "5": "金枕果", "6": "莓莓果", "7": "樱子果", "8": "零余果",
    "9": "勿花果", "10": "椰木果", "11": "芒芒果", "12": "木子果",
    "13": "文柚果", "14": "墨莓果", "15": "番荔果", "16": "异奇果",
    "17": "靛莓果", "18": "桃桃果"
};
var FOODS = {
    "1": "粗枝大葱", "2": "品鲜蘑菇", "3": "特选蛋", "4": "窝心洋芋",
    "5": "特选苹果", "6": "火辣香草", "7": "豆制肉", "8": "哞哞鲜奶",
    "9": "甜甜蜜", "10": "纯粹油", "11": "暖暖姜", "12": "好眠番茄",
    "13": "放松可可", "14": "美味尾巴", "15": "萌绿大豆", "16": "萌绿玉米",
    "17": "醒脑咖啡豆", "18": "沉甸甸南瓜", "19": "嫩亮酪梨"
};

function utf8Bytes(text) {
    var out = [];
    for (var i = 0; i < text.length; i++) {
        var c = text.charCodeAt(i);
        if (c < 128) out.push(c);
        else if (c < 2048) out.push(192 | (c >> 6), 128 | (c & 63));
        else out.push(224 | (c >> 12), 128 | ((c >> 6) & 63), 128 | (c & 63));
    }
    return out;
}

// RFC 1321 MD5 over UTF-8 bytes (no external crypto dependency).
function md5(text) {
    var bytes = utf8Bytes(text);
    var origLen = bytes.length * 8;
    bytes.push(128);
    while (bytes.length % 64 !== 56) bytes.push(0);
    var lo = origLen & 0xffffffff, hi = Math.floor(origLen / 4294967296);
    bytes.push(lo & 255, (lo >>> 8) & 255, (lo >>> 16) & 255, (lo >>> 24) & 255);
    bytes.push(hi & 255, (hi >>> 8) & 255, (hi >>> 16) & 255, (hi >>> 24) & 255);

    var S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    var K = [];
    for (var i = 0; i < 64; i++) K.push(Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0);
    var a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;

    function rol(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
    function add(x, y) { return (x + y) >>> 0; }

    for (var offset = 0; offset < bytes.length; offset += 64) {
        var M = [];
        for (var j = 0; j < 16; j++) {
            var p = offset + j * 4;
            M.push((bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16) | (bytes[p + 3] << 24)) >>> 0);
        }
        var A = a0, B = b0, C = c0, D = d0;
        for (var k = 0; k < 64; k++) {
            var F, g;
            if (k < 16) { F = (B & C) | (~B & D); g = k; }
            else if (k < 32) { F = (D & B) | (~D & C); g = (5 * k + 1) % 16; }
            else if (k < 48) { F = B ^ C ^ D; g = (3 * k + 5) % 16; }
            else { F = C ^ (B | ~D); g = (7 * k) % 16; }
            F = add(add(F, A), add(K[k], M[g]));
            A = D; D = C; C = B;
            B = add(B, rol(F, S[(Math.floor(k / 16) * 4) + (k % 4)]));
        }
        a0 = add(a0, A); b0 = add(b0, B); c0 = add(c0, C); d0 = add(d0, D);
    }
    return [a0, b0, c0, d0].map(function (v) {
        var s = "";
        for (var i = 0; i < 4; i++) {
            var b = (v >>> (i * 8)) & 255;
            s += (b < 16 ? "0" : "") + b.toString(16);
        }
        return s;
    }).join("");
}

function hexToBytes(hex) {
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
}

function b64ToBytes(str) {
    var alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var clean = String(str).replace(/[^A-Za-z0-9+/=]/g, "");
    var out = [];
    var buffer = 0, bits = 0;
    for (var i = 0; i < clean.length; i++) {
        if (clean[i] === "=") break;
        var idx = alphabet.indexOf(clean[i]);
        if (idx < 0) continue;
        buffer = (buffer << 6) | idx;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push((buffer >>> bits) & 255);
        }
    }
    return new Uint8Array(out);
}

function bytesToText(bytes) {
    var chunks = [];
    for (var i = 0; i < bytes.length; i += 8192) {
        var slice = bytes.subarray(i, Math.min(i + 8192, bytes.length));
        chunks.push(String.fromCharCode.apply(null, slice));
    }
    try { return decodeURIComponent(escape(chunks.join(""))); }
    catch (e) { return chunks.join(""); }
}

function header(obj, name) {
    if (!obj) return null;
    if (obj[name] != null) return obj[name];
    var lower = name.toLowerCase();
    for (var key in obj) {
        if (key.toLowerCase() === lower) return obj[key];
    }
    return null;
}

function decryptEnvelope(envelope, keyHex, ivHex) {
    if (!envelope || !envelope.pmc) throw new Error("no pmc");
    var cipher = b64ToBytes(envelope.pmc);
    // Client pads to 16-byte blocks after gzip without guaranteed PKCS#7 bytes.
    var raw = $crypto.aes.decrypt(cipher, {
        mode: "cbc", key: hexToBytes(keyHex), iv: hexToBytes(ivHex), padding: "none"
    });
    var lastError = null;
    for (var cut = 0; cut <= 16; cut++) {
        try {
            var gz = cut ? raw.subarray(0, raw.length - cut) : raw;
            return JSON.parse(bytesToText($utils.ungzip(gz)));
        } catch (e) { lastError = e; }
    }
    throw lastError || new Error("gzip decode failed");
}

function decodeTokenResponse(envelope, headers) {
    // dummy is a 19-digit integer: keep it as a string (Number would lose precision).
    var dummy = String(header(headers, "x-posl-dmy-val")).trim();
    var serverTime = parseInt(header(headers, "x-posl-s-time"), 10) || Math.floor(Date.now() / 1000);
    var digest = md5(dummy);
    var bucket = Math.floor(serverTime / 600);
    var candidates = [bucket, bucket - 1, bucket + 1];
    for (var i = 0; i < candidates.length; i++) {
        var b = candidates[i];
        var key = digest + md5("{0}.{1}".replace("{0}", b).replace("{1}", digest));
        var iv = md5("{0}:{1}".replace("{0}", dummy).replace("{1}", b));
        try { return decryptEnvelope(envelope, key, iv); } catch (e) {}
    }
    throw new Error("token decode failed");
}

function decodePickupResponse(envelope, headers, sid, token) {
    // dummy is a 19-digit integer: keep it as a string (Number would lose precision).
    var dummy = String(header(headers, "x-posl-dmy-val")).trim();
    var digest = md5(sid + "." + token + "." + dummy);
    // For decimal integers, n % 16 depends only on the last 4 digits (10^4 ≡ 0 mod 16).
    var rotation = 2 * (parseInt(dummy.slice(-4), 10) % 16);
    var key = digest + md5(digest.substring(rotation) + digest.substring(0, rotation));
    var iv = md5(sid + "!" + token + "!" + dummy);
    return decryptEnvelope(envelope, key, iv);
}

function itemLabel(entry) {
    var id = String(entry.item);
    var map = entry.typ === 3 ? BERRIES : entry.typ === 4 ? FOODS : null;
    var label = map ? map[id] : null;
    return label ? label : "物品" + id;
}

function itemName(entry) {
    return itemLabel(entry) + "×" + entry.num;
}

function hhmm(epoch) {
    var d = new Date(epoch * 1000);
    function pad(n) { return n < 10 ? "0" + n : "" + n; }
    return pad(d.getHours()) + ":" + pad(d.getMinutes());
}

function buildNotice(decoded, headers) {
    // poklt: items already produced and waiting to be tapped in camp.
    var poklt = decoded.poklt || {};
    var agg = {};
    var berryTotal = 0, foodTotal = 0, readyHelpers = 0;
    for (var pid in poklt) {
        if (!Object.prototype.hasOwnProperty.call(poklt, pid)) continue;
        var rec = poklt[pid] || {};
        var items = rec.items || [];
        if (!items.length) continue;
        readyHelpers++;
        for (var i = 0; i < items.length; i++) {
            var e = items[i];
            if (!e || !e.num) continue;
            var key = e.typ + ":" + e.item;
            if (!agg[key]) agg[key] = { label: itemLabel(e), num: 0, typ: e.typ };
            agg[key].num += e.num;
            if (e.typ === 3) berryTotal += e.num;
            else if (e.typ === 4) foodTotal += e.num;
        }
    }
    var groups = [[], []];
    for (var k in agg) {
        if (Object.prototype.hasOwnProperty.call(agg, k)) groups[agg[k].typ === 3 ? 0 : 1].push(agg[k]);
    }
    for (var g = 0; g < 2; g++) {
        groups[g].sort(function (a, b) { return b.num - a.num; });
    }
    var dropLines = [];
    for (var g2 = 0; g2 < 2; g2++) {
        if (!groups[g2].length) continue;
        dropLines.push((g2 === 0 ? "🍇 " : "🥕 ") + groups[g2].map(function (x) { return x.label + "×" + x.num; }).join(" · "));
    }
    var dropSummary = "树果 " + berryTotal + " · 食材 " + foodTotal + " · " + readyHelpers + " 只待领取";

    // sppick: server-provided skill settlement record with its marked time (not a prediction).
    var sp = decoded.sppick || null;
    var spItems = (sp && sp.items) || [];
    if (sp && (spItems.length || sp.time)) {
        var when = sp.time ? "服务器时间 " + hhmm(sp.time) : "时间未知";
        var subtitle = "技能产出 " + spItems.length + " 项 · " + when;
        var lines = spItems.length ? ["⚡ 技能结算：" + spItems.map(itemName).join("、")] : ["⚡ 技能结算：产出待结算"];
        if (dropLines.length) lines = lines.concat(dropLines);
        lines.push("🍎 当前待领取：" + dropSummary);
        return {
            title: "⚡ 技能结算",
            subtitle: subtitle,
            content: lines.join("\n"),
            signature: "skill|" + JSON.stringify(sp) + "|" + JSON.stringify(agg)
        };
    }
    if (!readyHelpers) return null;
    return {
        title: "🍎 营地当前产出",
        subtitle: dropSummary,
        content: dropLines.concat(["⚡ 暂无技能结算"]).join("\n"),
        signature: "drop|" + JSON.stringify(agg)
    };
}

function parseJsonSafe(text) {
    if (!text) return null;
    try { return JSON.parse(text); } catch (e) { return null; }
}

function handle() {
    try {
        var url = $request.url || "";
        // http-request 阶段 $response 为 undefined：此时把请求体里的 sid 持久化，
        // 避免 http-response 阶段读不到 $request.body 导致解密失败。
        if (!$response) {
            if (url.indexOf("/api/support/pickup") !== -1) {
                var reqBody = parseJsonSafe($request.body);
                if (reqBody && reqBody.sid) $persistentStore.write(String(reqBody.sid), SID_KEY);
                console.log("pks-camp-notify: request sid=" + (reqBody && reqBody.sid ? "ok" : "missing"));
            }
            return;
        }
        var headers = $response.headers || {};
        var body = parseJsonSafe($response.body);
        if (!body) return;
        if (url.indexOf("/auth/get-token") !== -1 || url.indexOf("/auth/login") !== -1) {
            var auth = decodeTokenResponse(body, headers);
            if (auth && auth.token) $persistentStore.write(auth.token, TOKEN_KEY);
            if (auth && auth.sid) $persistentStore.write(String(auth.sid), SID_KEY);
            console.log("pks-camp-notify: auth token=" + (auth && auth.token ? "ok" : "missing") +
                " sid=" + (auth && auth.sid ? "ok" : "missing"));
            return;
        }
        if (url.indexOf("/api/support/pickup") === -1) return;
        var token = $persistentStore.read(TOKEN_KEY);
        var pickupReq = parseJsonSafe($request.body);
        var sid = (pickupReq && pickupReq.sid) || $persistentStore.read(SID_KEY);
        if (!token || !sid) {
            console.log("pks-camp-notify: skip pickup, token=" + (token ? "ok" : "missing") +
                " sid=" + (sid ? "ok" : "missing"));
            return;
        }
        var decoded = decodePickupResponse(body, headers, sid, token);
        var notice = buildNotice(decoded, headers);
        if (!notice) return;
        var last = parseJsonSafe($persistentStore.read(LAST_KEY));
        if (last && last.sig === notice.signature && Date.now() - last.at < 60000) return;
        $persistentStore.write(JSON.stringify({ sig: notice.signature, at: Date.now() }), LAST_KEY);
        $notification.post(notice.title, notice.subtitle, notice.content);
    } catch (e) {
        console.log("pks-camp-notify: " + (e && e.message ? e.message : String(e)));
    }
}

handle();
$done({});
