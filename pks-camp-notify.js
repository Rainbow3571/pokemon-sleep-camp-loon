"use strict";
// Pokémon Sleep 营地当前产出 / Camp Pending Drops for Loon
// 只读解密 api.sleep.pokemon.co.jp 的响应，不修改任何请求或响应，不上传数据。
// poklt = 当前已产出待领取的树果/食材；
// sppick = 特别收取（Pokémon GO Plus+ 附带的「戴睡帽的皮卡丘」特别帮手产出，
//          不是队伍宝可梦的主技能；bRank 对应其亲密度等级，上限 20；
//          time 为下一次帮忙的服务器时刻，满级间隔 3540 秒 = 59 分钟）。
// 技能归属校准：pickup 响应中 lotif[pid].skill 是「已排定待结算」的主技能队列（含排定时刻），
//          按 pid 汇总条数单独放在通知第一行；/api/support/mainskill 才是实际结算接口（请求带 pid/times，
//          响应 obits 给出新增物品），故不把 poklt 的产出逆向标成「技能结算」。
// 需要 Loon Build >= 988（$crypto.aes.decrypt / $utils.ungzip）。
// 触发路由：/auth/get-token、/auth/login（缓存 token/sid）、
// /api/support/pickup 请求侧（缓存 sid + 会话判定）与响应侧（解密并发通知）。

var TOKEN_KEY = "pks_camp_token_v1";
var SID_KEY = "pks_camp_sid_v1";
var PIDXNUM_KEY = "pks_camp_pidxnum_v1";
var LAST_KEY = "pks_camp_signature_v1";
var SEEN_KEY = "pks_camp_last_seen_v1";
var SENT_KEY = "pks_camp_session_sent_v1";
// 新会话判定两条路径：
// 1) 冷启动重新取 token（/auth/get-token 或 /auth/login）直接开启新会话；
// 2) 兜底：超过 1 分钟没有 pickup 活动视为离开过营地，下次进入算新会话。
// 同一会话内后续定时 pickup 全部静默，不再反复弹。
var SESSION_GAP_MS = 60 * 1000;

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
    "17": "醒脑咖啡豆", "18": "沉甸甸南瓜", "19": "嫩亮酪梨",
    "20": "一口坚果"
};

// 公开图鉴数据：游戏内部 num -> 简体中文物种名（不含任何昵称或私有数据）
var SPECIES = {"1":"皮卡丘","2":"伊布","3":"小拉达","4":"喵喵","5":"皮丘","6":"妙蛙种子","7":"妙蛙草","8":"绿毛虫","9":"铁甲蛹","10":"巴大蝶","11":"胖丁","12":"杰尼龟","13":"卡咪龟","14":"小火龙","15":"火恐龙","16":"呆呆兽","17":"小锯鳄","18":"蓝鳄","19":"地鼠","20":"三地鼠","21":"胖可丁","22":"妙蛙花","23":"波克比","24":"小拳石","25":"隆隆石","26":"阿柏蛇","27":"阿柏怪","28":"卡拉卡拉","29":"火球鼠","30":"火岩鼠","31":"水箭龟","32":"卡蒂狗","33":"喷火龙","34":"拉达","35":"猴怪","36":"喇叭芽","37":"口呆花","38":"宝宝丁","39":"咩利羊","40":"树才怪","41":"可达鸭","42":"呆壳兽","43":"嘟嘟","44":"鬼斯","45":"鬼斯通","46":"嘎啦嘎啦","47":"菊草叶","48":"月桂叶","49":"茸茸羊","50":"果然翁","51":"溶食兽","52":"吞食兽","53":"青绵鸟","54":"小果然","55":"盆才怪","56":"不良蛙","57":"毒骷蛙","58":"雷丘","59":"猫老大","60":"哥达鸭","61":"火暴猴","62":"风速狗","63":"大食花","64":"隆隆岩","65":"小磁怪","66":"三合一磁怪","67":"嘟嘟利","68":"耿鬼","69":"袋兽","70":"凯罗斯","71":"百变怪","72":"水伊布","73":"雷伊布","74":"火伊布","78":"大竺葵","79":"火暴兽","80":"大力鳄","81":"波克基古","82":"电龙","83":"太阳伊布","84":"月亮伊布","85":"呆呆王","86":"赫拉克罗斯","87":"幼基拉斯","88":"沙基拉","89":"班基拉斯","90":"叶伊布","91":"阿勃梭鲁","92":"仙子伊布","93":"波克基斯","94":"懒人獭","95":"过动猿","96":"请假王","97":"自爆磁怪","98":"冰伊布","99":"七夕青鸟","100":"利欧路","101":"路卡利欧","102":"海豹球","103":"海魔狮","104":"帝牙海狮","105":"戴鲁比","106":"黑鲁加","107":"勾魂眼","109":"魔尼尼","110":"魔墙人偶","111":"皮宝宝","112":"皮皮","113":"皮可西","9001":"皮卡丘","114":"怨影娃娃","115":"诅咒娃娃","116":"大岩蛇","117":"大钢蛇","118":"信使鸟","119":"雪笠怪","120":"暴雪王","9002":"皮卡丘","121":"迷你龙","122":"哈克龙","123":"快龙","124":"拉鲁拉丝","125":"奇鲁莉安","126":"沙奈朵","127":"艾路雷朵","128":"童偶熊","129":"穿着熊","130":"咚咚鼠","131":"雷公","132":"花疗环环","133":"六尾","134":"九尾","135":"炎帝","136":"古月鸟","137":"新叶喵","138":"蒂蕾喵","139":"魔幻假面喵","140":"呆火鳄","141":"炙烫鳄","142":"骨纹巨声鳄","143":"润水鸭","144":"涌跃鸭","145":"狂欢浪舞鸭","146":"乌波","147":"沼王","148":"水君","149":"强颚鸡母虫","150":"虫电宝","151":"锹农炮虫","152":"小猫怪","153":"勒克猫","154":"伦琴猫","155":"可可多拉","156":"可多拉","157":"波士可多拉","158":"飘飘球","159":"随风球","160":"谜拟丘","161":"狃拉","162":"玛狃拉","163":"布拨","164":"布土拨","165":"巴布土拨","7006":"六尾","7007":"九尾","9004":"伊布","166":"毛头小鹰","167":"勇士雄鹰","7054":"乌波","168":"土王","169":"食梦梦","170":"梦梦蚀","171":"克雷色利亚","172":"达克莱伊","173":"小福蛋","174":"吉利蛋","175":"幸福蛋","176":"黑暗鸦","177":"乌鸦头头","178":"大嘴娃","179":"大葱鸭","180":"木守宫","181":"森林蜥蜴","182":"蜥蜴王","183":"火稚鸡","184":"力壮鸡","185":"火焰鸡","186":"水跃鱼","187":"沼跃鱼","188":"巨沼怪","189":"负电拍拍","190":"正电拍拍","191":"电音婴","192":"颤弦蝾螈","8001":"颤弦蝾螈","193":"天然雀","194":"天然鸟","195":"南瓜精","196":"南瓜怪人","9005":"伊布","197":"宝贝龙","198":"甲壳龙","199":"暴飞龙","200":"大颚蚁","201":"超音波幼虫","202":"沙漠蜻蜓","203":"石居蟹","204":"岩殿居蟹","205":"花岩怪","206":"托戈德玛尔","207":"走鲸","208":"浩大鲸","9006":"海豹球","209":"壶壶","210":"萌虻","211":"蝶结萌虻","212":"梦幻","213":"嗡蝠","214":"音波龙","215":"拉帝亚斯","216":"穿山鼠","217":"穿山王","218":"宝宝暴龙","219":"怪颚龙","220":"老翁龙","221":"拉帝欧斯","222":"草苗龟","223":"树林龟","224":"土台龟","225":"小火焰猴","226":"猛火猴","227":"烈焰猴","228":"波加曼","229":"波皇子","230":"帝王拿波","231":"摔角鹰人","232":"小锻匠","233":"巧锻匠","234":"巨锻匠","9007":"皮卡丘","235":"超梦","236":"哎呀球菇","237":"败露球菇"};

function speciesName(num) {
    if (num == null) return null;
    return SPECIES[String(num)] || null;
}

function updatePidNumMap(decoded) {
    var upd = (decoded && decoded.UD && decoded.UD.pokemon && decoded.UD.pokemon.upd) || {};
    var cached = parseJsonSafe($persistentStore.read(PIDXNUM_KEY)) || {};
    var changed = false;
    for (var pid in upd) {
        if (!Object.prototype.hasOwnProperty.call(upd, pid)) continue;
        var num = upd[pid] && upd[pid].num;
        if (num != null && String(cached[pid]) !== String(num)) {
            cached[pid] = String(num);
            changed = true;
        }
    }
    if (changed) $persistentStore.write(JSON.stringify(cached), PIDXNUM_KEY);
    return cached;
}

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
    var groups = [[], []]; // [树果, 食材]
    for (var k in agg) {
        if (Object.prototype.hasOwnProperty.call(agg, k)) groups[agg[k].typ === 3 ? 0 : 1].push(agg[k]);
    }
    for (var g = 0; g < 2; g++) {
        groups[g].sort(function (a, b) { return b.num - a.num; });
    }
    var fmtGroup = function (list) {
        return list.map(function (x) { return x.label + "×" + x.num; }).join(" · ");
    };
    var dropLines = [];
    if (groups[1].length) dropLines.push("🥕 食材汇总：" + fmtGroup(groups[1]));
    if (groups[0].length) dropLines.push("🍇 树果汇总：" + fmtGroup(groups[0]));
    var dropSummary = "树果 " + berryTotal + " · 食材 " + foodTotal + " · " + readyHelpers + " 只待领取";

    // 逐只明细：poklt 的键是每只宝可梦的 pid；UD.pokemon.upd 提供内部 num -> 物种名。
    // 按每只待领取总量降序；每只内部按「树果 → 食材」分组，组内按数量降序，并合并同种物品。
    var pidNumMap = updatePidNumMap(decoded);

    // lotif[pid].skill = 已排定待结算的主技能队列（每条含技能 id 与排定时刻）。
    // 按 pid 汇总条数单独放在通知第一行；不展示排定时刻，也不把 poklt 产出标成「技能结算」。
    var lotif = decoded.lotif || {};
    var skillSummary = [];
    for (var lp in lotif) {
        if (!Object.prototype.hasOwnProperty.call(lotif, lp)) continue;
        var skList = (lotif[lp] && lotif[lp].skill) || [];
        if (skList.length) skillSummary.push({ name: speciesName(pidNumMap[lp]) || "宝可梦", count: skList.length });
    }
    skillSummary.sort(function (a, b) { return b.count - a.count; });
    var skillLine = skillSummary.length
        ? "⚡ 待结算技能：" + skillSummary.map(function (x) { return x.name + "×" + x.count; }).join(" · ")
        : "";

    var perMon = [];
    var byNumDesc = function (a, b) { return b.num - a.num; };
    for (var mp in poklt) {
        if (!Object.prototype.hasOwnProperty.call(poklt, mp)) continue;
        var monItems = (poklt[mp] && poklt[mp].items) || [];
        if (!monItems.length) continue;
        var merged = {};
        var monTotal = 0;
        for (var mi = 0; mi < monItems.length; mi++) {
            var me = monItems[mi];
            if (!me || !me.num) continue;
            var mk = me.typ + ":" + me.item;
            if (!merged[mk]) merged[mk] = { label: itemLabel(me), num: 0, typ: me.typ };
            merged[mk].num += me.num;
            monTotal += me.num;
        }
        var berries = [], foods = [], others = [];
        for (var mk2 in merged) {
            if (!Object.prototype.hasOwnProperty.call(merged, mk2)) continue;
            if (merged[mk2].typ === 3) berries.push(merged[mk2]);
            else if (merged[mk2].typ === 4) foods.push(merged[mk2]);
            else others.push(merged[mk2]);
        }
        berries.sort(byNumDesc); foods.sort(byNumDesc); others.sort(byNumDesc);
        var parts = berries.concat(others, foods);
        if (!parts.length) continue;
        perMon.push({
            name: speciesName(pidNumMap[mp]) || "宝可梦",
            total: monTotal,
            text: parts.map(function (x) { return x.label + "×" + x.num; }).join(" · ")
        });
    }
    perMon.sort(function (a, b) { return b.total - a.total; });
    var perMonLines = [];
    for (var pi = 0; pi < perMon.length; pi++) {
        perMonLines.push("· " + perMon[pi].name + "：" + perMon[pi].text);
    }

    // 通知正文顺序：第一行待结算技能，第二行食材汇总，第三行树果汇总（均带图标），
    // 其后为逐只明细，最后一行是睡帽皮卡丘。
    var headLines = [];
    if (skillLine) headLines.push(skillLine);
    headLines = headLines.concat(dropLines);

    // sppick: 戴睡帽的皮卡丘（GO Plus+ 特别帮手）待领取产出，不是队伍宝可梦的主技能。
    // 此处的 time 是下一次帮忙的服务器时刻（满级 Lv.20 间隔 3540 秒 = 59 分钟），与技能发动无关，通知中不展示。
    var sp = decoded.sppick || null;
    var spItems = (sp && sp.items) || [];
    if (sp && (spItems.length || sp.time)) {
        var subtitle = "特别帮手产出 " + spItems.length + " 项 · 营地 " + readyHelpers + " 只待领取";
        var lines = headLines.slice();
        if (perMonLines.length) {
            if (lines.length) lines.push("");
            lines = lines.concat(perMonLines);
        }
        if (spItems.length) {
            if (lines.length) lines.push("");
            lines.push("💤 睡帽皮卡丘：" + spItems.map(itemName).join(" · "));
        }
        return {
            title: "💤 睡帽皮卡丘",
            subtitle: subtitle,
            content: lines.join("\n"),
            signature: "plus|" + JSON.stringify(headLines) + "|" + JSON.stringify(spItems) + "|" + JSON.stringify(perMonLines)
        };
    }
    if (!readyHelpers) return null;
    var fallbackLines = headLines.slice();
    if (perMonLines.length) {
        if (fallbackLines.length) fallbackLines.push("");
        fallbackLines = fallbackLines.concat(perMonLines);
    }
    if (fallbackLines.length) fallbackLines.push("");
    fallbackLines.push("💤 睡帽皮卡丘：暂无产出");
    return {
        title: "🍎 营地当前产出",
        subtitle: dropSummary,
        content: fallbackLines.join("\n"),
        signature: "drop|" + JSON.stringify(headLines) + "|" + JSON.stringify(perMonLines)
    };
}

function parseJsonSafe(text) {
    if (!text) return null;
    try { return JSON.parse(text); } catch (e) { return null; }
}

// 每次看到 pickup 活动就刷新活跃时间；若距上次活动超过 SESSION_GAP_MS，
// 视为一次新的进游戏/进营地，清除本会话已通知标记。
function markActivity() {
    var now = Date.now();
    var lastSeen = parseInt($persistentStore.read(SEEN_KEY), 10) || 0;
    var isNewSession = !lastSeen || (now - lastSeen > SESSION_GAP_MS);
    if (isNewSession) {
        $persistentStore.write("", SENT_KEY);
        console.log("pks-camp-notify: new session");
    }
    $persistentStore.write(String(now), SEEN_KEY);
    return isNewSession;
}

function handle() {
    try {
        var url = $request.url || "";
        // http-request 阶段 $response 为 undefined：此时把请求体里的 sid 持久化，
        // 避免 http-response 阶段读不到 $request.body 导致解密失败；并维护会话边界。
        if (!$response) {
            if (url.indexOf("/api/support/pickup") !== -1) {
                var reqBody = parseJsonSafe($request.body);
                if (reqBody && reqBody.sid) $persistentStore.write(String(reqBody.sid), SID_KEY);
                markActivity();
                console.log("pks-camp-notify: request sid=" + (reqBody && reqBody.sid ? "ok" : "missing"));
            }
            return;
        }
        var headers = $response.headers || {};
        var body = parseJsonSafe($response.body);
        if (!body) return;
        if (url.indexOf("/auth/get-token") !== -1 || url.indexOf("/auth/login") !== -1) {
            var auth = decodeTokenResponse(body, headers);
            if (auth && auth.token) {
                $persistentStore.write(auth.token, TOKEN_KEY);
                // 冷启动重新取 token：视为新一次进游戏，允许再弹一次通知
                $persistentStore.write("", SENT_KEY);
                $persistentStore.write("", LAST_KEY);
                $persistentStore.write(String(Date.now()), SEEN_KEY);
            }
            if (auth && auth.sid) $persistentStore.write(String(auth.sid), SID_KEY);
            console.log("pks-camp-notify: auth token=" + (auth && auth.token ? "ok" : "missing") +
                " sid=" + (auth && auth.sid ? "ok" : "missing"));
            return;
        }
        if (url.indexOf("/api/support/pickup") === -1) return;
        markActivity();
        if ($persistentStore.read(SENT_KEY) === "1") {
            console.log("pks-camp-notify: suppressed (already notified this session)");
            return;
        }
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
        $persistentStore.write("1", SENT_KEY);
        $notification.post(notice.title, notice.subtitle, notice.content);
    } catch (e) {
        console.log("pks-camp-notify: " + (e && e.message ? e.message : String(e)));
    }
}

handle();
$done({});
