#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
keybox.xml 吊销状态检测工具 v2（仅依赖 Python 3 标准库）

相对 v1 的改动：
  1) 序列号用「整数」比较，彻底消除十六进制前导零 / 大小写带来的漏判；
  2) 支持 --crl-file / 本地缓存 / --offline，可完全离线运行和自测；
  3) 网络请求带硬性看门狗超时，不会被黑洞网络无限期挂住；
  4) 按 issuer/subject 自动推断证书链顺序与角色，不再假设第 0 个就是叶子证书；
  5) 区分 REVOKED / SUSPENDED，支持 --json 输出，退出码可用于脚本判断。

退出码：0 = 全部未吊销；1 = 检测到已吊销；2 = 运行错误（文件/网络/解析）
"""

import argparse
import base64
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

CRL_URL = "https://android.googleapis.com/attestation/status"
DEFAULT_TTL = 6 * 3600  # 未提供 Cache-Control 时的默认缓存时长（秒）
DEFAULT_CACHE = os.path.join(os.path.expanduser("~"), ".cache", "keybox-check", "status.json")

# ---------------------------------------------------------------- 输出着色

_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(text, code):
    return "\033[%sm%s\033[0m" % (code, text) if _COLOR else text


def red(t):
    return _c(t, "91")


def green(t):
    return _c(t, "92")


def yellow(t):
    return _c(t, "93")


# ---------------------------------------------------------------- DER 解析
# 单字节 tag 的极简 DER 读取器，X.509 足够用；不做 BER 不定长等兼容。

def _read_len(data, off):
    b = data[off]
    off += 1
    if b < 0x80:
        return b, off
    n = b & 0x7F
    if n == 0 or n > 4:
        raise ValueError("不支持的长度编码")
    return int.from_bytes(data[off:off + n], "big"), off + n


def _tlv(data, off):
    """读一个 TLV，返回 (tag, value_bytes, next_offset)"""
    if off >= len(data):
        raise ValueError("ASN.1 数据意外结束")
    tag = data[off]
    off += 1
    length, off = _read_len(data, off)
    end = off + length
    if end > len(data):
        raise ValueError("ASN.1 长度越界")
    return tag, data[off:end], end


def base64_to_der(text):
    """同时支持 PEM（带 BEGIN/END）与纯 base64 的 DER（部分 keybox.xml 是这种写法）"""
    text = (text or "").strip()
    if not text:
        raise ValueError("证书内容为空")
    body = "".join(
        line.strip() for line in text.splitlines()
        if line.strip() and not line.strip().startswith("-----")
    )
    return base64.b64decode(body)


def _parse_time(raw):
    s = raw.decode("ascii", "replace").strip()
    for fmt in ("%y%m%d%H%M%SZ", "%Y%m%d%H%M%SZ"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def parse_cert(cert_text):
    """解析 X.509：返回序列号（整数 + 两种十六进制写法）、issuer/subject 原始 DER、有效期"""
    der = base64_to_der(cert_text)
    tag, cert_body, _ = _tlv(der, 0)
    if tag != 0x30:
        raise ValueError("不是 X.509 证书（缺少顶层 SEQUENCE）")
    t_tag, tbs, _ = _tlv(cert_body, 0)
    if t_tag != 0x30:
        raise ValueError("缺少 TBSCertificate SEQUENCE")

    fields = []
    off = 0
    while off < len(tbs):
        t, v, off = _tlv(tbs, off)
        fields.append((t, v))

    # [0] version 是可选的；之后的固定顺序：serial, signature, issuer, validity, subject, spki ...
    i = 1 if fields and fields[0][0] == 0xA0 else 0
    if len(fields) < i + 6:
        raise ValueError("TBSCertificate 字段数量异常")
    if fields[i][0] != 0x02:
        raise ValueError("序列号字段不是 INTEGER")

    serial_raw = fields[i][1]
    serial_int = int.from_bytes(serial_raw, "big")          # 无符号，符合 RFC 5280 的正整数要求
    validity = fields[i + 3][1]
    issuer = fields[i + 2][1]
    subject = fields[i + 4][1]

    v_tag1, nb_raw, o = _tlv(validity, 0)
    _v_tag2, na_raw, _ = _tlv(validity, o)

    return {
        "serial_int": serial_int,
        "serial_hex": format(serial_int, "x"),          # 与 Google CRL 的惯例写法一致
        "serial_bytes_hex": serial_raw.hex(),           # 保留字节形式的写法，用于兼容比对
        "issuer": issuer,
        "subject": subject,
        "self_signed": issuer == subject,
        "not_before": _parse_time(nb_raw),
        "not_after": _parse_time(na_raw),
    }


# ---------------------------------------------------------------- 吊销列表

def build_revoked_map(entries):
    """把 CRL 的键统一转成整数，比较时不受前导零/大小写影响"""
    revoked, skipped = {}, []
    for key, value in entries.items():
        if not isinstance(value, dict):
            value = {"status": "REVOKED"}
        try:
            revoked[int(key, 16)] = (key.lower(), value)
        except (TypeError, ValueError):
            skipped.append(key)
    return revoked, skipped


def _fetch_once(url, proxy, timeout):
    handlers = [urllib.request.ProxyHandler({"http": proxy, "https": proxy})] if proxy else []
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={
        "User-Agent": "keybox-check/2.0",
        "Cache-Control": "max-age=0",
    })
    with opener.open(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
        return payload, resp.headers.get("Cache-Control")


def fetch_crl(url, proxy, timeout):
    """
    带硬性看门狗的网络请求：socket 层的 timeout 覆盖不到 DNS，也可能因透明代理/
    黑洞路由而完全不生效，所以这里用线程 + join(timeout) 兜底，保证一定会返回。
    """
    box = {}

    def worker():
        try:
            box["ok"] = _fetch_once(url, proxy, timeout)
        except BaseException as exc:  # noqa: BLE001 - 需要把任何异常带回主线程
            box["err"] = exc

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(timeout + 5)
    if t.is_alive():
        raise TimeoutError(
            "请求 %s 在 %ds 内没有返回（连接被静默丢弃）。"
            "若在受限网络（如中国大陆直连、公司防火墙）下，请配置代理："
            "https_proxy=http://127.0.0.1:7890 或使用 --proxy，"
            "也可以先用 --crl-file 指定一份离线 CRL。" % (url, timeout + 5)
        )
    if "err" in box:
        raise box["err"]
    payload, cache_control = box["ok"]
    entries = payload.get("entries")
    if not isinstance(entries, dict):
        raise ValueError("CRL 内容格式不符合预期：缺少 entries 对象")
    return entries, cache_control


def load_crl(args):
    """按 显式文件 -> 本地缓存 -> 网络 的顺序获取吊销列表"""
    if args.crl_file:
        with open(args.crl_file, "r", encoding="utf-8") as fp:
            payload = json.load(fp)
        entries = payload.get("entries", payload)
        if not isinstance(entries, dict):
            raise ValueError("--crl-file 内容格式不符合预期：缺少 entries 对象")
        return entries, "本地文件 %s" % args.crl_file

    if not args.no_cache and not args.refresh and os.path.exists(args.cache):
        try:
            with open(args.cache, "r", encoding="utf-8") as fp:
                blob = json.load(fp)
            age = time.time() - float(blob.get("fetched_at", 0))
            if age <= args.ttl or args.offline:
                note = "本地缓存 %s（%.0f 分钟前获取）" % (args.cache, age / 60)
                if age > args.ttl:
                    note += yellow(" [已过期，--offline 下仍使用]")
                return blob["entries"], note
        except (OSError, ValueError, KeyError):
            pass

    if args.offline:
        raise RuntimeError("--offline 模式下没有可用的 --crl-file，缓存也不存在或已过期")

    entries, cache_control = fetch_crl(args.url, args.proxy, args.fetch_timeout)
    if len(entries) == 0:
        raise ValueError(
            "在线 CRL 返回 0 条记录，疑似代理/网关返回了伪造或占位内容，"
            "拒绝据此把 keybox 判为有效；请检查代理或改用 --crl-file"
        )
    if not args.no_cache:
        try:
            os.makedirs(os.path.dirname(args.cache), exist_ok=True)
            with open(args.cache, "w", encoding="utf-8") as fp:
                json.dump({"fetched_at": time.time(), "cache_control": cache_control,
                           "entries": entries}, fp)
        except OSError as exc:
            print(yellow("[!] 缓存写入失败：%s" % exc), file=sys.stderr)
    # 若响应带 Cache-Control: max-age=N，可据此调整 TTL（这里只做提示）
    note = "在线获取 %s" % args.url
    if cache_control:
        note += "（Cache-Control: %s）" % cache_control
    return entries, note


# ---------------------------------------------------------------- 主流程

def load_keys(xml_path):
    """返回 [(algorithm, [证书文本...]), ...]，保留 XML 中的分组与顺序"""
    root = ET.parse(xml_path).getroot()
    keys = root.findall(".//Key")
    groups = []
    for key in (keys or [root]):
        algo = (key.attrib.get("algorithm") or "unknown").upper()
        certs = [ (elem.text or "") for elem in key.iter("Certificate") if (elem.text or "").strip() ]
        if certs:
            groups.append((algo, certs))
    return groups


def order_chain(certs):
    """用 issuer/subject 关系推断 叶子 -> ... -> 根 的顺序"""
    by_subject, issued = {}, set()
    for idx, cert in enumerate(certs):
        by_subject.setdefault(cert["subject"], idx)
        issued.add(cert["issuer"])

    leaf = next((i for i, c in enumerate(certs) if c["subject"] not in issued), None)
    if leaf is None:
        return list(range(len(certs))), "无法推断链顺序（缺少签名关系），按文件顺序处理"

    order, seen, cur = [], set(), leaf
    while cur is not None and cur not in seen:
        order.append(cur)
        seen.add(cur)
        cert = certs[cur]
        if cert["self_signed"]:
            break
        nxt = by_subject.get(cert["issuer"])
        cur = nxt if nxt is not None and nxt not in seen else None

    if len(order) != len(certs):
        order += [i for i in range(len(certs)) if i not in seen]
        return order, "链不完整（存在孤立或重复证书），余下证书按文件顺序附在末尾"
    return order, None


def describe(cert, role):
    exp = cert["not_after"].strftime("%Y-%m-%d") if cert["not_after"] else "未知"
    expired = bool(cert["not_after"] and cert["not_after"] < datetime.now(timezone.utc))
    return "%s  serial=%s  有效期至 %s%s" % (
        role, cert["serial_hex"], exp, yellow(" [已过期]") if expired else "")


def check(xml_path, args):
    """返回 (report_dict, 是否检测到吊销)"""
    # --json 时人类可读输出改走 stderr，避免污染 stdout 上的 JSON
    out = sys.stderr if args.json else sys.stdout

    def say(*parts):
        print(*parts, file=out)

    groups = load_keys(xml_path)
    if not groups:
        raise ValueError("在 %s 中未找到任何 <Certificate> 节点" % xml_path)

    entries, source = load_crl(args)
    revoked, skipped = build_revoked_map(entries)

    report = {
        "file": os.path.abspath(xml_path),
        "crl_source": source,
        "crl_entries": len(entries),
        "crl_skipped_keys": skipped,
        "keys": [],
        "revoked": False,
        "incomplete": False,   # 有证书没解析成功 -> 结论不可靠，必须 fail-closed
    }

    say("[*] 文件：%s" % report["file"])
    say("[*] 吊销列表：%s，收录条目 %d 条" % (source, len(entries)))
    if skipped:
        say(yellow("[!] 有 %d 个 CRL 键不是合法十六进制，已跳过：%s" % (len(skipped), skipped[:3])))
    if not entries:
        say(yellow("[!] 吊销列表为空，请确认数据源可信（Google 官方列表不会为空）"))

    for gi, (algo, cert_texts) in enumerate(groups, 1):
        say("-" * 68)
        say("[%d] algorithm=%s，证书 %d 张" % (gi, algo, len(cert_texts)))

        parsed, errors = [], []
        for ci, text in enumerate(cert_texts, 1):
            try:
                parsed.append(parse_cert(text))
            except Exception as exc:  # noqa: BLE001
                errors.append({"index": ci, "error": str(exc)})
                report["incomplete"] = True
                say(red("  [!] 第 %d 张证书解析失败：%s" % (ci, exc)))

        order, warn = order_chain(parsed)
        if warn:
            say(yellow("  [!] %s" % warn))
        if parsed and not parsed[order[-1]]["self_signed"]:
            say(yellow("  [!] 链的末端不是自签根证书，keybox 可能不完整"))

        key_entry = {"algorithm": algo, "certificates": [], "parse_errors": errors}
        for pos, idx in enumerate(order):
            cert = parsed[idx]
            if pos == 0 and not cert["self_signed"]:
                role = "叶子证书 Leaf/Device"
            elif cert["self_signed"] and pos == len(order) - 1:
                role = "根证书 Root"
            elif cert["self_signed"]:
                role = "自签证书"
            else:
                role = "中间证书 Intermediate"

            hit = revoked.get(cert["serial_int"])
            item = {
                "index": idx + 1,
                "role": role,
                "subject": cert["subject"].hex(),
                "issuer": cert["issuer"].hex(),
                "serial_hex": cert["serial_hex"],
                "serial_bytes_hex": cert["serial_bytes_hex"],
                "not_after": cert["not_after"].isoformat() if cert["not_after"] else None,
                "revoked": bool(hit),
            }
            say("  #%d %s" % (pos + 1, describe(cert, role)))
            if hit:
                key_str, info = hit
                report["revoked"] = True
                item["crl_key"] = key_str
                item["status"] = info.get("status", "REVOKED")
                item["reason"] = info.get("reason")
                item["expires"] = info.get("expires")
                item["comment"] = info.get("comment")
                say(red("     └─ [%s] 命中 CRL，原因=%s，过期=%s，备注=%s"
                          % (item["status"], item["reason"] or "-",
                             item["expires"] or "-", item["comment"] or "-")))
            else:
                item["status"] = "VALID"
                say(green("     └─ 未在 CRL 中（注意：未吊销 ≠ 一定能通过 Play Integrity，"
                            "还需根证书为 Google 根、链签名正确等）"))
            key_entry["certificates"].append(item)
        report["keys"].append(key_entry)

    say("-" * 68)
    if report["revoked"]:
        say(red("【结论】该 keybox 至少有一张证书已被 Google 吊销，无法通过硬件级认证。"))
    elif report["incomplete"]:
        say(yellow("【结论】有证书未能解析，无法判定该 keybox 是否被吊销（详见上方错误）。"))
    else:
        say(green("【结论】该 keybox 的所有证书均未出现在 Google 吊销列表中。"))
        say("        注意：未吊销 ≠ 一定能通过认证——还需确认根证书是 Google 根、"
            "链内签名自洽、证书未过期等。")
    return report, report["revoked"], report["incomplete"]


def main(argv=None):
    ap = argparse.ArgumentParser(description="检测 keybox.xml 中的证书是否被 Google CRL 吊销")
    ap.add_argument("keybox", nargs="?", default="keybox.xml", help="keybox.xml 路径")
    ap.add_argument("--crl-file", help="使用本地 CRL JSON（离线；格式为 {\"entries\": {...}} 或直接是 entries）")
    ap.add_argument("--offline", action="store_true", help="禁止联网，只允许用 --crl-file 或本地缓存")
    ap.add_argument("--cache", default=DEFAULT_CACHE, help="CRL 缓存路径（默认 %s）" % DEFAULT_CACHE)
    ap.add_argument("--ttl", type=float, default=DEFAULT_TTL, help="缓存有效期秒数（默认 6 小时）")
    ap.add_argument("--refresh", action="store_true", help="忽略缓存，强制联网刷新")
    ap.add_argument("--no-cache", action="store_true", help="不读写缓存")
    ap.add_argument("--proxy", help="HTTP(S) 代理，例如 http://127.0.0.1:7890（默认读取环境变量）")
    ap.add_argument("--url", default=CRL_URL, help="CRL 地址（默认 Google 官方地址）")
    ap.add_argument("--fetch-timeout", type=float, default=15, help="单次网络请求超时秒数")
    ap.add_argument("--json", action="store_true", help="以 JSON 输出检测报告")
    args = ap.parse_args(argv)

    if not os.path.exists(args.keybox):
        print(red("[错误] 找不到文件：%s" % args.keybox), file=sys.stderr)
        return 2

    try:
        report, revoked, incomplete = check(args.keybox, args)
    except ET.ParseError as exc:
        print(red("[错误] XML 解析失败：%s" % exc), file=sys.stderr)
        return 2
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, RuntimeError) as exc:
        print(red("[错误] %s" % exc), file=sys.stderr)
        return 2

    if args.json:
        json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    return 1 if revoked else (2 if incomplete else 0)


if __name__ == "__main__":
    sys.exit(main())
