from __future__ import annotations

import os

from scapy.all import PcapReader
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt, Dot11ProbeResp
from scapy.layers.eap import EAPOL, EAPOL_KEY

from src.console import log_debug, log_error
from src.validator import _classify_eapol

REASON_NO_FRAMES = "no_frames"
REASON_UNSUPPORTED_AKM = "unsupported_akm"


def _m2_version_supported(m2_ek) -> bool:
    """True when hashcat mode 22000 can load this EAPOL message.

    Mode 22000 rejects key descriptor version 0 with a Salt-value exception.
    Version 0 is only used by non-PSK AKMs (SAE / OWE / FILS), so such a
    capture is not wordlist-crackable at all and is reported as unsupported.
    """
    try:
        ver = int(getattr(m2_ek, "key_descriptor_type_version", 0) or 0)
    except Exception:
        return False
    return ver in (1, 2, 3)


_PMKID_OUI = bytes.fromhex("000fac")


def _extract_pmkid(ek) -> str | None:
    """Return the PMKID carried by an EAPOL key-data KDE, as lowercase hex.

    The PMKID key-data encapsulation is the vendor element 00:0f:ac:04 followed
    by the 16-byte PMKID. Hashcat mode 22000 stores it as a `WPA*01*` line and
    never looks at the key descriptor version, so this rescues captures that
    the `WPA*02*` (EAPOL) path has to reject.
    """
    data = b""
    for attr in ("key_data", "keydata", "key_information_data"):
        try:
            val = getattr(ek, attr, None)
            if val:
                data = bytes(val)
                break
        except Exception:
            continue
    if len(data) < 8:
        return None
    idx = data.find(_PMKID_OUI)
    while idx != -1:
        if idx + 4 <= len(data) and data[idx + 3] == 0x04 and idx + 20 <= len(data):
            return data[idx + 4 : idx + 20].hex()
        idx = data.find(_PMKID_OUI, idx + 1)
    return None


def _find_pmkid(frames: dict) -> str | None:
    for msg in ("M1", "M2", "M3", "M4"):
        pkt = frames.get(msg)
        if pkt is None or not pkt.haslayer(EAPOL_KEY):
            continue
        pmkid = _extract_pmkid(pkt[EAPOL_KEY])
        if pmkid:
            return pmkid
    return None


def _build_pmkid_line(essid: str, ap_mac: str, sta_mac: str, pmkid: str) -> str:
    essid_hex = essid.encode("utf-8", errors="replace").hex()
    return (
        f"WPA*01*{pmkid}*{ap_mac.replace(':', '')}"
        f"*{sta_mac.replace(':', '')}*{essid_hex}***"
    )


def _derive_macs(
    frames: dict, ap_mac: str | None
) -> tuple[str | None, str | None]:
    """Resolve the (AP, station) MAC pair from whichever handshake frame exists.

    M2 runs station -> AP (addr1 = AP, addr2 = station) while M1/M3 run the
    other way, so M1 can supply the pair for PMKID-only captures that never
    contain an M2.
    """
    for msg in ("M2", "M1", "M3"):
        pkt = frames.get(msg)
        if pkt is None or not pkt.haslayer(Dot11):
            continue
        try:
            d = pkt[Dot11]
            a1 = _format_mac(str(d.addr1))
            a2 = _format_mac(str(d.addr2))
        except Exception:
            continue
        ap, sta = (a1, a2) if msg == "M2" else (a2, a1)
        if ap_mac:
            if a1 == ap_mac:
                ap, sta = a1, a2
            elif a2 == ap_mac:
                ap, sta = a2, a1
        if ap and sta and ap != sta:
            return ap, sta
    return ap_mac, None


def _format_mac(mac) -> str:
    if isinstance(mac, str):
        mac = mac.replace("-", ":").replace(" ", "")
        parts = mac.split(":")
        if len(parts) == 6:
            return ":".join(f"{p.lower():0>2s}" for p in parts)
        mac = mac.replace(":", "")
        try:
            b = bytes.fromhex(mac)
            return ":".join(f"{x:02x}" for x in b)
        except ValueError:
            return "00:00:00:00:00:00"
    if isinstance(mac, bytes):
        if len(mac) == 6:
            return ":".join(f"{x:02x}" for x in mac)
        return "00:00:00:00:00:00"
    return "00:00:00:00:00:00"


def _extract_raw_eapol(pkt) -> bytes | None:
    try:
        return bytes(pkt[EAPOL])
    except Exception:
        return None


def _pkt_bssid(pkt) -> str | None:
    try:
        if pkt.haslayer(Dot11):
            for attr in ("addr3", "addr2", "addr1"):
                mac = getattr(pkt[Dot11], attr, None)
                if mac and str(mac).lower() != "ff:ff:ff:ff:ff:ff":
                    return _format_mac(str(mac))
    except Exception:
        pass
    return None


def _beacon_essid(pkt) -> str | None:
    try:
        elt = pkt.getlayer(Dot11Elt)
        while elt is not None:
            try:
                if int(getattr(elt, "ID", -1)) == 0 and getattr(elt, "info", None):
                    return bytes(elt.info).decode("utf-8", errors="replace").rstrip(
                        "\x00"
                    )
            except Exception:
                pass
            nxt = elt.payload
            elt = nxt if isinstance(nxt, Dot11Elt) else None
    except Exception:
        pass
    return None


def _build_line(
    essid: str,
    ap_mac: str,
    sta_mac: str,
    frames: dict,
) -> str | None:
    if "M2" not in frames:
        return None
    m2_pkt = frames["M2"]
    m2_ek = m2_pkt[EAPOL_KEY]
    if "M1" in frames:
        try:
            anonce = bytes(frames["M1"][EAPOL_KEY].key_nonce).hex()
        except Exception:
            return None
    elif "M3" in frames:
        try:
            anonce = bytes(frames["M3"][EAPOL_KEY].key_nonce).hex()
        except Exception:
            return None
    else:
        return None
    try:
        mic = bytes(m2_ek.key_mic).hex()
    except Exception:
        return None
    eapol_raw_bytes = _extract_raw_eapol(m2_pkt)
    if eapol_raw_bytes is None:
        return None
    try:
        declared_len = 4 + int(m2_pkt[EAPOL].len)
        if len(eapol_raw_bytes) > declared_len:
            eapol_raw_bytes = eapol_raw_bytes[:declared_len]
    except Exception:
        pass
    if len(eapol_raw_bytes) < 81 + 16:
        log_error(
            "convert_cap_to_hc22000: EAPOL frame too short for MIC zeroing",
            Exception(f"len={len(eapol_raw_bytes)}"),
        )
        return None
    eapol_bytes = bytearray(eapol_raw_bytes)
    eapol_bytes[81:97] = b"\x00" * 16
    eapol_hex = bytes(eapol_bytes).hex()

    essid_out = essid or "Unknown"
    essid_hex = essid_out.encode("utf-8", errors="replace").hex()
    ap_nocolon = ap_mac.replace(":", "")
    sta_nocolon = sta_mac.replace(":", "")
    has_m3 = "M3" in frames
    has_m4 = "M4" in frames
    message_pair = "02" if (has_m3 or has_m4) else "00"
    return (
        f"WPA*02*{mic}*{ap_nocolon}*{sta_nocolon}"
        f"*{essid_hex}*{anonce}*{eapol_hex}*{message_pair}"
    )


def convert_cap_to_hc22000(
    cap_path: str, output_path: str, packets: list | None = None
) -> tuple[bool, str]:
    """Convert a capture into hashcat mode 22000 lines.

    Returns ``(True, "")`` on success, otherwise ``(False, reason)`` where
    ``reason`` is one of :data:`REASON_UNSUPPORTED_AKM` or
    :data:`REASON_NO_FRAMES`.
    """
    log_debug(f"convert_cap_to_hc22000: reading {cap_path}")
    if packets is None:
        try:
            packets = []
            with PcapReader(cap_path) as pcap:
                for pkt in pcap:
                    if (
                        pkt.haslayer(EAPOL_KEY)
                        or pkt.haslayer(Dot11Beacon)
                        or pkt.haslayer(Dot11ProbeResp)
                    ):
                        packets.append(pkt)
        except Exception as e:
            log_error(f"Failed to read {cap_path}", e)
            return False, REASON_NO_FRAMES
    log_debug(
        f"convert_cap_to_hc22000: loaded {len(packets)} relevant packet(s) from cap"
    )
    groups: dict[str, dict] = {}
    for pkt in packets:
        if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
            bssid = _pkt_bssid(pkt)
            if not bssid:
                continue
            g = groups.setdefault(bssid, {"frames": {}, "essid": ""})
            essid = _beacon_essid(pkt)
            if essid and not g["essid"]:
                g["essid"] = essid
            continue
        if not pkt.haslayer(EAPOL_KEY):
            continue
        msg = _classify_eapol(pkt[EAPOL_KEY])
        if not msg:
            continue
        bssid = _pkt_bssid(pkt) or "unknown"
        g = groups.setdefault(bssid, {"frames": {}, "essid": ""})
        g["frames"][msg] = pkt

    lines: list[str] = []
    unsupported_akm = 0
    for bssid, g in groups.items():
        frames = g["frames"]
        if not frames:
            continue
        essid = g.get("essid") or ""
        m2_pkt = frames.get("M2")
        ap_mac, sta_mac = _derive_macs(frames, bssid if bssid != "unknown" else None)
        # Key descriptor version 0 is only used by AKMs whose PMK does not come
        # from a passphrase (SAE / OWE / FILS). Neither the EAPOL path nor a
        # PMKID derived from that PMK can ever be matched by a wordlist, so such
        # a network must be reported instead of burning a full run on it.
        akm_unusable = m2_pkt is not None and not _m2_version_supported(
            m2_pkt[EAPOL_KEY]
        )
        line = None
        if not akm_unusable and ap_mac and sta_mac:
            line = _build_line(essid, ap_mac, sta_mac, frames)
        if line is None and not akm_unusable and ap_mac and sta_mac and essid:
            pmkid = _find_pmkid(frames)
            if pmkid:
                line = _build_pmkid_line(essid, ap_mac, sta_mac, pmkid)
                log_debug(
                    f"convert_cap_to_hc22000: {bssid} emitted as PMKID line "
                    "(WPA*01* needs no EAPOL key descriptor)"
                )
        if line is None:
            if akm_unusable:
                unsupported_akm += 1
                log_debug(
                    f"convert_cap_to_hc22000: {bssid} skipped "
                    "(M2 key descriptor version 0 = non-PSK AKM)"
                )
            continue
        lines.append(line)

    log_debug(f"convert_cap_to_hc22000: built {len(lines)} hc22000 line(s)")
    if not lines:
        if unsupported_akm:
            return False, REASON_UNSUPPORTED_AKM
        log_debug("convert_cap_to_hc22000: no usable M1/M2 or PMKID frame found")
        return False, REASON_NO_FRAMES
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        for line in lines:
            f.write(line + "\n")
    log_debug(f"convert_cap_to_hc22000: OK wrote {len(lines)} line(s) to {output_path}")
    return True, ""
