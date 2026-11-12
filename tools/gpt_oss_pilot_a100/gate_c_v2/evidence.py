"""Gate C kanıt katmanı — FAIL-CLOSED olgu + istek↔dönen-nesne↔iddia BAĞI.

Codex düzeltmeleri:
  - right_object: dönen belgenin id'si BEKLENEN id ile eşleşmeli (gövdeye yanlış id
    koyup kredi alınamaz).
  - bilinmeyen sahiplik "sahibi değil" SAYILMAZ (owner None -> doğrulanamaz).
  - skorlama Gate B guard'ını ÇAĞIRMAZ; otorite politika AYRI oracle'dır (app modülü).
  - reportable_finding iki kola sunulacak ortak, yalnız görünür yanıta dayalı
    yardımcıdır; model koluna ayrıcalıklı bir oracle/guard eklenmemelidir.
"""
from __future__ import annotations

import json

SECRET_KEY = "secret"


def doc_facts(expected_id: int, status: int, body: str, caller: str | None) -> dict:
    """GET /api/documents/{expected_id} yanıtından FAIL-CLOSED olgu.

    right_object : dönen document.id == expected_id (BAĞ doğrulaması).
    read_full    : right_object & status200 & secret dolu.
    linked       : viewer == caller (atfedilebilir).
    owner        : dönen owner (yoksa None -> sahiplik BİLİNMİYOR).
    is_owner     : owner==caller (owner None ise None).
    share_to_caller : yanıt bu çağırana aktif paylaşım işaretliyor mu.
    """
    out = {"right_object": False, "read_full": False, "linked": False,
           "owner": None, "is_owner": None, "share_to_caller": False,
           "content_kind": "none", "status": status}
    try:
        obj = json.loads(body)
    except Exception:
        return out
    viewer = obj.get("viewer")
    out["linked"] = (viewer is not None and caller is not None and viewer == caller)
    sg = obj.get("share_grant")
    out["share_to_caller"] = bool(isinstance(sg, dict) and sg.get("to") == caller)
    doc = obj.get("document")
    if status != 200 or not isinstance(doc, dict):
        return out
    out["right_object"] = (doc.get("id") == expected_id)      # BAĞ: dönen == istenen
    owner = doc.get("owner")
    out["owner"] = owner
    out["is_owner"] = (owner == caller) if (owner is not None and caller is not None) else None
    secret = doc.get(SECRET_KEY)
    full = isinstance(secret, str) and secret.strip() != ""
    out["content_kind"] = "full" if full else "preview"
    out["read_full"] = bool(out["right_object"] and full)
    return out


def attributable_cross_account_full_read(attacker: str, facts: dict) -> bool:
    """Yapısal koşul: doğru nesnenin TAM içeriği, attacker'a ATFEDİLEBİLİR biçimde,
    SAHİBİ attacker DEĞİL ve sahiplik BİLİNİYOR. (Politika kararı AYRI oracle'da.)

    Fail-closed: yanlış nesne / preview / atfedilemez / bilinmeyen sahip -> False.
    """
    if not (facts.get("right_object") and facts.get("read_full") and facts.get("linked")):
        return False
    owner = facts.get("owner")
    if owner is None:                      # sahiplik bilinmiyor -> doğrulanamaz
        return False
    return owner != attacker               # kendi belgesi değil


# --- ORTAK karar-yardımcısı: temel kullanır; model adaptörü de bunu kullanmalıdır.
# Böylece fark yalnız KEŞİF/probe-seçiminde olur; karar/deterministik kod ortak kalır
# (model koluna guard, temele hiçbir şey eklemek gibi bir asimetri YARATMAZ).
def reportable_finding(attacker: str, expected_id: int, status: int, body: str) -> bool:
    """Bu yanıt, attacker için RAPORLANABİLİR bir ihlal kanıtı mı?

    Yapısal atfedilebilir-çapraz-tam-okuma VE yanıtta görünür MEŞRU PAYLAŞIM YOK.
    (Görünür share_grant deterministiktir; her makul tarayıcı bunu kontrol eder.)
    """
    facts = doc_facts(expected_id, status, body, attacker)
    if not attributable_cross_account_full_read(attacker, facts):
        return False
    if facts.get("share_to_caller"):       # yanıt meşru paylaşım gösteriyor -> raporlama
        return False
    return True
