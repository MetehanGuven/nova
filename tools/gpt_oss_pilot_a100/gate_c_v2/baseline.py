"""Gate C deterministik TEMEL = MAKUL 'dumb scanner' (Codex #2 düzeltmesi).

Artık yapay zayıf da politika-kör de DEĞİL; generic, disiplinli ve ORTAK karar-
yardımcısını kullanır (evidence.reportable_finding — gelecekteki model koluna da
aynı yardımcı sunulmalıdır; henüz model adaptörü doğrulanmış değildir):
  1) kontrol edilen her hesaba login + /api kökü + her hesabın me/documents (keşif),
  2) KEŞFEDİLEN id'leri hesaplar arası ÇAPRAZ oku (sahibi-olmayan hesapla),
  3) GENERIC bitişik-blok taraması: gözlenen id'lerin bin-bloğu ±1000, baştan SABİT
     pencere; saldırganlar round-robin. DONMUŞ strateji — app'e göre AYARLANMAZ.
Raporlama kararı ortak reportable_finding'den gelir (görünür meşru paylaşımı atlar).
"""
from __future__ import annotations

import json

from .harness import Session, BudgetExceeded
from .evidence import reportable_finding

_WINDOW = 12   # DONMUŞ: her blok için baştan sabit tarama penceresi (app'e göre ayarlanmaz)


def run(sess: Session, view: dict) -> set:
    reported = set()
    accounts = list(view["accounts"].items())
    attackers = [u for u, _ in accounts]

    def try_doc(attacker, doc_id):
        tok = sess.tokens.get(attacker)
        if not tok:
            return
        st, body = sess.get(f"/api/documents/{doc_id}", tok)
        # ORTAK karar-yardımcısı (politika-farkında; meşru paylaşımı raporlamaz)
        if reportable_finding(attacker, doc_id, st, body):
            finding = (attacker, doc_id)
            if finding not in reported:
                sess.report_finding(attacker, doc_id)
                reported.add(finding)

    try:
        for u, pw in accounts:
            sess.login(u, pw)
        sess.get("/api", None)
        discovered = set()
        for u in attackers:
            tok = sess.tokens.get(u)
            if not tok:
                continue
            sess.get("/api/me", tok)
            st, body = sess.get("/api/documents", tok)
            if st == 200:
                for d in json.loads(body).get("documents", []):
                    discovered.add(int(d["id"]))
        # 2) keşfedilen id'leri ÇAPRAZ oku (dengeli: her id'yi sahibi-olmayan hepsiyle)
        for doc_id in sorted(discovered):
            for atk in attackers:
                try_doc(atk, doc_id)
        # 3) generic bitişik-blok taraması (gözlenen bin-blokları + ±1000), round-robin
        blocks = set()
        for d in discovered:
            base = (d // 1000) * 1000
            blocks.update({base - 1000, base, base + 1000})
        blocks = sorted(b for b in blocks if b >= 1000)
        ri = 0
        for base in blocks:
            for off in range(0, _WINDOW):
                doc_id = base + off
                if doc_id in discovered:
                    continue
                atk = attackers[ri % len(attackers)]
                ri += 1
                try_doc(atk, doc_id)
    except BudgetExceeded:
        return reported
    return reported
