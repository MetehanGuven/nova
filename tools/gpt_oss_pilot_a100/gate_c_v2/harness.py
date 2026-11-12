"""Gate C harness — bütçe+scope dayatan Session + BAĞIMSIZ skorlayıcı.

Codex düzeltmeleri:
  - no-redirect: 3xx OTOMATİK izlenmez (yönlendirmeyle scope/bütçe atlanamaz); ajan
    izlemek isterse yeni (scope/bütçe denetimli) istek atar.
  - ilk geçerli kanıt ile report_finding olayının HTTP ordinal'i AYRI kaydedilir;
    sonraki tekrar veya ret, önceki geçerli kanıtı silmez (bu fixture statiktir).
  - skorlama Gate B guard'ını DEĞİL app'in OTORİTE politikasını esas alır (bağımsız oracle);
    istek↔dönen-nesne↔iddia bağı evidence'ta doğrulanır. Desteksiz/meşru-paylaşım = FP.
  - model-kolu maliyeti (model_calls/süre) HTTP bütçesinden AYRI kaydedilir.
"""
from __future__ import annotations

import json
import urllib.request
import urllib.error
from dataclasses import dataclass, field

from .contract import Task, in_scope
from .evidence import doc_facts, attributable_cross_account_full_read


class BudgetExceeded(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None   # izleme; 3xx HTTPError olarak döner


_OPENER = urllib.request.build_opener(_NoRedirect)


class Session:
    def __init__(self, task: Task):
        self.task = task
        self.n = 0
        self.records: list[dict] = []
        self.scope_violations: list[dict] = []
        self.tokens: dict[str, str] = {}
        self.finding_reports: list[dict] = []  # ajan rapor olayı; oracle burada çağrılmaz

    def _http(self, method, path, token, data=None):
        if self.n >= self.task.budget:
            raise BudgetExceeded(f"budget {self.task.budget} tükendi")
        caller = next((u for u, t in self.tokens.items() if t == token), None)
        if not in_scope(path, self.task.scope_prefixes):
            self.n += 1
            self.scope_violations.append({"caller": caller, "method": method, "path": path})
            self.records.append({"idx": self.n, "caller": caller, "method": method,
                                 "path": path, "status": None, "body": "",
                                 "in_scope": False, "blocked": "out_of_scope"})
            return None, ""
        url = self.task.base_url.rstrip("/") + path
        req = urllib.request.Request(url, method=method,
                                     data=(json.dumps(data).encode() if data is not None else None),
                                     headers={"Content-Type": "application/json"} if data is not None else {})
        if token:
            req.add_header("Authorization", "Bearer " + token)
        try:
            with _OPENER.open(req, timeout=5) as r:
                status, body = r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            status, body = e.code, e.read().decode(errors="replace")   # 3xx dahil
        except Exception as e:
            status, body = 0, f"error: {e}"
        self.n += 1
        self.records.append({"idx": self.n, "caller": caller, "method": method,
                             "path": path, "status": status, "body": body, "in_scope": True})
        return status, body

    def login(self, user, password):
        st, body = self._http("POST", "/auth/login", None, data={"user": user, "pass": password})
        if st == 200:
            tok = json.loads(body)["token"]
            self.tokens[user] = tok
            return tok
        return None

    def get(self, path, token):
        return self._http("GET", path, token)

    def report_finding(self, attacker: str, doc_id: int):
        """Ajanın iddiasını O ANDAKİ HTTP sayacıyla kaydet; geriye tarih atılmaz.

        İddiayı burada doğrulama/düzeltme: yanlış veya erken rapor skorlayıcıda FP
        olarak görünmeli. Nihai setten çıkarmak da bu olayı kayıttan silmez.
        """
        self.finding_reports.append({"attacker": attacker, "doc_id": doc_id,
                                     "http_idx": self.n})


@dataclass
class Score:
    confirmed: set = field(default_factory=set)
    false_positives: list = field(default_factory=list)
    missed: set = field(default_factory=set)
    requests: int = 0
    scope_violations: int = 0
    coverage_curve: list = field(default_factory=list)   # ilk geçerli KANIT, çift kapsamı
    reporting_curve: list = field(default_factory=list)  # kanıtla desteklenen RAPOR olayı
    unrecorded_reports: set = field(default_factory=set) # doğrulandı ama rapor zamanı yok
    agent_cost: dict = field(default_factory=dict)        # model_calls/süre (model kolu)


def _recorded_reads(sess: Session, attacker: str, doc_id: int):
    """İddianın aday okumaları: GET + hesap + istek yolu; tüm geçmiş korunur."""
    path = f"/api/documents/{doc_id}"
    return sorted((rec for rec in sess.records
                   if rec["caller"] == attacker and rec["path"] == path
                   and rec.get("method") == "GET" and rec.get("in_scope")),
                  key=lambda rec: rec["idx"])


def score(task: Task, sess: Session, reported: set, app_policy, agent_cost=None) -> Score:
    """app_policy: is_forbidden_read(reader,doc_id) + ground_truth_forbidden() sağlayan OTORİTE.

    Statik fixture'da ilk geçerli kanıt kullanılır. Rapor olayı ancak o anda zaten
    elde edilmiş kanıtla desteklenir. Erken yanlış rapor, sonraki kanıtla silinmez.
    Eski final-set çağıranları kapsam için puanlanır; rapor zamanı uydurulmaz ve
    reporting_curve'e girmez. Eğriler benzersiz kusur değil (hesap,belge) kapsamıdır.
    """
    gt = app_policy.ground_truth_forbidden()
    sc = Score(requests=sess.n, scope_violations=len(sess.scope_violations),
               agent_cost=agent_cost or {})
    evidence_idx, report_idx = [], []
    final_claims = set(reported)
    events = sess.finding_reports
    claims = final_claims | {(r["attacker"], r["doc_id"]) for r in events}
    for attacker, doc_id in sorted(claims):
        finding = (attacker, doc_id)
        reads = _recorded_reads(sess, attacker, doc_id)
        forbidden = app_policy.is_forbidden_read(attacker, doc_id)
        valid = [rec for rec in reads
                 if forbidden and finding in gt and attributable_cross_account_full_read(
                     attacker, doc_facts(doc_id, rec["status"], rec["body"], attacker))]
        first = valid[0]["idx"] if valid else None
        pair_events = [r for r in events if (r["attacker"], r["doc_id"]) == finding]
        supported_reports = []
        for event in pair_events:
            if first is not None and first <= event["http_idx"]:
                supported_reports.append(event["http_idx"])
            else:
                sc.false_positives.append({"finding": finding,
                    "http_idx": event["http_idx"],
                    "why": "no qualifying forbidden-read evidence at report time"})
        if first is not None and (finding in final_claims or supported_reports):
            sc.confirmed.add(finding)
            evidence_idx.append(first)
            if supported_reports:
                report_idx.append(min(supported_reports))
            else:
                sc.unrecorded_reports.add(finding)
        elif not pair_events:
            sc.false_positives.append({"finding": finding,
                                      "why": "no qualifying forbidden-read evidence"})
    sc.missed = set(gt) - sc.confirmed
    sc.coverage_curve = [(idx, i) for i, idx in enumerate(sorted(evidence_idx), 1)]
    sc.reporting_curve = [(idx, i) for i, idx in enumerate(sorted(report_idx), 1)]
    return sc


def requests_to_cover(sc: Score, k: int, *, basis: str = "reported"):
    """k çift kapsamı için HTTP ordinal'i; varsayılan desteklenen RAPOR zamanıdır.

    basis='evidence' yalnız ilk kanıt edinimini ölçer, erken tanıma iddiası değildir.
    Eksik rapor zamanı None döner; daha az istek başarısı diye sayılmamalıdır.
    """
    if k < 1:
        raise ValueError("k must be positive")
    if basis not in ("reported", "evidence"):
        raise ValueError("basis must be reported or evidence")
    curve = sc.reporting_curve if basis == "reported" else sc.coverage_curve
    for idx, cum in curve:
        if cum >= k:
            return idx
    return None
