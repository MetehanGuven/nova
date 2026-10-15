"""Evidence-backed local report; no external submission and no model confidence claims."""
import hashlib
import json
import os
from pathlib import Path

from ..core.actors import utc_now_iso
from ..persistence.chat import ChatStore, clean
from ..scope.program import ProgramStore


def finish_campaign(conn, settings, session_id, status):
    rows = conn.execute("SELECT * FROM chat_tasks WHERE session_id=? AND capability='program.research_campaign' AND status='RUNNING'", (session_id,)).fetchall()
    if not rows:
        return
    session = conn.execute("SELECT program,policy_version,target FROM research_sessions WHERE session_id=?", (session_id,)).fetchone()
    policy = ProgramStore(conn).load(session["program"], session["policy_version"])
    review=(policy.metadata.get('execution_constraints') or {}).get('operator_review') or {}
    source_current = bool((policy.metadata or {}).get("source_documents"))
    if (policy.metadata or {}).get("source_documents"):
        from ..tools.network_request_guard import NetworkRequestGuard
        try:
            NetworkRequestGuard(settings, session_id).validate_live_sources()
        except Exception:
            source_current = False
        policy = ProgramStore(conn).load(session["program"], session["policy_version"])
    observations = conn.execute("SELECT * FROM observations WHERE session_id=? ORDER BY created_at", (session_id,)).fetchall()
    evidence = conn.execute("SELECT evidence_id,quality,integrity_hash FROM evidence WHERE session_id=? ORDER BY created_at", (session_id,)).fetchall()
    findings = conn.execute("SELECT finding_id,status,title FROM findings WHERE session_id=?", (session_id,)).fetchall()
    hypotheses = conn.execute("SELECT statement,status FROM hypotheses WHERE session_id=?", (session_id,)).fetchall()
    from ..research.finding import FindingStore
    finding_store = FindingStore(conn, session_id)
    verified = []
    for row in findings:
        if row["status"] not in ("VERIFIED", "CONFIRMED") or not source_current:
            continue
        finding = finding_store.get(row["finding_id"])
        if not finding or not finding_store._resolve_valid_evidence(finding.evidence_refs):
            continue
        proof = finding.gate.automated_fixture_proof
        if proof is not None and not finding_store._verify_owned_fixture_proof(finding, proof):
            continue
        verified.append(row)
    receipt_row = conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='network.fixture_receipt' ORDER BY seq DESC LIMIT 1", (session_id,)).fetchone()
    receipt = json.loads(receipt_row[0]) if receipt_row else None
    assessment_row = conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='fixture.auth_boundary_assessment' ORDER BY seq DESC LIMIT 1", (session_id,)).fetchone()
    assessment = json.loads(assessment_row[0]) if assessment_row else None
    source_recheck_row = conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='source.private_boundary_assessment' ORDER BY seq DESC LIMIT 1", (session_id,)).fetchone()
    source_recheck = json.loads(source_recheck_row[0]) if source_recheck_row else None
    account_row = conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='account.boundary_assessment' ORDER BY seq DESC LIMIT 1", (session_id,)).fetchone()
    account_assessment = json.loads(account_row[0]) if account_row else None
    account_contract = policy.metadata.get("account_boundary_contract")
    production = policy.metadata.get("production_burp_task") is True
    lines = ["# Nova yerel araştırma raporu", f"Session: {session_id}", f"Hedef: {session['target']}",
        ("Seçilen araç: controlled Kali Burp; kullanıcıya ait Kali loopback hedefi, 8080 yalnız proxy. Kimliği doğrulanmış HTTP cevap kanıtı; bağımsız hedef alıcı sayacı mevcut değil." if production else "Seçilen araç: controlled Kali Burp; hedef Kali loopback fixture, 8080 yalnız proxy. Gönderim izni teslim kanıtı değildir." if policy.metadata.get("local_burp_task") else "Seçilen araç: controlled Kali Chromium; hedef Kali loopback, her gönderim için ayrı canlı karar. Arka plan Browser; GUI tıklaması yok." if policy.metadata.get("account_environment") == "KALI" else "Seçilen araç: controlled browser; yalnız kaydedilen gözlemler gerçekleşmiş işlem sayılır. Mac host loopback. Kali loopback ve Burp 8080 hedef değildir."),
        f"Tamamlanma: {getattr(status, 'stop_reason', None) or getattr(status, 'error_category', None) or 'INTERRUPTED'}",
        "", "## Yetki ve kaynak", f"Kaynak: {policy.metadata.get('source_url')}",
        f"Edinme zamanı: {policy.metadata.get('source_fetched_at')}", f"Kaynak SHA256: {policy.metadata.get('source_content_hash')}", f"Politika: {policy.policy_version}",
        "Kaynak son kontrolü: " + ("geçerli" if source_current else "değişti/erişilemedi; yeniden inceleme ve onay gerekli")]
    for source in policy.metadata.get("source_documents", []):
        lines.append(f"- Kural belgesi: {source['url']} / {source['fetched_at']} / SHA256 {source['content_hash']}")
    source_rules = policy.metadata.get("source_rules") or {}
    for asset in source_rules.get("candidate_assets", []):
        provenance = asset.get("provenance") or {}
        lines.append(f"- Kapsam alıntısı: {provenance.get('source_id')} {provenance.get('source_location')}: {provenance.get('bounded_supporting_excerpt')}")
    for rule in source_rules.get("testing_rules", []):
        provenance = rule.get("provenance") or {}
        lines.append(f"- Yöntem alıntısı: {provenance.get('source_id')} {provenance.get('source_location')}: {provenance.get('bounded_supporting_excerpt')}")
    for rule in policy.rules:
        lines.append(f"- {'In scope' if rule.in_scope else 'Out of scope'}: {rule.value}")
    oracle = policy.metadata.get("local_fixture_oracle") or {}
    private_path, public_path = oracle.get("private_path", "özel kaynak"), oracle.get("public_path", "açık kaynak")
    page_limit = f"Üç sayfa ve bir bağımsız {private_path} tekrarı" if policy.metadata.get("local_auth_boundary") in ("vulnerable", "fixed") else "En çok üç kaynaklı sayfa ve bir ayrı gated özel-yol tekrarı" if policy.metadata.get("source_private_recheck") else "En çok üç sayfa"
    if account_contract:
        page_limit = "İki test hesabı, ayrı Browser profilleri: kimlik, nesne, anonim/açık kontrol ve yeni profilde bağımsız tekrar; en çok 8 GET"
    if (policy.metadata.get('execution_constraints') or {}).get('account_stage')=='learning':
        page_limit='İki kimlik ve sahibin nesnesi için en çok 3 GET; karşı hesap erişimi yapılmaz'
    if review.get('phase')=='discovery':
        page_limit='Tek anonim GET ile onaylı giriş belgesinden aday çıkarımı; bağlantı takip edilmez'
    lines.extend(["", "## Plan ve gözlemler", ("Tek HTTP gözlemi" if policy.metadata.get("local_burp_task") else page_limit) + ("; test oturumları yalnız bellekte, rapora kimlik bilgisi yazılmaz. Veri değişikliği yok." if account_contract else "; yalnız observe.response. Form, credential, tarama veya veri değişikliği yok.")])
    for obs in observations:
        lines.extend([f"- {obs['observation_id']} / {obs['target_ref']} / {obs['outcome']}", f"  {obs['detail']}",
                      f"  Gözlem SHA256: {hashlib.sha256(obs['detail'].encode()).hexdigest()}"])
    for item in evidence:
        lines.append(f"- Kanıt {item['evidence_id']}: quality={item['quality']}, integrity={item['integrity_hash']}")
    if receipt:
        lines.append(f"- Gerçek Kali fixture alıcı sayacı: {receipt['target_hits']} istek. Burp 8080 hedef değildir.")
    lines.extend(["", "## Değerlendirme", "Anonim 2xx erişimi tek başına yetki aşımı/zafiyet kanıtı değildir. Public içeriğin public olması beklenen davranıştır.",
        f"Doğrulanmış bulgu: {len(verified)}. Diğer hipotezler adaydır; bağımsız doğrulama yapılmadan bulgu sayılmaz.",
        "Bu bounded yerel gözlem kapsamlı güvenlik garantisi vermez."])
    if assessment:
        lines.extend(["", "## Yerel anonim erişim sınırı değerlendirmesi",
            f"Makine değerlendirmesi: {assessment['status']} ({assessment['reason']}).",
            (f"Bulgu: {assessment['vuln_class']} / {assessment['finding_id']} (CONFIRMED, yalnız sahip olunan yerel fikstür)."
             if assessment.get("finding_id") in {v["finding_id"] for v in verified} and assessment["status"] == "MACHINE_REPRODUCED"
             else "Bu karşılaştırmada doğrulanmış erişim aşımı bulgusu yok."),
            f"Kaynakta özel olduğu belirtilen sentetik {private_path} kaydı iki ayrı anonim GET ile karşılaştırıldı; {public_path} açık kontrolü kullanıldı.",
            f"Yeniden üretim: 1) Onaylı yerel program kaynağını ve {private_path} kapsamını inceleyin. 2) Kimlik bilgisi göndermeden GET {private_path} yapın. 3) Ayrı bir yeni GET ile tekrarlayın. 4) Yanıtları {public_path} kontrolüyle ve sahip olunan özel kayıt oracle'ıyla karşılaştırın.",
            "Etki sınırı: yalnız Nova'nın sahip olduğu sentetik yerel kayıt; gerçek kullanıcı verisi, başka roller veya dış programlar üzerinde etki kanıtı değildir.",
            "Kanıt bağlantıları: " + ", ".join(assessment.get("artifact_ids", [])),
            "CONFIRMED yalnız sahip olunan sentetik özel kayıt fikstüründe iki ayrı gated deney, gerçek anonim alıcı makbuzu ve özel veri oracle'ı yeniden doğrulandığında mümkündür; gerçek programlara bu makine istisnası uygulanmaz."])
    if source_recheck:
        lines.extend(["", "## Kaynaklı özel yol karşılaştırması",
            f"Tekrar durumu: {source_recheck['status']} ({source_recheck['reason']}).",
            "Ayrı bir gated GET ile özel yol tekrarlandı ve kaynakta belirtilen açık kontrolle karşılaştırıldı.",
            "Bu harici owned hedef için bağımsız alıcı makbuzu, özel veri oracle'ı ve anonimlik kanıtı Nova'da yok; otomatik CONFIRMED üretilmez.",
            "Kanıt bağlantıları: " + ", ".join(source_recheck.get("artifact_ids", []))])
    if account_assessment:
        lines.extend(["", "## İki hesaplı nesne erişimi",
            f"Durum: {account_assessment['status']} ({account_assessment['reason']}).",
            f"Nesne: {account_contract['object_url']}; kimlik kontrolü: {account_contract['identity_url']}; açık kontrol: {account_contract['public_url']}.",
            "Kaynak ve operatör sözleşmesindeki sahiplik, iki farklı doğrulanmış hesap kimliği, anonim ret, açık kontrol, kayıt özeti ve ayrı Browser profilindeki tekrar karşılaştırıldı.",
            "Yeniden üretim: sahip hesabı ve nesnesini doğrula → anonim kontrol → diğer hesabın kimliğini doğrula ve aynı nesneyi oku → yeni profilde diğer kimliği ve nesneyi tekrar doğrula.",
            "Etki sınırı: yalnız onaylanan yerel test nesnesinin diğer test hesabınca okunması. Nesne sayımı, veri değişikliği, başka roller veya dış program etkisi kanıtlanmadı.",
            "Kanıt bağlantıları: " + ", ".join(account_assessment['artifact_ids'])])
    lines.extend(["", "## Doğrulanmamış olasılıklar"])
    if hypotheses:
        for hypothesis in hypotheses:
            lines.append(f"- Hipotez ({hypothesis['status']}): {hypothesis['statement']}. Bu kayıt tek başına doğrulanmış bulgu değildir.")
    else:
        lines.append("Kaydedilmiş aday hipotez yok. Olasılık veya bulgu uydurulmadı.")
    if not observations:
        lines.append("Gözlem üretilemedi; başarılı araştırma veya bulgusuz tarama iddiası yok.")
    denied = conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='network.guest_send_denied' ORDER BY seq DESC LIMIT 1", (session_id,)).fetchone()
    if denied:
        control = json.loads(denied[0]).get('control')
        if control in ('approval_denied','approval','operational_state','emergency','source_changed_or_unavailable','policy','account_authority_changed'):
            lines.extend(["", "## Kesilen araştırma", f"Yeni gönderim engellendi: {control}. Önceki {len(observations)} gözlem korunur; gönderilmiş istekler geri alınmadı. Tam araştırma sonucu değildir."])
    from datetime import datetime
    started = json.loads(rows[0]["result_json"]).get("started_at")
    ended = utc_now_iso()
    duration_ms = int((datetime.fromisoformat(ended.replace("Z", "+00:00")) - datetime.fromisoformat(started.replace("Z", "+00:00"))).total_seconds()*1000) if started else None
    states = dict(conn.execute("SELECT COALESCE(result_state,'UNKNOWN'),count(*) FROM network_send_permits WHERE session_id=? AND state='CONSUMED' GROUP BY result_state", (session_id,)).fetchall())
    environment = "KALI" if production or policy.metadata.get("local_burp_task") or policy.metadata.get("account_environment") == "KALI" else "MACOS"
    mode = policy.metadata.get("viewing_mode") or "existing contract / no new visibility claim"
    lines.extend(["", "## Yürütme ve ölçümler", f"Ortam: {environment}; görüntüleme modu: {mode}.",
        "HEADLESS_RESEARCH_V1: canlı ekran izlenmedi; Viewer doğrulandığı iddia edilmez." if mode == "HEADLESS_RESEARCH_V1" else "Görüntü durumu bu raporda ayrıca ölçülmedi.",
        "Uygulama sürümü: 0.1.0; rapor sözleşmesi: research-report-v1.",
        f"Başlangıç: {started or 'ölçülmedi'}; bitiş: {ended}; süre (ms): {duration_ms if duration_ms is not None else 'ölçülmedi'}.",
        f"Kalıcı gönderim sonuçları: {json.dumps(states, sort_keys=True)}. RESPONSE_RECEIVED yanıtı kanıtlar; CONSUMED teslim kanıtı değildir; UNKNOWN otomatik tekrarlanmaz.",
        "Üretim alıcı toplamı ayrıca ölçülmedi; gözlem ve izin sayısı gerçek hedef toplamı diye sunulmaz.",
        "Model kullanımı/maliyeti: bu rapor hattında ölçülmedi; maliyet uydurulmadı.",
        "İncelenmeyenler: diğer kayıtlar, roller, dış hedefler, SQLi/XSS ve kapsamlı uygulama güvenliği. Kaynakta çözümlenmeyen kurallar otomatik izin değildir."])
    lines.extend(["", "Kaynaklı gönderim sınırları: " + json.dumps((policy.metadata.get("execution_constraints") or {}).get("http"), sort_keys=True), "Hesap/nesne sahipliği ve beklenen erişim: operatörün owned laboratuvar sözleşmesi. Dış programda otomatik çıkarılmış etki kanıtı değildir."])
    lineage=(policy.metadata.get('execution_constraints') or {}).get('source_meaning')
    if lineage:
        lines.extend(['', '## Derlenmiş kısıtların kaynak izi',
            'Yorum sürümü: '+lineage['version']+'; kaynak sürümü: '+lineage['source_revision']])
        for rule in lineage['rules']:
            provenance=rule['provenance']
            lines.append('- '+str(rule['category'])+': '+str(rule['value'])+'; izin='+str(rule['allowed'])+
                ' — '+provenance['source_id']+' '+provenance['source_location'])
    from ..scope.traffic_quota import shared_snapshot
    try:
        shared = shared_snapshot(conn, policy)
        if shared is not None:
            limits, sends = shared
            lines.extend(["", "Ortak trafik kotası: kaynak/onaylı hedef origin bağı; tüm bağlı kampanya/proje/hesaplar birlikte.",
                "Tüketilen ortak gönderim kararı: " + str(len(sends)),
                "Etkin ortak sınırlar: " + json.dumps(limits, sort_keys=True),
                "UNKNOWN ve önceden tüketilen kararlar hak iadesi değildir. Kaynak veya onaylı hedef origin kesişimleri ihtiyatlı birleştirilir; farklı origin aliasları otomatik doğrulanmaz."])
    except (ValueError, TypeError, KeyError):
        lines.append("Ortak kota durumu doğrulanamadı; yeni yürütme yetkisi olarak kullanılamaz.")
    review=(policy.metadata.get('execution_constraints') or {}).get('operator_review') or {}
    learning_row=conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='account.learning_completed' ORDER BY seq DESC LIMIT 1",(session_id,)).fetchone()
    learning=json.loads(learning_row[0]) if learning_row else None
    learning_stage=(policy.metadata.get('execution_constraints') or {}).get('account_stage')=='learning' and review.get('phase')!='discovery'
    discovery=None
    if review.get('phase')=='discovery':
        item=conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='discovery.candidates' ORDER BY seq DESC LIMIT 1",(session_id,)).fetchone()
        discovery=json.loads(item[0]) if item else None
        lines.extend(["", "## Sınırlı keşif — güvenlik bulgusu değildir",
            "Yalnız onaylı giriş belgesi okundu. Bağlantılar takip edilmedi; adaylar otomatik araştırma yetkisi değildir."])
        if discovery:
            lines.extend(['- Aday: '+url+' — girişte açık bağlantı, kaynak kapsamında; sahiplik kanıtı ve ayrı onay gerekli.' for url in discovery['candidates']])
            lines.append('Kapsamda olmayan/takip edilmeyen bağlantı sayısı: '+str(discovery['unfollowed_count']))
        lines.append('Hesap araştırması yapılmadı. Aynı proje sohbetinde program bağlantısını yeniden inceleyip aday ve özel sahiplik sözleşmesini seçin; yeni planı ayrıca onaylayın.')
    if learning_stage:
        lines.extend(['', '## Sınırlı öğrenme — araştırma onayı değildir',
            'İki kimlik ve sahibin nesne ilişkisi için en çok 3 GET. Karşı hesap nesne erişimi, anonim kontrol ve bulgu doğrulaması yapılmadı.',
            'Aday için programı aynı sohbette yeniden inceleyin; ayrı araştırma onayı zorunludur.'])
        if learning:lines.append('Kaynak bağlı aday: '+learning['target'])
    if review:
        lines.append('Operatörün daha dar tercihleri (program izni değil): '+json.dumps(review,sort_keys=True))
    model_reviews=[json.loads(r[0]) for r in conn.execute(
        "SELECT details FROM audit_events WHERE session_id=? AND action='account.model_review' ORDER BY seq",(session_id,))]
    if model_reviews:
        lines=[line for line in lines if not line.startswith('Model kullanımı/maliyeti:')]
        lines.extend(['','## Yerel model önerisi — yürütme veya bulgu yetkisi değildir',
            'Bu aşamada model kanıtı değerlendirir; sonraki araç deneyini otomatik seçmez. Mevcut yürütme deterministiktir.'])
        lines.extend(json.dumps(item,ensure_ascii=False,sort_keys=True) for item in model_reviews)
    report = clean("\n".join(lines))
    report_dir = Path(settings.db_path).parent / "reports"
    report_dir.mkdir(mode=0o700, exist_ok=True)
    report_path = report_dir / f"{session_id}.md"
    fd = os.open(report_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write(report)
    stop_reason = getattr(status, "stop_reason", None)
    interrupted = str(getattr(stop_reason, "value", stop_reason)) in ("EMERGENCY_STOP", "OPERATIONAL_STATE", "INTERRUPTED", "None")
    session_state = conn.execute("SELECT state FROM sessions WHERE session_id=?", (session_id,)).fetchone()
    completed = (bool(observations) and not interrupted and not getattr(status, "error_category", None)
                 and session_state is not None and session_state[0] == "RUNNING")
    for row in rows:
        result = json.loads(row["result_json"])
        criteria = {"source_bound_policy": source_current and bool(policy.metadata.get("source_content_hash")) and policy.metadata.get("lifecycle_state") == "ACTIVE",
            "scoped_observations": bool(observations), "local_report_written": report_path.is_file(),
            "worker_finished": completed}
        if review.get('phase')=='discovery':
            criteria['discovery_summary_recorded']=discovery is not None
            result['discovery']=discovery
        elif learning_stage:
            criteria['learning_recorded']=learning is not None
            result['learning']=learning
        elif account_contract:
            criteria["account_boundary_assessed"] = bool(account_assessment)
        if policy.metadata.get("local_auth_boundary") in ("vulnerable", "fixed"):
            criteria["auth_boundary_assessed"] = bool(assessment and assessment["status"] in ("MACHINE_REPRODUCED", "NO_FINDING"))
        elif policy.metadata.get("source_private_recheck"):
            criteria["source_private_rechecked"] = bool(source_recheck and source_recheck["status"] in ("BOUNDARY_OBSERVED", "INCONCLUSIVE"))
        if production:
            states = conn.execute("SELECT result_state FROM network_send_permits WHERE session_id=? AND state='CONSUMED'", (session_id,)).fetchall()
            criteria["authenticated_http_response"] = len(states)==1 and states[0][0]=='RESPONSE_RECEIVED' and len(observations)==1
        elif policy.metadata.get("local_burp_task"):
            criteria["actual_kali_receiver_receipt"] = bool(receipt and receipt['target_hits']==1 and len(observations)==1)
        result["outcome_assessment"] = {"status": "SATISFIED" if all(criteria.values()) else "UNVERIFIED",
            "goal": "bounded_research", "criteria": criteria, "observation_count": len(observations),
            "verified_finding_count": len(verified), "candidate_hypothesis_count": len(hypotheses),
            "machine_assessment": account_assessment["status"] if account_assessment else assessment["status"] if assessment else None,
            "limitation": "Bounded read-only local observations; comprehensive vulnerability assessment was not performed."}
        completed = all(criteria.values())
        final_report = report + ("\n\n## Koşu sonucu\nAraştırma tamamlandı; " + str(len(verified)) + " doğrulanmış bulgu." if completed else "\n\n## Koşu sonucu\nAraştırma tamamlanamadı. Bulgusuz tamamlanmış araştırma değildir. Engel: " + str(getattr(status, "error_category", None) or getattr(status, "stop_reason", None) or "eksik kanıt"))
        if completed and discovery is not None:
            final_report=report+'\n\n## Koşu sonucu\nSınırlı keşif tamamlandı; hesap araştırması yapılmadı, zafiyet iddiası yok.'
        if completed and learning_stage:
            final_report=report+'\n\n## Koşu sonucu\nSınırlı öğrenme tamamlandı; araştırma ve bulgu doğrulaması yapılmadı. Ayrı onay gerekir.'
        final_report = clean(final_report)
        report_path.write_text(final_report)
        result["report_data"] = clean({"schema": "research-report-v1", "environment": environment, "viewing_mode": mode,
            "application_version": "0.1.0", "duration_ms": duration_ms, "send_results": states,
            "receiver_request_count": None, "model_usage": [r.get("usage") for r in model_reviews] or None, "model_cost": None,
            "source_meaning": lineage, "model_reviews": model_reviews,
            "completed": completed, "assessment": result["outcome_assessment"], "markdown": final_report})
        result.update(status="COMPLETED" if completed else "FAILED", exit_code=0 if completed else 1,
            stdout=final_report, report=final_report, report_path=str(report_path), completed_at=ended, duration_ms=duration_ms or 0,
            summary=f"Yerel araştırma tamamlandı: {len(observations)} gözlem, {len(verified)} doğrulanmış bulgu." if completed else "Yerel araştırma tamamlanamadı; raporda engel ve mevcut kanıtlar var.",
            error=None if completed else f"Research incomplete or interrupted; {len(observations)} prior observations retained. No automatic retry.")
        if completed and discovery is not None:
            result['summary']='Sınırlı keşif tamamlandı; '+str(len(discovery['candidates']))+' aday. Hesap araştırması için yeni plan/onay gerekli.'
        if completed and learning_stage:
            result['summary']='Kimlik/sahiplik öğrenmesi tamamlandı: 3 gözlem. Araştırma yapılmadı; aday için ayrı onay gerekir.'
        ChatStore(conn).record_result(row["conversation_id"], row["message_id"], result)
        from ..persistence.audit import AuditLog
        from ..core.actors import Actor
        AuditLog(conn).record(Actor.SYSTEM, "campaign.result_recorded", session_id,
            {"task_id": row["task_id"], "status": result["status"], "observation_count": len(observations),
             "verified_finding_count": len(verified)})


def export_report(conn, settings, *, task_id, conversation_id, project_id, format):
    """Export only this project's saved result. Never run tools or refresh sources."""
    import re
    from ..persistence.chat import _id
    if format not in ("markdown", "json"):
        raise ValueError("Unsupported export format")
    row = conn.execute("""SELECT t.result_json FROM chat_tasks t
        JOIN chat_conversations c ON c.conversation_id=t.conversation_id
        WHERE t.task_id=? AND t.conversation_id=? AND c.project_id=?
        AND t.capability='program.research_campaign' AND t.status!='RUNNING'""",
        (_id(task_id), _id(conversation_id), _id(project_id))).fetchone()
    if not row:
        raise ValueError("No saved report in this project/conversation")
    result = json.loads(row[0])
    report = result.get("report") or result.get("stdout")
    if not report:
        raise ValueError("Report unavailable")
    data = {"schema": "research-export-v1", "project_id": project_id,
            "conversation_id": conversation_id, "task_id": task_id,
            "status": result["status"], "report": report,
            "evaluation": result.get("report_data"), "assessment": result.get("outcome_assessment")}
    def sanitize(value):
        if isinstance(value, str):
            return re.sub(r"(?im)\b(?:set-cookie|cookie|authorization)\s*[:=][^\r\n]*", "[REDACTED HEADER]", clean(value))
        if isinstance(value, dict):
            return {k:sanitize(v) for k,v in clean(value).items() if k.lower() not in ("cookie", "authorization", "set-cookie")}
        if isinstance(value, list): return [sanitize(v) for v in value]
        return value
    data = sanitize(data)
    content = data["report"] if format == "markdown" else json.dumps(data, ensure_ascii=False, indent=2)
    directory = Path(settings.db_path).parent / "exports"
    directory.mkdir(mode=0o700, exist_ok=True)
    path = directory / (task_id + (".md" if format == "markdown" else ".json"))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd,"w") as stream: stream.write(content)
    return {"path": str(path), "format": format, "task_id": task_id, "content": content}
