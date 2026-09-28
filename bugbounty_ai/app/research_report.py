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
    observations = conn.execute("SELECT * FROM observations WHERE session_id=? ORDER BY created_at", (session_id,)).fetchall()
    evidence = conn.execute("SELECT evidence_id,quality,integrity_hash FROM evidence WHERE session_id=? ORDER BY created_at", (session_id,)).fetchall()
    findings = conn.execute("SELECT finding_id,status,title FROM findings WHERE session_id=?", (session_id,)).fetchall()
    verified = [f for f in findings if f["status"] in ("VERIFIED", "CONFIRMED")]
    lines = ["# Nova yerel araştırma raporu", f"Session: {session_id}", f"Hedef: {session['target']}",
        "Seçilen araç: controlled browser; yalnız kaydedilen gözlemler gerçekleşmiş işlem sayılır. Mac host loopback. Kali loopback ve Burp 8080 hedef değildir.",
        f"Tamamlanma: {getattr(status, 'stop_reason', None) or getattr(status, 'error_category', None) or 'INTERRUPTED'}",
        "", "## Yetki ve kaynak", f"Kaynak: {policy.metadata.get('source_url')}",
        f"Kaynak SHA256: {policy.metadata.get('source_content_hash')}", f"Politika: {policy.policy_version}"]
    for rule in policy.rules:
        lines.append(f"- {'In scope' if rule.in_scope else 'Out of scope'}: {rule.value}")
    lines.extend(["", "## Plan ve gözlemler", "En çok üç sayfa; yalnız observe.response. Form, credential, tarama veya veri değişikliği yok."])
    for obs in observations:
        lines.extend([f"- {obs['observation_id']} / {obs['target_ref']} / {obs['outcome']}", f"  {obs['detail']}",
                      f"  Gözlem SHA256: {hashlib.sha256(obs['detail'].encode()).hexdigest()}"])
    for item in evidence:
        lines.append(f"- Kanıt {item['evidence_id']}: quality={item['quality']}, integrity={item['integrity_hash']}")
    lines.extend(["", "## Değerlendirme", "Anonim 2xx erişimi tek başına yetki aşımı/zafiyet kanıtı değildir. Public içeriğin public olması beklenen davranıştır.",
        f"Doğrulanmış bulgu: {len(verified)}. Diğer hipotezler adaydır; bağımsız doğrulama yapılmadan bulgu sayılmaz.",
        "Bu bounded yerel gözlem kapsamlı güvenlik garantisi vermez."])
    if not observations:
        lines.append("Gözlem üretilemedi; başarılı araştırma veya bulgusuz tarama iddiası yok.")
    report = clean("\n".join(lines))
    report_dir = Path(settings.db_path).parent / "reports"
    report_dir.mkdir(mode=0o700, exist_ok=True)
    report_path = report_dir / f"{session_id}.md"
    fd = os.open(report_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write(report)
    completed = bool(observations) and not getattr(status, "error_category", None)
    for row in rows:
        result = json.loads(row["result_json"])
        result.update(status="COMPLETED" if completed else "FAILED", exit_code=0 if completed else 1,
            stdout=report, report=report, report_path=str(report_path), completed_at=utc_now_iso(),
            summary=f"Yerel araştırma tamamlandı: {len(observations)} gözlem, {len(verified)} doğrulanmış bulgu." if completed else "Yerel araştırma tamamlanamadı; raporda engel ve mevcut kanıtlar var.",
            error=None if completed else "No completed observation or worker interrupted/failed.")
        ChatStore(conn).record_result(row["conversation_id"], row["message_id"], result)
