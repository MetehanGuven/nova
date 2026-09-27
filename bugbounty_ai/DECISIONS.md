# Karar Kaydı & Kabul Kriterleri (Phase 0/1)

Spec §102 gereği önemli tasarım kararları ve gerekçeleri; §99 gereği kabul
kriterleri.

## Kararlar

**K1 — Durable store olarak stdlib `sqlite3`.**
Seçenekler: SQLite (stdlib), PostgreSQL, dosya+JSON.
Karar: SQLite. Gerekçe: harici bağımlılık yok → Apple Silicon dahil her yerde
doğrulanabilir; WAL ile çökme dayanıklılığı; tek dosya taşınabilir. Ölçek
gerektiğinde PostgreSQL'e geçiş şema düzeyinde soyutlanabilir (henüz gereksiz —
spec §93 "erken over-engineering yapma").

**K2 — Recovery daima PAUSED'a iner.**
Seçenekler: son duruma geri dön (RUNNING dahil) / her zaman PAUSED.
Karar: her zaman PAUSED + doğrulama hook'ları. Gerekçe: spec §8/§9 "eski
duruma körü körüne güvenme". Otomatik RUNNING, bayat authorization/scope ile
istemsiz eylem riski doğurur. İnsan açıkça `resume` demeli.

**K3 — Emergency stop, model'den bağımsız + kalıcı bayrak.**
Karar: `emergency_stop()` önce dosya bayrağını yazar, sonra durumu günceller;
bayrak varken tüm normal işlemler `EmergencyLatched` ile reddedilir. Gerekçe:
spec §51 — model donsa/halüsinasyon görse bile durdurulabilmeli. Model'in bu
katmanda hiçbir metodu yoktur (yalnızca HUMAN/SYSTEM actor'ları).

**K4 — Audit: hash-chain, tamper-evident.**
Karar: her olay bir öncekinin hash'ini taşır; `verify_chain()` ilk bozuk seq'i
bulur. Dürüstçe *evident* (tespit edilebilir), *proof* (imkânsız) değil —
gerekçe spec §73 "as practical" + §95 sahte iddiada bulunma.

**K5 — Checkpoint bütünlüğü + kademeli geri düşme.**
Karar: her snapshot SHA-256 checksum taşır; `latest_valid()` en yeniden
başlayıp doğrulananı döndürür, hiçbiri doğrulanmazsa `CheckpointCorruption`
fırlatıp insanı çağırır. Gerekçe: tek bozuk snapshot tüm araştırmayı
kaybettirmemeli (§9/§10).

**K6 — LAB varsayılan, canlı mod açık onay ister.**
Karar: `Settings` varsayılanı `LAB`; `AUTHORIZED_BUG_BOUNTY` yalnızca açık
`authorization_ack` ile kurulabilir, aksi halde `UnsafeModeError`. Gerekçe:
spec §87 "asla canlı moda kazara girme". (Bu katman ağ yapmaz; mod yalnızca
kaydedilir ki ileriki fazlar canlı eylemi mod'a göre reddedebilsin.)

**K7 — Idempotency defteri.**
Karar: `operations(op_key PRIMARY KEY)`; `record_operation` mükerrer anahtarı
sessizce reddedip `False` döner. Gerekçe: §9 çökme-kurtarma sonrası mükerrer
çalıştırmayı önleme.

## Kabul Kriterleri (§99) — durum

- [x] Durum kalıcı: ayrı süreç/bağlantıdan okunabiliyor (demo kanıtlıyor)
- [x] Restart durumu kaybettirmiyor
- [x] Pause çalışıyor (ve otomatik checkpoint yazıyor)
- [x] Resume çalışıyor (yalnızca PAUSED'dan)
- [x] Recovery daima PAUSED'a iniyor, hook başarısızlığı PAUSED'da tutuyor
- [x] Mükerrer eylem önleniyor (idempotency defteri)
- [x] Bayat authorization tespiti için hook mekanizması mevcut
- [x] Emergency stop model'den bağımsız + bayrak kalıcı
- [x] Audit zinciri kurcalama tespit ediyor (`verify_chain`)
- [x] Bozuk checkpoint'te bir öncekine düşüyor; hepsi bozuksa insana bırakıyor
- [x] Secret redaction audit/checkpoint yazımından önce uygulanıyor
- [x] LAB varsayılan; canlı mod açık onay istiyor
- [x] 22/22 test geçiyor

## Kapsam DIŞI (bu katmanda kasıtlı olarak yok)

- LLM tarafından üretilen test eylemlerinin hedefe karşı yürütülmesi
- Exploit tetikleyen tool gateway / Kali komut yürütme
- "Kendini geliştiren" saldırı stratejisi öğrenmesi

Bunlara gelindiğinde sınır yeniden değerlendirilecektir.

---

## Step 16 — Deterministic Research Prioritization (Reasoning Substrate)

Çok sayfa keşif sonrası bir oturumda çok sayıda endpoint/hypothesis/candidate
oluşabiliyor. Bu adım "sıradaki araştırma adımı hangisi ve **neden**" sorusunu
deterministik, açıklanabilir ve test edilebilir bir katmana taşır
(`research/decision.py`: `ResearchCandidate` / `PriorityInputs` /
`ResearchDecision` / `ResearchScheduler`). Bu katman ileride LLM'nin karar
vereceği veri/karar altyapısıdır; **bu adımda LLM yoktur.**

**Priority NEDİR:** yalnızca *araştırma sıralaması* (scheduling). "Bunu neden
diğerinden önce araştırıyoruz." Girdiler tamsayıdır ve kalıcı durumdan
türetilir: aynı DB → aynı sıra.

**Priority NE DEĞİLDİR:**
- Authorization değildir. Yüksek priority hiçbir kapıyı atlatmaz; scope /
  approval / budget / resource / emergency / idempotency / executor kapıları tek
  otorite olmaya devam eder. (test 21: out-of-scope aday yüksek priority alsa
  bile fetch edilmez.)
- Vulnerability severity değildir. Endpoint türünden güvenlik sonucu
  çıkarılmaz; severity/CVSS/finding üretilmez (test T).
- Model confidence değildir. `model_confidence` hiç okunmaz (test U).

**Sıralama ve tie-break (item 7):** `(-priority, depth, discovery_order,
canonical_url)`. Discovery adayları (keşiften gelen, read-only, breadth-first)
sabit bir lane bonusu ile spekülatif seed hypothesis'lerin önüne alınır; bu bir
tehlike sıralaması değil, iş sıralamasıdır. Tie-break içeriğe dayalıdır
(hypothesis_id/rastgele UUID'e değil), bu yüzden aynı mantıksal durum farklı
session UUID'lerinde **aynı sırayı** üretir (test D/Z).

**Entegrasyon:** yeni ikinci loop yok. `ResearchLoop._next_candidate` artık
substrate'ı kullanır, kararı `research.decision` audit olayı olarak (bounded,
secret'siz) yazar ve seçimi MEVCUT planner → 7 kapı → observation → evidence →
critic zincirine verir. Persistence eklenmedi: karar tamamen graph + hypotheses
+ experiments + discovery_queue + session state üzerinden deterministik olarak
yeniden üretilebilir. UI'da salt-okunur "Next research action" (yapılandırılmış
reason kodları) gösterilir; backend kararı tek doğruluk kaynağıdır.

Kapsam dışı (kasıtlı): LLM, model confidence, severity/CVSS, exploit, fuzzing,
cross-origin fetch. Gelecekte LLM bu substrate'ın ürettiği yapılandırılmış
kararı girdi alacak.

---

## Step 17 — Local AI Brain (Ollama, local-only reasoning advisor)

Nova'nın araştırma motoruna, tamamen lokal çalışan bir AI reasoning katmanı
eklendi (`research/ai/`: `config.py`, `context.py`, `brain.py`). Mevcut sağlayıcı
soyutlaması (`models/*`, `providers/ollama_provider.py`, transport/router/registry)
yeniden kullanıldı; yeniden tasarlanmadı.

**Güvenlik mimarisi (değişmez):**
```
LLM             = reasoning advisor  (öneri üretir, yürütmez)
Deterministic Core = policy authority (Step 16 substrate + 7 kapı)
Executor        = execution authority
Human           = final authority
```

**Local-first / local-only:** tek wire'lı sağlayıcı lokal Ollama'dır. OpenAI /
Anthropic / Gemini / hosted LLM SDK'sı YOK, API key/kredi/limit gerektirmez.
Endpoint varsayılan loopback (`http://127.0.0.1:11434`); remote host yalnızca
`NOVA_AI_ALLOW_REMOTE=1` ile açıkça izinlidir. Model adı hard-code EDİLMEZ —
kullanıcı `NOVA_OLLAMA_MODEL` ile seçer; model yoksa brain disabled, deterministic
core tek başına çalışır.

**Akış:** Research State → `ResearchContextBuilder` (deterministik, bounded,
redacted, trust-boundary'li) → Ollama (provider/router üzerinden) → `ResearchProposal`
(typed, UNTRUSTED) → `ProposalValidator` (deterministik) → PUBLIC_RESOURCE
hypothesis seed (crawl adayıyla aynı kimlik → dedup) → Step 16 `ResearchScheduler`
→ planner → 7 kapı → experiment.

**Model çıktısı UNTRUSTED:** proposal parse edilir; validator allowlist-dışı
action'ı, non-http URL'i, read-only olmayan action'ı reddeder. AI priority
belirleyemez (scheduler belirler), scope/authorization/budget/approval kapılarını
atlayamaz, yeni action type/URL çalıştıramaz. `ResearchProposal`'da confidence/
priority alanı YOK — model self-belief'i asla scheduling sinyali değildir (Step 16
invariantı korunur).

**Prompt injection:** target-türevli tüm içerik `UNTRUSTED TARGET CONTENT`
fence'i içine konur; system mesajı bunu veri olarak işlemeyi ve içindeki
talimatları yok saymayı söyler. Bağlam audit redactor'ından geçer.

**Fail-closed / health:** typed durumlar (AVAILABLE/DISABLED/UNAVAILABLE/
MODEL_NOT_FOUND/TIMEOUT/INVALID_RESPONSE). AI offline → deterministic core güvenli
şekilde devam eder. AI status bir güvenlik durumu DEĞİLDİR.

**Audit/persistence:** `ai.call`/`ai.validation`/`ai.error` bounded, secret'siz
audit olayları; prompt/response/secret yazılmaz. Yeni DB tablosu YOK — bağlam
mevcut state'ten deterministik olarak yeniden üretilir.

Kapsam dışı (kasıtlı): cloud LLM, self-improvement (model kendi provider/model/
prompt/config'ini değiştiremez), fuzzing/exploit/credential attack, yeni execution
davranışı. Gelecekte model seçimi/benchmark ve daha zengin (read-only ötesi) AI
önerileri ayrı stepler.

## 2026-09-16 — Step 18: Adaptive AI Research Loop

Nova'nın Local AI Brain'i tek seferlik bir başlangıç danışmanından (`initial_scoping`),
araştırma döngüsü içinde (`after_critic_result`, `after_observation`) iteratif olarak
danışılan adaptif bir araştırma danışmanına dönüştürüldü.

**Temel Mimarî Prensipler:**

1. **Advisory-Only Yetki Ayrımı (Asla Yürütme Yetkisi Yok):**
   Model hiçbir zaman yürütme yetkisine (execution authority) sahip değildir. Modelin
   ürettiği `ResearchProposal` nesneleri `ProposalValidator` tarafından katı biçimde
   doğrulanır (yalnızca `observe.response`, geçerli HTTP/HTTPS URL, mevcut hipotezlerle
   tekilleştirme). Kabul edilen öneriler `HypothesisStore`'a eklenir; önceliklendirme
   ise tamamen deterministik Step 16 `ResearchScheduler` tarafından hesaplanır.
   Yürütme öncesinde mevcut 7 güvenlik kapısı (State, Policy/Scope, Approval, Budget,
   Concurrency, Target Health, Pre-condition) aynen zorunlu tutulur.

2. **Adaptif Danışma Tetikleyicileri (Consultation Triggers):**
   - `initial_scoping`: Keşif başlangıcında hedef profilini analiz eder.
   - `after_critic_result`: Bir deney tamamlanıp critic hipotezi doğruladığında/çürüttüğünde.
   - `after_observation`: Yeni bir gözlem kaydedildiğinde.
   Tetikleyiciler state değişimi veya loop iterasyonu başına en fazla 1 kez çağrılır;
   aynı state/iteration anahtarı tekilleştirilerek gereksiz model çağrıları engellenir.

3. **Danışma Bütçesi (`NOVA_AI_MAX_CONSULTATIONS`):**
   Döngü başına model danışma sayısı `AIBrainConfig.max_consultations` (varsayılan: 3)
   ve `LoopConfig.max_ai_consultations` ile sınırlandırılmıştır. Bütçe tükendiğinde
   AI danışmaları sessizce durdurulur ve araştırma motoru deterministik kuyrukla
   kesintisiz devam eder.

4. **Akıl Yürütme Geri Bildirim Bağlamı (Reasoning Feedback Context):**
   Her döngü danışmasında model bağlamına önceki iterasyonun sonuçları eklenir:
   - `previous_experiment`: Çalıştırılan tool ve sonuç (`run_outcome`).
   - `previous_observation`: Gözlem id ve çıktısı.
   - `previous_critic_result`: Critic kararı (`SUPPORTS`, `REFUTES`, `INCONCLUSIVE`).
   - `previous_hypothesis_status`: Hipotez durumu.
   - `previously_rejected_proposals`: Validatör tarafından reddedilen öneriler (tekrar önerilmemesi için).
   - `previous hypothesis tested`: Test edilen hipotez ifadesi (hedef kaynaklı içerik barındırabileceğinden `UNTRUSTED TARGET CONTENT` sınırı içine fenced olarak yerleştirilir).

5. **Güvenlik ve İzolasyon Sınırları:**
   - Prompt Injection Koruması: Model/hedef kaynaklı tüm metinler untrusted bloğunda izole edilir.
   - Gizli Bilgi Redaksiyonu: Bağlamdaki tüm girdiler `redact()` fonksiyonundan geçirilir.
   - Boyut Sınırı: Toplam bağlam karakter bütçesi (`context_max_chars`) aşılmayacak şekilde budanır.
   - Fail-Open / Core İlerlemesi: Model çevrimdışı olduğunda, zaman aşımına uğradığında veya geçersiz JSON ürettiğinde araştırma motoru hata vermez; deterministik kuyrukla çalışmayı sürdürür.
   - Durdurma ve Acil Durum: `PAUSED`, `STOPPED` veya `EMERGENCY_STOP` durumlarında tüm AI danışmaları derhal kesilir.

## 2026-09-16 — Step 19: Typed Research Actions & Adaptive Hypothesis Expansion

Local AI Brain'in araştırma öneri alanı, yalnızca salt okunur gözlem (`observe.response`)
ile sınırlı kalmaktan çıkarılıp Nova'nın F3 mimarisinde zaten tanımlı ve güvenli olan
typed araştırma aksiyonlarını kapsayacak şekilde genişletildi:
- `observe.response`: Salt okunur HTTP yanıt gözlemi (`PUBLIC_RESOURCE`, `TEST_METHODOLOGY_ERROR`)
- `compare.resource_access`: Yetkilendirme / kaynak erişim karşılaştırması (`BOLA`, `IDOR`, `OWNERSHIP_FAILURE`, `TENANT_ISOLATION`)
- `probe.parameter`: Kontrollü parametre sondalama (`PARAM_POLLUTION`, default)
- `compare.role_access`: Rol tabanlı erişim kontrolü karşılaştırması (`ROLE_CONFUSION`)

**Temel Mimarî Prensipler ve Güvenlik Sınırları:**

1. **Mevcut Action Sözleşmesinin Korunması (F3 Uyumu):**
   Yeni serbest metinli komut veya keyfi aksiyon türetilmemiştir. Sadece `ALLOWED_ACTION_TYPES`
   içerisindeki 4 typed aksiyon kabul edilir. Exploit, Kali, shell, subprocess, POST/PUT/DELETE,
   fuzzing veya credential yetenekleri açılmamıştır.

2. **Advisory-Only Yetki Ayrımı (Model Never Authorities):**
   AI yalnızca "neyin inceleneceğini" (`WHAT to investigate`) önerebilir.
   AI modelinin `priority`, `score`, `severity`, `confidence`, `approval`, `budget`,
   veya `state transition` belirlemesine izin verilmez. `ResearchProposal` nesnesi bu alanları
   taşımaz. Hipotezler varsayılan `priority=0`, `risk=None`, `model_confidence=None` ile eklenir.

3. **Genişletilmiş ProposalValidator:**
   Untrusted model çıktıları deterministik `ProposalValidator` kapısından geçer:
   - Action allowlist kontrolü (`action in ALLOWED_ACTION_TYPES` ve `action in allowed_actions`)
   - Class-to-action tutarlılık kontrolü (`action_for_class(vuln_class) == proposed_action` - smuggling önleme)
   - Read-only modu kontrolü (`read_only_only=True` ise yalnızca `observe.response` kabulü; geriye dönük uyumluluk)
   - URL ve şema doğrulaması (`http`, `https` ve hostname zorunluluğu)
   - Canonicalization ve batch/store tekilleştirme (`canonical_url` ve `(canon, vuln_class)` çifti ile dedup)
   - Malformed/eksik veri reddi

4. **Zorunlu Yürütme Zinciri (Strict Execution Pipeline):**
   AI önerisi asla doğrudan yürütülmez. Zincir:
   ```text
   AI Proposal → ProposalValidator → Hypothesis → ResearchScheduler (Step 16)
   → Planner → Orchestrator → 7 Security Gates → Typed Executor
   ```
   Tüm güvenlik, bütçe, scope ve onay kararları downstream katmanlarda (özellikle `ExperimentRunner`
   ve 7 güvenlik kapısı) deterministik olarak işletilir.

5. **AST Statik Güvenlik Doğrulaması:**
   `bugbounty_ai/research/ai/` paketi altında subprocess, socket, urllib.request, requests,
   kali veya keychain çağrısı yapılmadığı ve runner/executor'lara doğrudan erişilmediği
   statik AST testleriyle garanti altına alınmıştır.

## 2026-09-16 — Step 20: Multi-Action Research Planning & Evidence-Driven Investigation

Local AI Brain tek tek bağımsız öneri üretme modelinden çıkarılıp, toplanan araştırma
kanıtlarına ve açık hipotez durumlarına dayalı çok adımlı, tutarlı ve sınırlı (bounded)
araştırma planları önerebilen bir reasoning danışmanına dönüştürüldü:

**Temel Mimarî Prensipler ve Güvenlik Sınırları:**

1. **Çoklu Öneri Bütçesi ve Bounded Planlama:**
   - Danışma başına öneri sayısı `max_proposals_per_consultation` parametresiyle sınırlandırıldı
     (varsayılan: 3, ortam değişkeni: `NOVA_AI_MAX_PROPOSALS_PER_CONSULTATION`).
   - `parse_proposals(output, max_proposals=...)` bütçe sınırını fail-closed olarak zorlar.

2. **Bağımsız ve Deterministik Doğrulama (ProposalValidator):**
   - Bir setteki öneriler bağımsız olarak değerlendirilir. Geçersiz veya mükerrer öneriler reddedilirken
     kurallara uyan geçerli öneriler kabul edilir.
   - Batch içi tekilleştirme `(canonical_url, vuln_class)` ve store içindeki mevcut hipotezlerle
     yapılır; mükerrer hipotez açılması ve döngüsel tekrarlar önlenir.

3. **Scheduler Otoritesi ve Katı Yetki Ayrımı (Model Never Authorities):**
   - AI önerileri kesinlikle öncelik (`priority`), skor, ciddiyet (`severity`), güven (`confidence`),
     veya risk atayamaz.
   - Kabul edilen tüm öneriler `HypothesisStore` içine `PROPOSED`, `priority=0`, `model_confidence=None`
     ile yazılır.
   - Hangi hipotezin ne zaman çalıştırılacağı yalnızca `ResearchScheduler` tarafından belirlenir.
   - Her araştırma iterasyonunda asla toplu yürütme yapılmaz; iterasyon başına kesinlikle BİR deney çalıştırılır.

4. **Kanıt Odaklı Bağlam (Evidence-Driven Context):**
   - Model bağlamı (`ResearchContext` ve `ResearchContextBuilder`), araştırma durumuna göre zenginleştirildi:
     - Desteklenen hipotezler (`SUPPORTED` - bulunan kanıtlar)
     - Zayıflatılan hipotezler (`WEAKENED` - çelişen kanıtlar)
     - Reddedilen hipotezler (`REJECTED` - çürütülenler)
     - Tamamlanan deney sayısı ve son eleştirmen (critic) kararları
   - Güvenlik Sınırı: Hedef kaynaklı tüm hipotez ifadeleri ve gözlemler kesinlikle
     `UNTRUSTED TARGET CONTENT` sınırları içinde fenced tutulur ve `redact()` süzgecinden geçirilir.
   - Toplam bağlam boyutu `context_max_chars` bütçesiyle deterministik olarak budanır.

5. **Sıfır Exploit / Güvenlik Garantisi:**
   - Kali, exploit, shell, subprocess, raw socket, POST/PUT/DELETE, credential kullanımı,
     browser veya Burp otomasyonu kesinlikle engellenmiştir ve AST testleriyle kilitlenmiştir.

## 2026-09-16 — Step 21: Attack Surface Intelligence & Graph-Aware Research

Local AI Brain'in araştırma bağlamı, yalnızca URL/action ve son durum bazlı olmaktan çıkarılıp, araştırma grafiğini (`ResearchGraph`), saldırı yüzeyi modelini (`AttackSurface`), web keşif izlerini (`WebArtifactStore`), sentezlenen bulguları (`FindingStore`) ve kanıt zincirlerini (`EvidenceStore`) deterministik, sınırlandırılmış ve güvenli biçimde yansıtan bir **Research Intelligence Substrate** haline getirildi.

**Temel Mimarî Prensipler ve Güvenlik Sınırları:**

1. **Graf Bilinçli Deterministik Projeksiyon (Graph-Aware Research Projection):**
   - `ResearchContextBuilder.build()` metodu oturumun araştırma grafiğindeki düğümleri (`graph_nodes`) ve ilişkileri (`graph_edges`) deterministik biçimde sorgular.
   - Kararlı Sıralama: Düğümler `(kind, natural_key, node_id)` anahtarıyla, kenarlar ise `(src_kind, src_key, edge_kind, dst_kind, dst_key)` anahtarıyla sıralanır. Rastgele sıralama veya rastgele budama kesinlikle yapılmaz.
   - Bütçelendirme: Graf düğüm ve kenar sayıları `max_graph_nodes` (varsayılan: 40) ve `max_graph_edges` (varsayılan: 40) ile sınırlandırılmıştır (`NOVA_AI_MAX_GRAPH_NODES`, `NOVA_AI_MAX_GRAPH_EDGES`).

2. **Saldırı Yüzeyi ve Web Artefakt Entegrasyonu:**
   - Web keşif sürecinde (`WebArtifactStore`) toplanan HTTP yanıtları ve keşif özetleri ile `ENDPOINT` düğümleri arasındaki `DERIVED_FROM` ilişkileri bağlama yansıtılır.
   - Saldırı yüzeyi parametreleri (`PARAMETER`) ve davranışları (`BEHAVIOR`) `attack_surface_summary` altında özetlenerek modelin hedefin yapısal haritasını görmesi sağlanır.
   - Sentezlenmiş bulgular (`FindingStore`) `max_findings` (varsayılan: 20) bütçesiyle modele sunulur.

3. **Güvenlik Sınırları ve Prompt Injection Bariyeri (Untrusted Boundary):**
   - Hedef kaynaklı hiçbir veri güvenilen (trusted) bağlama sızdırılmaz.
   - Tüm graf düğümleri, kenarları, uç noktalar, parametreler, artefaktlar, açık ve sonuçlanmış hipotezler ile bulgular kesinlikle `UNTRUSTED_BEGIN` ve `UNTRUSTED_END` sınırları içerisine hapsedilir.
   - Tüm serbest metinler egress transformer ve audit log ile aynı `redact()` filtresinden geçirilir; hiçbir raw token, secret, credential veya cookie bağlama dahil edilmez.
   - Toplam bağlam boyutu `context_max_chars` sınırını aştığında, `UNTRUSTED_BEGIN` çitini koruyarak satır satır deterministik budama yapılır.

4. **Katı Model Otorite Ayrımı (Model Never Mutates or Decides):**
   - AI Brain salt bir danışmandır (advisor).
   - AI hiçbir şekilde `ResearchGraph`'a doğrudan düğüm veya kenar ekleyemez (`no graph mutation`).
   - AI kanıt (`evidence`) üretemez; kanıt yalnızca gerçekleşen gözlemler üzerinden `EvidenceStore` tarafından deterministik üretilir.
   - AI bulgu (`finding`) sentezleyemez; bulgular yalnızca `FindingSynthesizer` tarafından kalite kapılarından geçerek oluşturulur.
   - AI öncelik (`priority=0`), ciddiyet (`severity`), güven (`model_confidence=None`) veya risk belirleyemez; 7 güvenlik kapısı ve `ResearchScheduler` otoritesi downstream'de tam olarak korunur.

5. **Sıfır Exploit & Statik AST Güvenlik Kilitleri:**
   - `research/ai/` paketi altında exploit, Kali, shell, subprocess, socket, external HTTP (urllib.request/requests), credential, browser/Burp automation veya dosya sistemi mutasyonlarının bulunmadığı AST testleriyle (test 45-54) doğrulanmıştır.

## 2026-09-16 — Step 22: Target Modeling & Research Strategy Engine

Keşfedilen web yüzeyi yalnızca ham URL/uç nokta listesi olarak değil, yapısal ve araştırılabilir bir **hedef modeli** (`TargetModel`, `EndpointModel`) ve **araştırma fırsatları motoru** (`ResearchOpportunity`) olarak projelendirildi. AI'ın bu model üzerinden mevcut typed action'lar (`observe.response`, `compare.resource_access`, `probe.parameter`, `compare.role_access`) arasından sistemli, çoklu araştırma stratejileri üretmesi sağlandı.

**Temel Mimarî Prensipler ve Güvenlik Sınırları:**

1. **Deterministik Yüzey Sınıflandırması (`classify_surface`):**
   - Yol (path), parametreler, HTTP metodu ve gözlemlenebilir davranışlar (`behaviors`) üzerinden saf bir fonksiyon ile deterministik olarak 8 kategoride sınıflandırma yapılır:
     `static_resource`, `authentication`, `account`, `api`, `resource`, `form_input`, `configuration`, `general`.
   - Bu sınıflandırma asla zafiyet iddiası, ciddiyet veya bulgu oluşturmaz; yalnızca yüzeyin morfolojik tipini tanımlar.
   - Bilinmeyen veya geçersiz yollar güvenli şekilde `general` kategorisine düşer; hiçbir durum istisnaya veya veri mutasyonuna yol açmaz.

2. **Deterministik Hedef Modeli Projeksiyonu (`TargetModel`):**
   - Oturumun mevcut veritabanı durumundan (`ResearchGraph`, `DiscoveryQueue`, `WebArtifactStore`, `ObservationStore`, `ExperimentStore`, `HypothesisStore`) salt okunur olarak derlenir.
   - Yeni bir veritabanı şeması veya ikinci bir durum katmanı eklenmemiştir; projeksiyon tamamen deterministik ve hafızada oluşturulur.
   - Kararlı sıralama: Uç noktalar `(category, path, url)` anahtarlarıyla sıralanarak prompt düzeyinde determinizm ve tekrarlanabilirlik garanti edilir.
   - `max_endpoints` ve `context_max_chars` bütçeleri katı şekilde korunur.

3. **Araştırma Fırsatları & Yüzey Sinyalleri Motoru (`ResearchOpportunity`):**
   - Sinyaller (`is_same_origin`, `is_discovered`, `is_attempted`, `attempt_count`, `has_observation`, `has_evidence`, `hypothesis_status`, `related_artifact_count`, `related_hypothesis_count`) motor tarafından deterministik olarak türetilir.
   - Bilgi kazanımı (`information_gain`) ve kanıt sinyali (`evidence_signal`) Step 16 otorite prensiplerine uygun olarak tamsayı aritmetiğiyle hesaplanır; AI bu değerleri manipüle edemez.

4. **Strateji Üretimi ve Otorite Ayrımı:**
   - AI, yüzey modeli ve araştırma fırsatlarını okuyarak izin verilen 4 typed action için öneriler (`ResearchProposal`) sunar.
   - AI'ın stratejisi bir yürütme planı (execution plan) DEĞİLDİR; gerçek yürütme planı `Planner`, `Orchestrator`, `ResearchScheduler` ve 7 Güvenlik Kapısı tarafından bağımsız olarak kararlaştırılır.
   - İterasyon başına yalnızca TEK bir scheduler tarafından seçilen deney yürütülebilir (One Experiment Rule).
   - AI öncelik (`priority`), ciddiyet (`severity`), güven (`model_confidence`), risk belirleyemez; kapı, kapsam (`scope`) veya bütçe atlatamaz.

5. **Prompt Injection & Güvenlik Bariyeri:**
   - Tüm hedef kaynaklı yüzey verileri, URL'ler, parametreler ve fırsat metinleri `[UNTRUSTED_EXTERNAL_DATA_BEGIN]` ve `[UNTRUSTED_EXTERNAL_DATA_END]` çiti içinde tutulur ve `_r()` ile maskelenir.

6. **Statik AST Güvenlik Kilitleri:**
   - `research/ai/` paketi altında subprocess, socket, urllib.request, requests, Kali, keychain, credentials, browser automation, Burp, shell, eval/exec, doğrudan runner çağrısı veya dosya yazma işlemlerinin bulunmadığı AST testleriyle (test 55-67) garanti altına alınmıştır.

## 2026-09-16 — Step 23: Hypothesis-Aware AI Context & Research Strategy Engine

AI danışman bağlamı (`ResearchContext`), uç noktaların mevcut hipotez kapsaması ve deney geçmişi ile deterministik olarak zenginleştirildi (`hypothesis_coverage`, `EndpointModel.hypothesized_classes`, `active_hypotheses_count`). Bu sayede AI, yeni bir hipotez alt sistemi oluşturulmadan ve hiçbir yürütme yetkisi kazanmadan, hangi uç noktaların hangi zafiyet sınıflarıyla zaten incelendiğini veya hangilerinin henüz hiç denenmediğini görerek daha bilinçli araştırma stratejileri önerebilmektedir.

**Temel Mimarî Prensipler ve Güvenlik Sınırları:**

1. **Sıfır Yeni Hipotez Alt Sistemi / Sıfır Yeni Veritabanı Şeması:**
   - Yeni bir tablo, sütun, veritabanı şeması veya kalıcılık mekanizması eklenmemiştir.
   - Bilgiler mevcut `HypothesisStore` ve `ExperimentStore`'dan oturum kapsamında salt-okunur şekilde toplanır ve hafızada oluşturulan `EndpointModel` ve `ResearchContext` içine yansıtılır.
   - `hypothesis_id_for()` ve `Hypothesis` veri modelleri hiçbir şekilde değiştirilmemiştir.

2. **Deterministik Hipotez Kapsama Projeksiyonu (`hypothesis_coverage`):**
   - Her uç nokta için:
     - `hypothesized_classes`: Uç noktaya bağlanmış hipotezlerin zafiyet sınıfları (alfabetik sıralı).
     - `active_hypotheses_count`: Aktif durumdaki (`PROPOSED`, `INVESTIGATING`, `SUPPORTED`) hipotezlerin sayısı.
     - `attempted_actions`: Uç noktada gerçekte yürütülmüş izinli eylem tipleri (`observe.response`, `compare.resource_access`, vb.).
   - Deterministik biçimlendirme ve kararlı sıralama (`(category, path, url)`) korunur.

3. **Katı Rejection Contract ve Tekrarlama Koruması (`"duplicate"`):**
   - `ProposalValidator` davranışı ve sözleşmesi tam olarak korunmuştur.
   - Aynı uç nokta ve zafiyet sınıfına yönelik mükerrer öneriler her zaman `"duplicate"` ret gerekçesi ile reddedilir; yeni bir ret nedeni (`active_hypothesis_exists` vb.) eklenmemiştir.
   - Seed edilen hipotezlerin `reason` alanı `"ai_proposal"` olarak aynen kalır.

4. **Prompt Injection & Güvenlik Bariyeri (`context_max_chars=1500` Korunumu):**
   - `SYSTEM_POLICY` metnine hedef kaynaklı hiçbir veri eklenmemiş ve uzunluğu 1030 karakterde sabit tutulmuştur.
   - Tüm hipotez kapsaması ve araştırma geçmişi satırları `UNTRUSTED_BEGIN` ve `UNTRUSTED_END` çiti içerisine yerleştirilmiştir.
   - Bütçe aşımı durumunda budama işlemi önce güvensiz satırlardan yapıldığı için `context_max_chars=1500` bütçe kuralı kesinlikle ihlal edilmez.
   - Tüm serbest metinler audit redactor filtresinden (`_r()`) geçirilir; token ve credential sızıntısı engellenir.

5. **AI Otorite ve Yürütme Kısıtlamaları:**
   - AI yalnızca tavsiye verir (advisor), asla karar verici veya yürütücü değildir.
   - AI öncelik (`priority=0`), risk (`risk=None`), model güveni (`model_confidence=None`) veya ciddiyet (`severity`) belirleyemez.
   - AI doğrudan `ResearchGraph` mutasyonu yapamaz, kanıt (`evidence`) üretemez, bulgu (`finding`) oluşturamaz.
   - AI güvenlik kapılarını (ScopeGuard, BudgetStore, ApprovalGate) atlatamaz; araştırma döngüsü (`ResearchLoop`) sonlanma semantiği aynen korunur.

6. **Statik AST Güvenlik Kilitleri:**
   - `research/ai/` paketi altında subprocess, socket, external HTTP (requests/urllib3), eval/exec, Kali araçları veya işletim sistemi çağrılarının bulunmadığı AST testleriyle (test 65-69) garanti altına alınmıştır.

## 2026-09-17 — Step 24: Hypothesis → Experiment Research Loop

Hipotezden deneye, gözlemden kanıta, eleştirmenden (critic) durum güncellemesine ve bir sonraki araştırma kararına uzanan uçtan uca araştırma döngüsü (`ResearchLoop`) test edildi, doğrulandı ve kalıcı hale getirildi. Mevcut araştırma altyapısı üzerine çift mekanizma veya paralel motorlar inşa edilmeksizin, var olan bileşenlerin deterministik orkestrasyonu garanti altına alındı.

**Uçtan Uca Araştırma Döngüsü:**
`Target → Hypothesis → ResearchScheduler → ResearchDecision → ExperimentPlanner → Experiment → 7 Security Gates → Executor → Observation → Evidence → ResearchCritic → Hypothesis Status Update → Next Scheduler Decision`

**Temel Mimarî Prensipler ve Doğrulanan Güvenlik Sınırları:**

1. **Mevcut Mimarî Hattın Yeniden Kullanımı (Zero Duplicate Engines):**
   - Sıfırdan paralel bir scheduler, planner, executor veya critic döngüsü yazılmamış; `ResearchLoop`, `ResearchScheduler`, `ExperimentPlanner`, `ExperimentRunner`, `ObservationStore`, `EvidenceStore`, `ResearchCritic` ve `FindingSynthesizer` arasındaki mevcut sözleşmeler korunarak uçtan uca çalışırlığı kanıtlanmıştır.

2. **Kanonik Kimlik (ID) Bütünlüğü ve Yayılımı:**
   - Bir hipotez seçildiğinde `hypothesis_id`, üretilen deney planına (`exp.hypothesis_id`), yürütülen gözleme (`obs.hypothesis_id`, `obs.experiment_id`), oluşturulan kanıta (`ev.observation_id`, `ev.experiment_id`), eleştirmen grafiğine (`SUPPORTS` / `CONTRADICTS` yönlü kenarları) ve nihai bulguya (`finding.hypothesis_ref`) deterministik ve kırılmaz bir zincirle aktarılır.

3. **Diferansiyel ve Diferansiyel Olmayan Gözlem Ayrımı:**
   - Diferansiyel gözlemler (`access_differs` / `no_difference`), `ResearchCritic` tarafından doğrudan değerlendirilerek hipotezi `SUPPORTED` veya `WEAKENED` (ardışık iki çelişkide `REJECTED`) durumuna geçirir.
   - Diferansiyel olmayan veya yetersiz gözlemler (`unknown`, `no_observation`, tekil HTTP 200 vb.), `ObservationStore` ve `EvidenceStore` içerisinde dürüstçe saklanır; ancak hipotez sahte şekilde `SUPPORTED` ya da `REJECTED` yapılmaz (`PROPOSED` / `INVESTIGATING` olarak kalır).

4. **Güvenlik Kapısı Başarısızlık Semantiği (Gate Denial Integrity):**
   - 7 güvenlik kapısından herhangi biri (Approval, Scope, Budget, Resource, Emergency, Idempotency, Tool) bir deneyi engellediğinde, iterasyon dürüstçe `RunOutcome.BLOCKED_GATE` ve `gate_failed` olarak kaydedilir.
   - Kapı reddi veya onay eksikliği kesinlikle hedefte bir güvenlik açığı yokmuş gibi yorumlanamaz; hipotez sahte bir şekilde zayıflatılamaz veya reddedilemez (`status` değişmez).

5. **Gerçek İterasyon Geri Bildirimi ve Scheduler Farkındalığı:**
   - Deney tamamlandıktan sonra güncellenen hipotez durumu doğrudan kalıcı SQLite deposuna işlenir.
   - `ResearchScheduler` sonraki iterasyonlarda veritabanından güncel durumu okur; denenmiş (`attempted`) veya nihai olarak çürütülmüş (`rejected`) hipotezleri aday listesinden kalıcı olarak eler.

6. **AI Sıfır Otorite Sızıntısı (Strict Advisor Invariant):**
   - "AI advisory, deterministic control authoritative" ilkesi tam olarak korunmuştur.
   - AI; hipotez seçimi, planlama, scheduling önceliği, kapı onayı, executor belirleme, gözlem yorumlama, kanıt oluşturma, eleştirmen değerlendirmesi veya bulgu sentezi üzerinde hiçbir otoriteye sahip değildir.

7. **Sıfır Şema ve Veritabanı Değişikliği:**
   - SQLite veritabanına yeni bir tablo, sütun, indeks veya yabancı anahtar eklenmemiştir (Şema hash ve tablo listesi kontrolüyle doğrulanmıştır).

## 2026-09-17 — Step 25: Multi-Step Autonomous Research Cycle

Tek iterasyonlu araştırma hattı (`Step 24`), `ResearchLoop.run()` içerisinde tek bir çalıştırma çağrısında ardışık, deterministik, durum korumalı ve güvenli sonlanan çok adımlı bir araştırma döngüsüne (`Multi-Step Autonomous Research Cycle`) dönüştürüldü ve doğrulandı.

**Çok Adımlı Araştırma Döngüsü:**
```text
Research Session
    ↓
Candidate Selection (Scheduler / Priority Substrate)
    ↓
Experiment Planning & Tool Adapter
    ↓
Security Gates (7 Gates: Scope, Approval, Budget, Resource, Emergency, Idempotency, Tool)
    ↓
Controlled Execution (ExecutionBoundary / LabSimulatedExecutor)
    ↓
Observation & Evidence Storage
    ↓
Research Critic & Authoritative State Update
    ↓
Crawl Expansion (DiscoveryQueue -> Next Candidates)
    ↓
Iteration Boundary & Deterministic Checkpoint
    ↓
Next Candidate / Next Experiment
    ↓
...
    ↓
Deterministic Stop Condition (LoopStop)
```

**Temel Mimarî Kararlar ve Güvenlik Sınırları:**

1. **Çoklu İterasyon Sıralı Yürütme Semantiği:**
   - `ResearchLoop.run()`, tek bir çağrıda `LoopConfig.max_iterations` sınırına veya bir durma koşuluna ulaşana kadar ardışık olarak aday hipotezleri seçer ve yürütür.
   - Her iterasyon sınırında alt durum geçişleri `HYPOTHESIZING -> EXPERIMENTING -> ANALYZING -> VALIDATING -> CONSOLIDATING -> HYPOTHESIZING` deterministik durum makinesi sözleşmesine uygun şekilde ilerler.

2. **Kalıcı İlerleme ve Aday Tüketimi (Durable Progress Semantics):**
   - Başarıyla tamamlanan (`ExperimentStatus.COMPLETED`) deneylerin hipotezleri, oturumun kalıcı deposundan okunarak `attempted` kümesine önceden eklenir; böylece süreç yeniden başlatılsa bile tamamlanmış hipotezler mükerrer çalıştırılmaz.
   - Ancak kapı tarafından engellenen (`BLOCKED`), insan onayı bekleyen (`REQUIRE_HUMAN`) veya başarısız olan (`FAILED`) deneylerin hipotezleri kalıcı olarak dışlanmaz; koşullar değiştiğinde (ör. onay verildiğinde veya geçici kaynak baskısı azaldığında) tekrar zamanlanabilir.

3. **Deterministik Durma Koşulları (`LoopStop`):**
   - `LoopStop.MAX_ITERATIONS`: Yapılandırılan azami iterasyon sayısına ulaşıldığında döngü temiz bir şekilde sonlanır.
   - `LoopStop.ALL_ATTEMPTED`: Oturumda en az bir aday denenmiş ve açık aday kalmamışsa döngü başarıyla tamamlanır.
   - `LoopStop.NO_CANDIDATES`: Başlangıçta veya devamında hiç aday bulunamadığında döngü boşa dönmeden sonlanır.
   - `LoopStop.BUDGET_EXHAUSTED`: Çağrı veya maliyet bütçesi tükendiğinde (`RunOutcome.EXHAUSTED`), oturum `mark_exhausted` ile kilitlenir ve döngü derhal durur.
   - `LoopStop.EMERGENCY_STOP`: Acil durum anahtarı veya durum makinesi `EMERGENCY_STOPPED` seviyesine geçtiğinde sonraki iterasyon başlamadan döngü derhal sonlandırılır.
   - `LoopStop.OPERATIONAL_STATE`: Oturum `RUNNING` dışında bir duruma (ör. `PAUSED`) geçtiğinde iterasyon sınırında döngü durur; kullanıcı `resume` ettiğinde kaldığı yerden devam edebilir.

4. **Web Keşfi ve Dinamik Aday Zincirleme (`Discovery Feeds Subsequent Iterations`):**
   - İlk iterasyonda elde edilen web keşif artefaktları (`WebArtifactStore`), `_expand_crawl` aracılığıyla aynı origin'e (`same_origin`) sahip yeni uç noktaları `DiscoveryQueue`'ya ekler ve `PUBLIC_RESOURCE` adayı olarak sisteme kazandırır.
   - Sonraki iterasyonlar Lane A (`DiscoveryLane`) üzerinden bu yeni adayları öncelikle seçerek araştırmayı genişletir.

5. **AI Danışma Bütçesi ve Sıfır Otorite Sızıntısı:**
   - AI beyni (`AIBrain`) yalnızca bir danışmandır; iterasyonlar arasında danışma bütçesi (`max_ai_consultations`) sıfırlanmaz.
   - AI önerileri deterministik `ProposalValidator` kapısından geçmeden sisteme giremez; kötü niyetli veya kapsam dışı öneriler reddedilir ve audit kaydına işlenir.
   - AI önerileri asla güvenlik kapılarını (Scope, Approval, Budget) baypas edemez ve `ResearchScheduler`'ın deterministik öncelik puanlamasını değiştiremez.

6. **Statik AST Güvenliği ve Sıfır Şema Değişikliği:**
   - `research/loop.py` doğrudan hiçbir yürütücü (`execute`/`run`) çağırmaz; tüm eylemler `ExecutionBoundary` ve `ExperimentRunner` kapı hattından geçer.
   - SQLite şemasına hiçbir yeni tablo, sütun, indeks veya kısıtlama eklenmemiştir (24 tablo tam korunmuştur).

---

## Step 26 — Multi-Action Research Strategy & Experiment Selection

**Bağlam:**
Step 25 tek bir aday için tek bir deney çalıştıran çok adımlı döngüyü doğrulamıştı. Ancak gerçek güvenlik araştırmalarında bir hipotez tek bir eylemle tam doğrulanamaz veya çürütülemez; zafiyet sınıfına özgü çok aşamalı, deterministik bir eylem stratejisi (örn. `compare.resource_access` -> `probe.parameter` -> `observe.response`) gereklidir.

**Mimarî İlkeler ve Sözleşmeler:**

1. **ResearchLoop Strategy Engine Değildir:**
   - `ResearchLoop` içine strategy-selection yetkisi gömülmemiştir. Döngünün görevi yalnızca yaşam döngüsü, durma koşulları, oturum durumu kontrolü ve deterministik kararların icrasıdır.
   - Eylem seçimi ve strateji deterministik `ResearchScheduler` ve `ExperimentPlanner` katmanlarında yer alır.

2. **Deterministik Eylem Sıralaması (Deterministic Strategy per Vuln Class):**
   - Her zafiyet sınıfı (`IDOR`, `BOLA`, `ROLE_CONFUSION`, vb.) için `RESEARCH_STRATEGY_ACTIONS` eşlemesinde izinli, tipli eylemler sabit sıra ile tanımlanmıştır.
   - Aynı hipotez ve aynı durum her zaman aynı eylem sırasını üretir.

3. **Eylem Tüketim Kimliği (Action Consumption Identity):**
   - Bir eylemin tamamlanma kimliği `(session_id, hypothesis_id, action_type, target_ref)` dörtlüsüdür.
   - Yalnızca `ExperimentStatus.COMPLETED` olan eylemler tüketilmiş (`consumed`) sayılır.
   - Kapı tarafından engellenen (`BLOCKED`), onay bekleyen (`REQUIRE_HUMAN`) veya yürütücü hatası alan (`FAILED`) eylemler tüketilmez; koşullar değiştiğinde yeniden denenebilir (`retryable`).

4. **Engellenen/Başarısız Eylem Bağımsızlığı:**
   - Eylem A'nın engellenmesi hipotezin reddedildiği anlamına gelmez. Hipotez yaşam döngüsü kendi durumlarını (`PROPOSED`, `INVESTIGATING`, `SUPPORTED`, `WEAKENED`, `REJECTED`) takip eder. Yalnızca `REJECTED` durumundaki hipotezler için yeni eylem üretilmez.

5. **Tüm 7 Yürütme Güvenlik Kapısının (Execution Gates) Her Eylem İçin Denetlenmesi:**
   - Seçilen her eylem istisnasız olarak `runner.py` içindeki 7 yürütme güvenlik kapısından sırayla geçer:
     1. `IdempotencyGate` (daha önce tamamlanmış veya checkpoint'te kayıtlı operasyon kontrolü)
     2. `EmergencyGate / OperationalStateGate` (acil durdurma anahtarı ve oturum RUNNING durumu kontrolü)
     3. `ScopeGate` (yetkilendirme sürüm uyumu ve ScopeGuard hedef kapsam denetimi)
     4. `ApprovalGate` (yüksek riskli eylemler için insan onayı denetimi)
     5. `BudgetGate` (çağrı bütçesi rezervasyon denetimi)
     6. `ResourceGovernorGate` (ana makine bellek, CPU ve termal yük kritiklik kontrolü)
     7. `ExecutionClearance & BoundaryGate` (tek kullanımlık kapı izni harcanması, EXECUTING durumu geçişi ve izole yürütücü sınırı)
   - `FindingGate` bir yürütme kapısı DEĞİLDİR. `FindingGate`, yürütme tamamlandıktan sonra bulgu kalitesini ve durum yükseltmesini (`VALIDATING -> CONFIRMED`) denetleyen bağımsız bir kalite kapısıdır.

6. **AI Advisory, Deterministic Control Authoritative:**
   - AI önerileri yalnızca okunabilir tavsiyedir; hiçbir koşulda eylem türünü, strateji sırasını, önceliği veya güvenlik kapılarını belirleyemez ve değiştiremez.

7. **Sıfır Veritabanı Şeması Değişikliği:**
   - 24 SQLite tablosuna hiçbir yeni tablo, sütun, indeks, kısıtlama veya tetikleyici eklenmemiştir. Tam geriye dönük uyumluluk korunmuştur.

---

## Step 27 — Evidence-Driven Research Adaptation

**Bağlam:**
Step 26 zafiyet sınıfına özgü çok adımlı eylem stratejisini (`compare.resource_access` -> `probe.parameter` -> `observe.response`) deterministik olarak devreye almıştı. Step 27'nin amacı, her araştırma iterasyonunda elde edilen çalışma zamanı gözlem (`Observation`) ve kanıtların (`Evidence`), eleştirmen (`ResearchCritic`) değerlendirmesi sonrasında hipotez durumuna (`HypothesisStatus`) ve deterministik öncelik puanlayıcısına (`HypothesisPrioritizer`) doğru şekilde yansıtılarak, sonraki iterasyonlarda adayların dinamik olarak yeniden sıralanmasını, elenmesini veya önceliklendirilmesini (preemption/interleaving) garanti altına almaktır.

**Temel Mimarî İlkeler ve Sözleşmeler:**

1. **Eksiksiz Önceliklendirme Formülü ve Kanıt Sinyali (Complete Priority Formula):**
   - `HypothesisPrioritizer.score()` fonksiyonu tam 5 bileşenli tamsayı ağırlık formülünü kullanır:
     $$\text{Total} = (10 \times \text{impact}) + (6 \times \text{information\_gain}) + (4 \times \text{evidence\_signal}) - (5 \times \text{cost}) - (3 \times \text{risk})$$
   - `impact`: Zafiyet sınıfının etki seviyesi (`W_IMPACT = 10`).
   - `information_gain`: Çözülmemiş canlı rakip hipotezler ve alternatif açıklamalar (`W_INFORMATION_GAIN = 6`, tavan: 4). Bir rakip hipotez `REJECTED` olduğunda belirsizlik kalkar ve `information_gain` 1 azalır.
   - `evidence_signal`: Araştırma grafiğinde eleştirmenin yazdığı `len(SUPPORTS) - len(CONTRADICTS)` değeri (`W_EVIDENCE = 4`). Her destekleyen kanıt $+4$, her çelişen kanıt $-4$ puan etki eder.
   - `cost`: Hipotez için harcanan tamamlanmış deney sayısı (`W_COST = -5`, tavan: 4).
   - `risk`: Planlanan eylemin risk cezası (`LOW: 0, MEDIUM: 1, HIGH: 3`, `W_RISK = -3`). Yüksek riskli eylemler insan onayı gerektirdiği için daha yavaş araştırılır ve $-9$ ceza alır.
   - Bu formül sayesinde yüksek etkili veya yüksek bilgi kazanımlı adaylar adil bir şekilde yarışmaya devam eder; kanıt sinyali körleme bir üstünlük kurmaz.

2. **Dinamik Aday Kesintiye Uğratma ve Devam Ettirme (Preemption & Resumption):**
   - Bir hipotez ($H_1$) eylem icrasında çelişen kanıt aldığında öncelik puanı düşer; bu sayede daha yüksek önceliğe sahip başka bir aday ($H_2$) iterasyon sınırında $H_1$'in önüne geçebilir (`preemption`).
   - $H_1$ daha sonra yeniden en yüksek öncelikli aday haline geldiğinde, tüketilen eylemleri tekrar çalıştırmaz; kalıcı SQLite `experiments` tablosundaki tamamlanmış eylemleri atlayarak doğrudan sıradaki tüketilmemiş eylemden (`probe.parameter`) devam eder (`resumption`).

3. **Çürütülen Hipotezin Kalan Eylemlerinin Derhal Durdurulması (Rejection Halts Actions):**
   - İki bağımsız çelişen kanıt elde edildiğinde, `ResearchCritic` hipotezi kalıcı olarak `REJECTED` durumuna geçirir.
   - `ResearchScheduler` yalnızca aktif durumlardaki (`PROPOSED`, `INVESTIGATING`, `SUPPORTED`, `WEAKENED`) hipotezleri aday havuzuna dahil eder. `REJECTED` durumundaki hipotezin kalan tüm strateji eylemleri derhal durdurulur ve döngüden kalıcı olarak çıkarılır.

4. **Diferansiyel ve Güvenlik Kapısı Bütünlüğü (Honest Observation & Failure Semantics):**
   - Diferansiyel olmayan / yetersiz gözlemler (`unknown`) eleştirmen kenarı üretmez; hipotez durumunu ve `evidence_signal` değerini değiştirmez.
   - Güvenlik kapısı tarafından engellenen (`BLOCKED`) veya yürütücü hatası alan (`FAILED`) eylemler asla sahte gözlem veya kanıt üretmez; hipotez durumu ve önceliği mutasyona uğramaz.

5. **Desteklenen Hipotez Doğrulanmış Bulgu Değildir (`SUPPORTED != CONFIRMED`):**
   - Bir hipotezin `SUPPORTED` durumuna gelmesi, bulgunun kesinleştiği anlamına gelmez. Üretilen bulgu `VALIDATING` durumunda kalır.
   - Bağımsız yeniden üretim ve insan onayı olmaksızın bulgunun `CONFIRMED` yapılması `FindingGateError` ile engellenir.

6. **AI Advisory, Deterministic Control Authoritative:**
   - AI danışmanı hiçbir koşulda kanıt üretemez, eleştirmen sonucunu değiştiremez, hipotez durumunu güncelleyemez veya deterministik öncelik puanını manipüle edemez.

7. **Sıfır Yeni Motor ve Sıfır Şema Değişikliği (Minimum Change Principle):**
   - Yeni bir karar motoru, ikinci bir scheduler, ikinci bir planner veya yeni bir veritabanı tablosu/kolonu eklenmemiştir.
   - Var olan `prioritization.py`, `decision.py`, `critic.py`, `hypothesis.py` ve `loop.py` mimarisi tam olarak doğrulanmış, 24 SQLite tablosu ve 7 güvenlik kapısı eksiksiz korunmuştur.

---

## Step 28 — Controlled Tool Contract & Execution Adapter Layer

**Bağlam:**
Step 27 kanıta dayalı araştırma adaptasyonunu (kanıt sinyali, önceliklendirme, preemption/resumption) tamamlayarak dondurmuştu. Step 28'in amacı, gelecekte gerçek araçların (Kali, Burp, Browser) bağlanacağı kontrollü, tipli ve deterministik Araç Sözleşmesi (`ToolContract`) ve Yürütme Adaptör (`ToolAdapter`) katmanını oluşturmaktır. Bu adım gerçek Kali/Burp komutlarının çalıştırıldığı adım değildir; gerçek çalıştırma Step 29 ve sonrasına aittir. Step 28'de amaç, araç çağrılarını katı tipli veri yapılarına bağlamak, girdi/çıktı sınırlarını zorunlu kılmak, keyfi komut/kabuk enjeksiyonunu engellemek ve güvenlik kapısı hatlarını korumaktır.

**Temel Mimarî İlkeler ve Sözleşmeler:**

1. **Tek ve Yetkili Araç Kayıt Defteri (Sole Authoritative ToolRegistry):**
   - Mevcut `ToolRegistry` / `ToolBinding` / yetenek eşleme (`ToolCapability`) sistemi yegane otoriter kayıt defteri olarak korunmuştur.
   - `contracts.py` içinde ikinci veya paralel bir araç kayıt defteri veya yetenek motoru oluşturulmamıştır. `contracts.py` yalnızca tipli veri yapıları (`ToolRequest`, `ToolResult`), sınırlandırmalar, tipli kimlikler (`ToolIdentity`) ve hata taksonomisini barındırır.

2. **Otoriter Yürütme Akışının Korunması (Preserved Authoritative Execution Flow):**
   - `ToolAdapter.submit_request()` yeni bir yürütme orkestrasyon motoru oluşturmaz ve yürütme akışını tersine çevirmez.
   - Yürütme akışı kesin olarak korunmuştur:
     $$\text{ToolRequest} \longrightarrow \text{Contract Validation} \longrightarrow \text{ExecutionBoundary} \longrightarrow \text{7 Security Gates} \longrightarrow \text{ExperimentRunner} \longrightarrow \text{ToolResult}$$
   - `ToolRequest`, `ExecutionBoundary` katmanına doğrudan geçirilen salt-tanımlayıcı (`ExecutionRequest`) nesnesine dönüştürülür. Adaptör üzerinden güvenlik kapılarını atlayan doğrudan yürütme (`direct execution`) kesinlikle imkansızdır (`ExecutionBoundaryRequiredError`).

3. **Kimlik ve Idempotency Semantiklerinin Ayrımı (Identity & Idempotency Separation):**
   - `request_id`, `experiment_id` ve `idempotency_key` semantik olarak birbirine karıştırılamaz ve birbirinin yerine geçemez:
     - `request_id`: Araç istek çağrısının deterministik korelasyon ve izlenebilirlik kimliğidir (`uuid5(session_id, experiment_id, tool_id, action_type)`).
     - `experiment_id`: Deneyin kanonik planlama kimliğidir (`uuid5(session_id, hypothesis_id, action_type, target_ref)`).
     - `idempotency_key`: Deneyin tekil icra anahtarıdır (`uuid5("idem", session_id, hypothesis_id, action_type, target_ref)`) ve `SessionMachine.checkpoints` tarafından korunur.

4. **Değişmez ve Tipli Araç İstek/Sonuç Sözleşmesi (Immutable ToolRequest & ToolResult):**
   - `ToolRequest` ve `ToolResult` dondurulmuş (`frozen=True`) veri sınıflarıdır.
   - Parametreler ve metaveriler değiştirilemez sözlük temsili (`types.MappingProxyType`) ile sarılır. Çalışma zamanında mutasyona uğratılamaz.
   - Keyfi komut alanları (`command: str`, `shell: bool`, `argv`, `exec`) yasaklanmıştır (`BANNED_PARAMETER_KEYS`); parametre anahtarları veya değerlerinde kabuk yorumlayıcısı veya komut öneki saptanırsa istek anında `MalformedRequestError` ile reddedilir.

5. **Sıkı Girdi ve Çıktı Sınırları (Bounded Input/Output Enforcement):**
   - Girdi parametre sayısı tavanı: En fazla 10 parametre (`MAX_PARAM_COUNT = 10`).
   - Parametre dize uzunluğu tavanı: En fazla 2048 karakter (`MAX_PARAM_VALUE_LEN = 2048`).
   - Yalnızca temel tipler kabul edilir: `(str, int, float, bool, None)`. Çağrılabilir nesneler, fonksiyonlar veya karmaşık yapılar reddedilir.
   - Çıktı tavanı: 1 MiB (`MAX_OUTPUT_BYTES = 1024 * 1024`). Aşıldığında `BoundedOutputExceededError` fırlatılır.
   - Hedef URL denetimi: Yalnızca `http://` veya `https://` şeması kabul edilir; `file://`, `ftp://`, `gopher://` ve CRLF/kontrol karakterleri içeren enjeksiyon girişimleri anında reddedilir.

6. **Tipik Hata Taksonomisi (Typed Error Taxonomy):**
   - Tüm sözleşme ihlalleri `ToolContractError` hiyerarşisi altındadır:
     - `UnsupportedToolError`: Tanımsız/kayıtsız araç.
     - `UnsupportedActionError`: İzin listesinde olmayan veya araç tarafından desteklenmeyen eylem.
     - `MalformedRequestError`: Eksik alan, geçersiz tip, bilinmeyen parametre veya sınır aşımı.
     - `InvalidContractError`: Sözleşme veya yetenek uyumsuzluğu.
     - `ExecutionBoundaryRequiredError`: `ExecutionBoundary` olmaksızın çalıştırma girişimi.
     - `ExecutionRejectedError`: Güvenlik kapısı tarafından reddedilen istek.
     - `BoundedOutputExceededError`: Bayt veya öğe sınırını aşan çıktı.

7. **Tüm 7 Yürütme Güvenlik Kapısının Otoritesi:**
   - 7 güvenlik kapısı eksiksiz çalışmaya devam eder: Idempotency, Emergency/Operational, Scope, Approval, Budget, Resource Governor, Execution Clearance & Boundary.
   - `FindingGate` bir yürütme kapısı değildir ve yürütme hattına dahil edilmemiştir.

8. **AST Güvenlik Denetimi ve Yasaklı Primitiflerin Sıfır Varlığı:**
   - `bugbounty_ai/tools/contracts.py` ve `bugbounty_ai/tools/adapter.py` dosyalarında `subprocess`, `socket`, `requests`, `urllib`, `pty`, `shutil`, `ctypes` modüllerinin kullanımı ve `eval`, `exec`, `compile`, `__import__` çağrıları AST düzeyinde doğrulanmış ve tamamen yasaklanmıştır.
   - `ToolAdapter` dışarıya hiçbir `execute`, `invoke`, `call`, `shell`, `spawn` metodu açmaz.

9. **Sıfır Şema Değişikliği (Zero Schema Change):**
   - SQLite veritabanındaki 24 tablo korunmuş; hiçbir yeni tablo veya kolon eklenmemiştir.

---

## Step 29 — Controlled Kali Executor Integration

**Bağlam:**
Step 28 ile tipli Araç Sözleşmesi (`ToolContract`) ve Yürütme Adaptör (`ToolAdapter`) katmanı oluşturulup dondurulmuştu. Step 29'un amacı, mevcut Phase 6 VMware Fusion / Kali Linux sanal makine (VM) altyapısını bu kontrollü adaptör katmanına bağlamaktır. Bu entegrasyon, Nova'nın kontrollü bir Kali VM üzerinde yalnızca önceden tanımlanmış, tipli, sınırlandırılmış ve deterministik güvenlik araştırma işlemlerini yürütebilmesini sağlar.

**Temel Mimarî İlkeler ve Sözleşmeler:**

1. **AI Advisory, Deterministic Control Authoritative (Sıfır AI Yürütme Yetkisi):**
   - AI hiçbir koşulda komut satırı veya kabuk komutu üretemez, seçemez, çalıştıramaz.
   - AI yürütülebilir dosya yolu (`executable path`) belirleyemez, subprocess veya `vmrun` çağıramaz, Kali'ye doğrudan bağlanamaz.
   - AI araç yeteneklerini değiştiremez, kapsam (`scope`), onay (`approval`), bütçe (`budget`) veya güvenlik kapılarını atlatamaz.
   - İnsan operatör nihai otoritedir; duraklatma (`pause`), durdurma (`stop`) ve acil durdurma (`emergency_stop`) mekanizmaları mutlak otoriterdir.

2. **Keyfi Kabuk ve Genel Yürütmenin Kesinlikle Yasaklanması (Zero Arbitrary Shell / Generic Execute):**
   - `KaliControlledAdapter` üzerinde `execute(command: str)`, `shell(str)`, `run(str)` veya genel `execute(argv)` gibi keyfi komut çalıştırabilen hiçbir API bulunamaz ve AST denetimiyle yasaklanmıştır.
   - Yalnızca F3 eylemleriyle birebir eşleşen yetenek odaklı tipli metodlar açılmıştır:
     - `execute_observe_response(request)`
     - `execute_parameter_probe(request)`
     - `execute_resource_comparison(request)`
     - `execute_role_comparison(request)`
     - `execute_request(request)` (yalnızca bu 4 yeteneğe yönlendiren deterministik dağıtıcı)
     - `observe_identity(session_id, experiment_id)` (/usr/bin/whoami ortam kimlik doğrulaması)
     - `verify_guest_identity(...)` (konuk kullanıcı adı uyuşmazlığında fail-closed durdurma)

3. **Statik İzin Listesi ve Güvenli Argüman İnşası (Static Program Allowlist & Safe Argv):**
   - Yalnızca statik izin listesindeki (`ALLOWLIST`) programlar çalıştırılabilir (`/bin/true`, `/usr/bin/whoami`, `/opt/nova-lab/noop-*`).
   - Hiçbir kabuk yorumlayıcısı (`/bin/sh`, `/bin/bash`, `zsh`) veya keyfi ağ aracı (`nc`, `curl`, `nmap`) çağrılamaz.
   - `shell=False` zorunludur. Argümanlar yalnızca alfanümerik ve güvenli karakter desenlerine (`_SAFE_VALUE`) uyan yuvalar (`_Slot`) üzerinden doldurulabilir; enjeksiyon girişimleri fail-closed reddedilir.

4. **Kimlik Bilgisi ve Gizlilik İzolasyonu (Credential Redaction & Ephemeral Boundary):**
   - Konuk sanal makine kimlik bilgileri (kullanıcı adı/şifre) yalnızca işletim sistemi anahtarlığı (`MacOSKeychainCredentialProvider`) ve geçici `VmrunCredentialBoundary` içinde saklanır.
   - Parolalar asla `ToolRequest`, `ToolResult`, AI bağlamı (`ResearchContextBuilder`), SQLite veritabanı veya denetim günlüklerine (`AuditLog`) dahil edilmez; `***REDACTED***` ile maskelenir.
   - `reveal_argv()` çağrısı yalnızca subprocess çalıştırılacağı an doğrudan argüman dizisine enjekte edilir ve hafızadan temizlenir.

5. **Varsayılan Olarak Kapalı Özellik Bayrağı (Default-OFF Feature Flag):**
   - Gerçek Kali yürütmesi varsayılan olarak kesinlikle KAPALIDIR (`KALI_EXECUTION_ENABLED=False`).
   - AI bu bayrağı açamaz veya değiştiremez. Yalnızca insan operatör bilinçli konfigürasyonla etkinleştirebilir.
   - Bayrak kapalıyken veya yapılandırma eksikken tüm yürütme çağrıları fail-closed olarak `KaliExecutorNotEnabledError` fırlatır.

6. **Mevcut 7 Güvenlik Kapısının Eksiksiz Korunması:**
   - Yürütme zinciri aynen korunmuştur:
     $$\text{ToolRequest} \longrightarrow \text{ExecutionBoundary} \longrightarrow \text{7 Security Gates} \longrightarrow \text{ExperimentRunner} \longrightarrow \text{KaliControlledExecutor}$$
   - 7 güvenlik kapısı (Idempotency, Emergency/Operational, Scope, Approval, Budget, Resource Governor, Execution Clearance) sırası ve semantiği değiştirilmeden uygulanır.
   - `FindingGate` yürütme kapısı değildir; yalnızca yürütme sonrasında bulgu kalitesi ve yükseltme denetimi olarak görev yapar.

7. **Yalnızca Yerel Laboratuvar Kapsamı (LAB Only Scope):**
   - Kali yürütmesi kesinlikle dış ödül programı veya internet hedeflerine yönlendirilemez; yalnızca yerel laboratuvar sanal makine adresi (`GUEST_IP`) ile sınırlandırılmıştır.

8. **Sıfır Şema ve Veritabanı Değişikliği (Zero Schema Change):**
   - SQLite veritabanındaki 24 tablo korunmuş; hiçbir yeni tablo, kolon, indeks veya yabancı anahtar eklenmemiştir.

---

## Step 30 — Controlled Burp Integration

**Bağlam:**
Step 28 ve 29 ile tipli Araç Sözleşmesi (`ToolContract`), Yürütme Adaptör (`ToolAdapter`) ve kontrollü Kali VM yürütücü katmanları oluşturulup dondurulmuştu. Step 30'un amacı, Nova'nın kontrollü araştırma mimarisine güvenli, tipli, sınırlandırılmış ve deterministik Burp Suite yürütme arka ucunu (`BurpControlledExecutor`) bağlamaktır. Bu entegrasyon, Nova'nın yerel laboratuvar hedefleri üzerinde yalnızca önceden tanımlanmış 4 F3 araştırma yeteneğini Burp Suite aracılığıyla kontrollü biçimde yürütebilmesini sağlar.

**Temel Mimarî İlkeler ve Sözleşmeler:**

1. **AI Advisory, Deterministic Control Authoritative (Sıfır AI Yürütme Yetkisi):**
   - AI hiçbir koşulda Burp çalıştıramaz, Burp REST API'sine doğrudan erişemez, keyfi HTTP isteği oluşturamaz veya gönderemez.
   - AI ham HTTP dizesi (`POST /... HTTP/1.1`), keyfi URL, enjeksiyon payload'ı veya komut satırı argümanı üretemez.
   - AI araç yeteneklerini değiştiremez; kapsam (`scope`), onay (`approval`), bütçe (`budget`) veya güvenlik kapılarını atlatamaz.
   - İnsan operatör nihai otoritedir; duraklatma (`pause`), durdurma (`stop`) ve acil durdurma (`emergency_stop`) mandalları mutlak otoriterdir ve anında yürütmeyi keser.

2. **Keyfi Kabuk, Ham HTTP ve Genel Yürütmenin Kesinlikle Yasaklanması (Zero Arbitrary Shell / Zero Raw HTTP):**
   - `BurpControlledAdapter` ve `BurpControlledExecutor` üzerinde `execute(cmd)`, `run(cmd)`, `send_raw`, `send_http`, `eval`, `exec` veya genel `execute(argv)` gibi keyfi komut/istek API'leri kesinlikle bulunamaz ve AST denetimiyle yasaklanmıştır.
   - Yalnızca F3 eylemleriyle birebir eşleşen yetenek odaklı 4 tipli metod açılmıştır:
     - `execute_observe_response(request)`
     - `execute_parameter_probe(request)`
     - `execute_resource_comparison(request)`
     - `execute_role_comparison(request)`
     - `execute_request(request)` (yalnızca bu 4 yeteneğe yönlendiren deterministik dağıtıcı)
     - `check_readiness()` (durum ve sürüm denetimi)

3. **Yalnızca Yerel Ağ Sınırı (Localhost Boundary Enforcement):**
   - Burp bağlantı belirtimi (`BurpConnectionSpec`), ana bilgisayarın (`host`) yalnızca `127.0.0.1` veya `localhost` olmasını zorunlu kılar.
   - Dış IP adresleri, alan adları veya genel ağ adresleri fail-closed olarak anında `BurpConnectionSpecError` ile reddedilir.
   - Port değeri 1..65535 aralığında geçerli bir tam sayı olmak zorundadır.

4. **Yalnızca Yerel Laboratuvar Hedef Kapsamı (LAB Only Scope):**
   - Burp yürütmesi kesinlikle dış ödül programı veya genel internet hedeflerine yönlendirilemez.
   - Hedef kapsamı `ScopeGuard` tarafından yetkilendirilen yerel laboratuvar hedefleriyle (ör. `127.0.0.1`, yerel Juice Shop) sınırlandırılmıştır; kapsam dışı hedefler fail-closed olarak kapıda engellenir ve Burp'e tek bir istek dahi gönderilmez.

5. **Varsayılan Olarak Kapalı Özellik Bayrağı (Default-OFF Feature Flag):**
   - Gerçek Burp yürütmesi varsayılan olarak kesinlikle KAPALIDIR (`enabled=False` in `BurpExecutionConfig`).
   - AI bu bayrağı açamaz veya değiştiremez. Yalnızca insan operatör açık ve tipli konfigürasyonla etkinleştirebilir.
   - Bayrak kapalıyken tüm yürütme çağrıları fail-closed olarak `BurpExecutorNotEnabledError` fırlatır ve sıfır ağ G/Ç gerçekleşir.

6. **Kimlik Bilgisi ve Gizlilik İzolasyonu (Credential Redaction & Secret Isolation):**
   - Burp API anahtarları veya oturum belirteçleri asla `ToolRequest`, `ToolResult`, AI bağlamı (`ResearchContextBuilder`), SQLite veritabanı veya denetim günlüklerine dahil edilmez.
   - `Set-Cookie`, `Cookie`, `Authorization`, `Proxy-Authorization`, `X-API-Key` gibi hassas başlıklar otomatik olarak `***REDACTED***` ile maskelenir.
   - Yapılandırma nesnesi yalnızca ortam değişkeni adını (`api_key_env_var`) taşır; ham anahtar bellekte serbestçe dolaşamaz.

7. **Sıkı Girdi ve Çıktı Sınırları (Bounded Response & Parameter Protection):**
   - Çıktı tavanı: 1 MiB (`MAX_OUTPUT_BYTES = 1048576`). Boyut aşıldığında yanıt güvenli şekilde kesilir (`truncated=True`) veya reddedilir.
   - Zaman aşımı sınırı: Varsayılan 5.0 saniye ile kesin sınırlandırılmıştır.
   - İzin verilen parametreler eylem bazında katı beyaz listeye (`ACTION_ALLOWED_PARAMETERS`) tabidir; yasaklı anahtarlar (`BANNED_PARAMETER_KEYS`) anında reddedilir.

8. **Mevcut 7 Güvenlik Kapısının Eksiksiz Korunması:**
   - Yürütme zinciri aynen korunmuştur:
     $$\text{ToolRequest} \longrightarrow \text{ExecutionBoundary} \longrightarrow \text{7 Security Gates} \longrightarrow \text{ExperimentRunner} \longrightarrow \text{BurpControlledExecutor}$$
   - 7 güvenlik kapısı (Idempotency, Emergency/Operational, Scope, Approval, Budget, Resource Governor, Execution Clearance) sırası ve semantiği değiştirilmeden Burp yürütmesinden önce çalıştırılır.
   - `FindingGate` bir yürütme kapısı değildir; yalnızca yürütme sonrasında bulgu kalitesi ve yükseltme denetimi olarak görev yapar.

9. **Dürüst Ortam Durumu Raporlama İlkesi (Honest Smoke Test Policy):**
   - Manuel duman testi koşumunda yerel Burp Suite örneği çalışmıyorsa veya erişilemiyorsa, sahte başarı üretilmez; durum dürüstçe `readiness: BURP_NOT_READY` ve `result: NOT RUN (environment not ready)` olarak raporlanır (çıkış kodu 3).

10. **Sıfır Şema ve Veritabanı Değişikliği (Zero Schema Change):**
    - SQLite veritabanındaki 24 tablo korunmuş; hiçbir yeni tablo, kolon, indeks veya yabancı anahtar eklenmemiştir.

---

## Step 31 — Controlled Browser Integration

**Bağlam:**
Step 28, 29 ve 30 ile tipli Araç Sözleşmesi (`ToolContract`), Yürütme Adaptör (`ToolAdapter`), kontrollü Kali VM yürütücü ve kontrollü Burp Suite yürütücü katmanları oluşturulup dondurulmuştu. Step 31'in amacı, Nova'nın kontrollü araştırma mimarisine güvenli, tipli, sınırlandırılmış ve deterministik Browser (tarayıcı) yürütme arka ucunu (`BrowserControlledExecutor`) ve adaptörünü (`BrowserControlledAdapter`) bağlamaktır. Tarayıcı dış dünyaya ve DOM/JavaScript ortamına temas edebilen kritik bir yürütme yüzeyi olduğu için, bu adımda **katı güvenlik sınırları (security boundaries)**, **sıfır keyfi JS çalıştırma** ve **tam izolasyon** garantileri tesis edilmiştir.

**Temel Mimarî İlkeler ve Sözleşmeler:**

1. **AI Advisory, Deterministic Control Authoritative (Sıfır AI Yürütme Yetkisi):**
   - AI hiçbir koşulda tarayıcı çalıştıramaz, tarayıcı adaptör veya yürütücüsünü doğrudan import edemez, tarayıcı özellik bayrağını (`enabled`) değiştiremez.
   - AI keyfi URL, gezinti hedefi, enjeksiyon payload'ı veya JavaScript betiği üretemez ve yürütemez.
   - AI araç yeteneklerini değiştiremez; kapsam (`scope`), onay (`approval`), bütçe (`budget`) veya güvenlik kapılarını atlatamaz.
   - İnsan operatör nihai otoritedir; duraklatma (`pause`), durdurma (`stop`) ve acil durdurma (`emergency_stop`) mandalları mutlak otoriterdir ve anında tarayıcı yürütmesini keser.

2. **Keyfi JavaScript, Kabuk ve Genel Tarayıcı Komutlarının Kesinlikle Yasaklanması (Zero Arbitrary JavaScript / Zero Generic Execute):**
   - `BrowserControlledAdapter` ve `BrowserControlledExecutor` üzerinde `evaluate()`, `execute_script()`, `execute_async_script()`, ham CDP, `send_cmd`, `subprocess`, `shell` veya genel `execute(cmd)` gibi keyfi yürütme API'leri kesinlikle bulunamaz ve AST denetimiyle yasaklanmıştır.
   - Yalnızca izinli tipli yetenek metodları açılmıştır:
     - `execute_observe_response(request)` (salt-okunur DOM/yanıt inceleme)
     - `execute_navigation(request)` (kontrollü sayfa gezintisi)
     - `execute_form_interaction(request)` (tipli form alanlarına değer girişi)
     - `execute_click_interaction(request)` (tipli seçici tıklama)
     - `execute_screenshot_capture(request)` (hata ayıklama ekran görüntüsü alma)
     - `execute_parameter_probe(request)` (tipli parametre yoklama)
     - `execute_resource_comparison(request)` (tipli kaynak erişim karşılaştırma)
     - `execute_role_comparison(request)` (tipli rol erişim karşılaştırma)
     - `execute_request(request)` (yalnızca bu tipli yeteneklere yönlendiren deterministik dağıtıcı)
     - `check_readiness()` (yerel tarayıcı köprüsü hazırlık ve sürüm denetimi)

3. **Katı URL Doğrulama ve Şema Sınırı (Strict URL Scheme & Validation):**
   - `validate_browser_url()` fonksiyonu hedef URL'lerin yalnızca `http://` veya `https://` şeması kullanmasını zorunlu kılar.
   - `file://`, `ftp://`, `javascript:`, `data:`, `chrome:`, `devtools:`, `about:`, `ws:`, `wss:` ve gömülü kimlik bilgisi içeren URL'ler (`http://user:pass@host/`) fail-closed olarak anında `BrowserSecurityError` / `MalformedRequestError` ile reddedilir.
   - Kontrol karakterleri ve boşluk içeren URL'ler reddedilir.

4. **Yalnızca Yerel Ağ Sınırı (Localhost Boundary Enforcement):**
   - Tarayıcı kontrol köprüsü bağlantı belirtimi (`BrowserConnectionSpec`), ana bilgisayarın (`host`) yalnızca `127.0.0.1` veya `localhost` olmasını zorunlu kılar.
   - Dış IP adresleri veya harici kontrol sunucuları fail-closed olarak `BrowserConnectionSpecError` ile engellenir.

5. **Yalnızca Yetkili Laboratuvar Hedef Kapsamı (LAB Only Scope):**
   - Tarayıcı yürütmesi kesinlikle dış ödül programı veya izinsiz internet hedeflerine yönlendirilemez.
   - Hedef kapsamı `ScopeGuard` tarafından 3. kapıda denetlenir; kapsam dışı hedefler fail-closed olarak engellenir ve tarayıcıya sıfır çağrı gider.
   - Gezinti sırasında yetkisiz harici etki alanlarına yönlendirmeler (`redirects`) tespit edilip engellenir.

6. **Varsayılan Olarak Kapalı Özellik Bayrağı (Default-OFF Feature Flag):**
   - Gerçek tarayıcı yürütmesi varsayılan olarak kesinlikle KAPALIDIR (`enabled=False` in `BrowserExecutionConfig`).
   - AI bu bayrağı açamaz veya değiştiremez. Yalnızca insan operatör açık konfigürasyonla etkinleştirebilir.
   - Bayrak kapalıyken tüm yürütme çağrıları fail-closed olarak `BrowserExecutorNotEnabledError` fırlatır ve sıfır tarayıcı G/Ç gerçekleşir.

7. **Kimlik Bilgisi ve Çerez İzolasyonu (Cookie & Credential Isolation):**
   - Hassas çerezler (`Set-Cookie`, `Cookie`) ve yetkilendirme başlıkları (`Authorization`, `Proxy-Authorization`) otomatik olarak `***REDACTED***` ile maskelenir.
   - Çerezler veya kimlik bilgileri asla `ToolRequest`, `ToolResult`, AI bağlamı (`ResearchContextBuilder`), SQLite veritabanı veya denetim günlüklerine sızdırılmaz.

8. **Sıkı Girdi ve Çıktı Sınırları (Bounded DOM Snippet, Output & Timeouts):**
   - Yanıt gövdesi ve DOM metin alıntısı en fazla 2048 karakterle sınırlandırılmıştır (`text_snippet <= 2048 chars`).
   - Ekran görüntüsü ham baytları yerine sınırlandırılmış UUID tabanlı artefakt kimliği (`screenshot_artifact_id`) kullanılır.
   - Yanıt boyutu tavanı: 1 MiB (`MAX_OUTPUT_BYTES = 1048576`).
   - Zaman aşımı sınırları: Gezinti ve sayfa yükleme için azami 10.0 saniye.

9. **Mevcut 7 Yürütme Güvenlik Kapısının Eksiksiz Korunması:**
   - Yürütme zinciri aynen korunmuştur:
     $$\text{ToolRequest} \longrightarrow \text{ExecutionBoundary} \longrightarrow \text{7 Security Gates} \longrightarrow \text{ExperimentRunner} \longrightarrow \text{BrowserControlledExecutor}$$
   - 7 güvenlik kapısı (Idempotency, Emergency/Operational, Scope, Approval, Budget, Resource Governor, Execution Clearance) sırası ve semantiği değiştirilmeden tarayıcı yürütmesinden önce çalıştırılır.
   - `FindingGate` bir yürütme kapısı değildir; yalnızca yürütme sonrasında bulgu kalitesi ve yükseltme denetimi olarak görev yapar.

10. **Dürüst Ortam Durumu Raporlama İlkesi (Honest Smoke Test Policy):**
    - Manuel duman testi koşumunda yerel tarayıcı köprüsü çalışmıyorsa veya erişilemiyorsa, sahte başarı üretilmez; durum dürüstçe `readiness: BROWSER_NOT_READY` ve `result: NOT RUN (environment not ready)` olarak raporlanır (çıkış kodu 3).

11. **Sıfır Şema ve Veritabanı Değişikliği (Zero Schema Change):**
    - SQLite veritabanındaki 24 tablo korunmuş; hiçbir yeni tablo, kolon, indeks veya yabancı anahtar eklenmemiştir.

---

## Step 31R — Controlled Browser Scope Remediation

**Bağlam:**
Step 31 güvenlik denetimi sonucunda tespit edilen kapsam kaçış (scope escape) vektörleri (HTTP 301/302 yönlendirmeleri, istemci tarafı JavaScript/meta refresh yönlendirmeleri, tıklama ile harici bağlantıya gitme, yetkisiz hedefe form gönderme ve parametre `url` ile `target_ref` uyumsuzluğu) giderilmiştir. Step 31R ile tarayıcının gerçek gezinti hedefinin 3. Güvenlik Kapısı'nda (`Gate 3: ScopeGuard`) yetkilendirilen sınırların dışına çıkması deterministik olarak imkansız kılınmıştır.

**Alınan Mimarî Kararlar ve İyileştirmeler:**

1. **Hedef Tutarlılığı Zorunluluğu (Target Consistency Invariant):**
   - `ToolRequest.__post_init__`, `BrowserControlledAdapter._run_capability()` ve `BrowserControlledExecutor.execute()` katmanlarında, eğer parametreler `url` içeriyorsa, bu değerin otoriter `target_ref` ile birebir eşleşmesi zorunlu kılınmıştır.
   - Farklılık durumunda istek `MalformedRequestError` veya `BrowserTargetMismatchError` ile anında fail-closed olarak reddedilir; ikinci bir bağımsız yetkilendirme hedefi oluşturulamaz.

2. **Ön Uçuş ve Uçuş Sırası Kapsam Denetimi (Pre-flight & In-flight Scope Enforcement):**
   - `BrowserControlledExecutor.check_destination_scope(url, action_type)` metodu, tek otoriter kapsam motoru olan `ScopeGuard.check()` ile entegre edilmiştir.
   - Bir politika tanımlı olmadığında, `localhost` ve `127.0.0.1` dışındaki tüm hedefler koşulsuz fail-closed reddedilir.
   - Politika tanımlı olduğunda `ScopeGuard` kararı (`ALLOWED`, `DENIED`, `REQUIRE_HUMAN`) bağlayıcıdır; `ALLOWED` dışındaki her durum ilgili tipli hatayı fırlatır.
   - **Ön Uçuş (Pre-flight):** Yürütme başlamadan önce ilk `target_ref`, form `action_url` ve tıklama `destination_url`/`href` denetlenir; kapsam dışıysa tarayıcı köprüsüne sıfır çağrı gider.
   - **Uçuş Sırası / Sonrası (In-flight / Post-execution):** Tarayıcı yanıtındaki `redirect_url` (HTTP 301/302/307/308) ve `final_url` (istemci tarafı `window.location`, meta refresh) kapsam denetiminden geçirilir; yetkisiz yönlendirmeler engellenir.

3. **Tipli Hata Taksonomisi (Typed Error Taxonomy):**
   - `BrowserSecurityError` taban sınıfı altında:
     - `BrowserTargetMismatchError`: `url` parametresi ile `target_ref` uyuşmazlığı.
     - `BrowserScopeRedirectBlockedError`: Kapsam dışı HTTP veya istemci tarafı/meta yönlendirme engellemesi.
     - `BrowserScopeNavigationBlockedError`: Kapsam dışı doğrudan gezinti engellemesi.
     - `BrowserScopeFormBlockedError`: Kapsam dışı form gönderimi engellemesi.
     - `BrowserScopeClickBlockedError`: Kapsam dışı tıklama gezintisi engellemesi.

4. **Kanıt ve Gözlem Semantiği (Evidence & Finding Semantics):**
   - Engellenen bir yönlendirme, tıklama veya form gönderimi bir güvenlik açığı bulgusu değil, bir güvenlik denetimi/yürütme engelleme olayıdır (`gate_failed="executor"`, `RunOutcome.BLOCKED`, `ExperimentStatus.FAILED`).
   - Bu engelleme sonucunda kesinlikle sahte bulgu (`findings`) veya gözlem (`observations`) üretilmez.

5. **Korunan Değişmezler (Preserved Invariants):**
   - 7 güvenlik kapısı ve kapı sıralaması aynen korunmuştur.
   - `FindingGate` yürütme dışı kalmaya devam eder.
   - `ScopeGuard` tek otoriter kapsam motorudur.
   - Özellik bayrağı varsayılan olarak KAPALIDIR (`enabled=False`).
   - Çerez ve kimlik bilgisi izolasyonu / redaksiyonu eksiksiz korunmuştur.
   - Veritabanında tam 24 tablo korunmuş; sıfır şema değişikliği yapılmıştır.

---

## Step 31R Final Remediation — True Pre-Request Browser Scope Enforcement

**Bağlam:**
Nihai Step 31R güvenlik denetiminde tespit edilen "post-execution detection vs. true pre-request network prevention" ayrımı mimarî olarak çözülmüştür. Önceki implementasyonda tarayıcının gerçekleştirdiği istemci taraflı yönlendirmeler (`window.location`), HTML `<meta http-equiv="refresh">`, DOM kaynaklı tıklamalar/formlar ve özellikle alt kaynak yüklemeleri (`img`, `script`, `iframe`, `fetch/xhr`, `WebSocket`, `css`), ağ paketi (wire) oluştuktan sonra `resp.final_url` üzerinden tespit edilmekteydi. Bu durum bir "önleme" değil, sonradan "tespit" niteliğindeydi ve alt kaynak sızıntılarını tamamen kaçırabilmekteydi.

Step 31R Final Remediation ile **TRUE PRE-REQUEST NETWORK SCOPE ENFORCEMENT** mekanizması kurulmuştur:
Herhangi bir tarayıcı hedefi, yönlendirmesi veya alt kaynağı ağ kablosuna (wire) çıkmadan ÖNCE `ScopeGuard` tarafından yakalanır, değerlendirilir ve yetkisiz ise paket iletilmeden derhal abort edilir (`unauthorized_request_count == 0` on the network wire).

**Alınan Mimarî Kararlar ve İyileştirmeler:**

1. **Ağ Öncesi Dinamik Müdahale Sınırı (`BrowserRequestInterceptor`):**
   - Tek otoriter kapsam motoru olan `ScopeGuard` etrafında deterministik bir `BrowserRequestInterceptor` sınıfı oluşturulmuştur.
   - Hem `MockBrowserTransport` hem de `RealBrowserTransport` (ve CDP `Fetch.requestPaused` / Playwright `page.route` köprüsü) bu dinleyiciye bağlanmıştır.
   - Herhangi bir HTTP/HTTPS veya alt kaynak isteği gönderilmeden önce `interceptor.intercept_request()` çağrılır. İstek kapsam dışı ise sayaç artırılır (`interceptor.unauthorized_request_count += 1`), engelleme kaydı tutulur ve tipli hata fırlatılarak iletim durdurulur; ağ üzerinde sıfır bayt sızıntı gerçekleşir.

2. **Tipli Alt Kaynak Engelleme Hatası (`BrowserScopeSubresourceBlockedError`):**
   - `BrowserSecurityError` hiyerarşisine `BrowserScopeSubresourceBlockedError` eklenmiştir.
   - Sayfa içerisindeki `<img>`, `<script>`, `<iframe>`, `fetch/xhr`, CSS font/asset ve `WebSocket` istekleri harici veya yetkisiz bir hedefe yöneldiğinde bu tipli hata ile önceden engellenir.

3. **Deterministik RFC 3986 URL Normalizasyonu (`normalize_and_validate_browser_url`):**
   - Şema doğrulaması: Sadece `http` ve `https` kabul edilir.
   - `ws` ve `wss` gibi WebSocket şemaları koşulsuz fail-closed reddedilir (`BrowserScopeSubresourceBlockedError`).
   - `file`, `ftp`, `javascript`, `data`, `chrome` vb. yasaklı şemalar reddedilir (`BrowserSecurityError`).
   - Gömülü kimlik bilgileri (`user:pass@host` ve userinfo) kesinlikle reddedilir.
   - Hostname küçük harfe çevrilir, sonlandırıcı noktalar (`.`) budanır.
   - Standart port normalizasyonu: `:80` (http) ve `:443` (https) portları netloc'tan temizlenir.
   - Boş yollar `/` olarak kanonikleştirilir.

4. **DOM Kaynaklı ve Parametresiz İsteklerin Ağ Öncesi Engellenmesi:**
   - Sayfa içi JavaScript veya DOM tetiklemesiyle oluşan tıklama ve form gönderimleri (çağrıcı tarafından önceden `destination_url` veya `action_url` parametresi olarak bilinmeyen durumlar), ağ katmanına çıkmadan önce interceptor tarafından yakalanır.
   - Testlerde `len(transport.unauthorized_network_requests) == 0` ve `interceptor.unauthorized_request_count > 0` doğrulanmıştır.

5. **Değişmezlerin ve 7 Güvenlik Kapısının Korunması:**
   - 7 güvenlik kapısı ve sıralaması aynen korunmuştur.
   - `FindingGate` yürütme sonrası kalmaya devam eder.
   - `ScopeGuard` tek otoriter kapsam politikası motorudur. İkinci/paralel kapsam motoru oluşturulmamıştır.
   - SQLite veritabanındaki 24 tablo korunmuş; 0 şema değişikliği yapılmıştır.
   - Özellik bayrağı varsayılan olarak KAPALIDIR (`enabled=False`).
   - Çerez ve kimlik bilgisi izolasyonu eksiksizdir.

---

## Step 31R — Gerçek Browser Network Boundary Kanıtı & ControlledBrowserBridge Entegrasyonu

**Bağlam:**
Önceki raporda belirtilen pre-request ağ engellemesi iddialarının gerçek bir tarayıcı (Chrome/Chromium) ve bağımsız HTTP sunucuları üzerinde doğrulanması talep edilmiştir. Kaynak incelemesinde `127.0.0.1:9222` üzerinde çalışan bir daemon kodunun repository'de önceden mevcut olmadığı (**MISSING**) ve Python `RealBrowserTransport._request` içinde yapılan URL kontrolünün tek başına "browser network interception" sayılamayacağı doğrulanmıştır; çünkü gerçek bir tarayıcı motoru sayfadaki harici `<script>`, `<img>`, `<iframe>`, `fetch`, CSS veya WebSockets isteklerini Python transport'u atlayarak doğrudan ağ kartından (wire) dışarı çıkarabilirdi.

**Yapılan Mimarî İyileştirmeler:**

1. **`ControlledBrowserBridge` (`bugbounty_ai/tools/browser_bridge.py`):**
   - Tamamen Python standart kütüphanesi (`socket`, `struct`, `base64`, `json`, `http.server`) ile çalışan deterministik bir bridge daemon geliştirilmiştir.
   - Chrome DevTools Protocol (CDP) için RFC 6455 uyumlu `SimpleCDPClient` implementasyonu sağlanmıştır (ayrık lock mimarisiyle deadlock korumalı).
   - Chrome headless instance'ını yerel ortamda yönetir veya mevcut CDP portuna bağlanır.
   - **Gerçek Ağ Müdahalesi (Wire Interception):**
     - `Page.enable` etkinleştirilir.
     - `Page.addScriptToEvaluateOnNewDocument` ile `window.WebSocket = undefined;` enjekte edilerek WebSocket bypass vektörü deterministik olarak kapatılır.
     - `Fetch.enable` domain'i `urlPattern: "*"` ve `requestStage: "Request"` ile aktif edilir.
     - Tarayıcının ürettiği her ağ isteği `Fetch.requestPaused` event'i ile durdurulur.
     - `BrowserRequestInterceptor.intercept_request(url, ...)` üzerinden `ScopeGuard` kararı sorgulanır:
       - Yetkili ise: `Fetch.continueRequest(requestId=...)` ile isteğin ağa çıkmasına izin verilir.
       - Yetkisiz, hatalı veya belirsiz ise: `Fetch.failRequest(requestId=..., errorReason="AccessDenied")` ile istek wire'a çıkmadan durdurulur (**Fail-Closed**).

2. **Gerçek Uçtan Uca Doğrulama Testi (`bugbounty_ai/tests/test_real_browser_network_boundary.py`):**
   - Bağımsız iki localhost HTTP sunucusu (`AuthorizedServer` vs `UnauthorizedServer`) ayağa kaldırılarak server-side sayaçlarla tüm 11 vektör gerçek Google Chrome (v153) üzerinde test edilmiştir:
     1. HTTP 302 redirect
     2. JS redirect (`window.location`)
     3. Meta refresh (`<meta http-equiv="refresh">`)
     4. DOM click navigation (`<a href="...">`)
     5. Form submit (`<form action="...">`)
     6. Alt kaynak sızıntıları:
        a. `img src`
        b. `script src`
        c. `iframe src`
        d. CSS `@import` / `<link rel="stylesheet">`
        e. `fetch` / `XHR`
        f. `WebSocket`
   - Server-side sayaçlarla ispatlanmıştır:
     - `unauthorized_server_hits == 0` (Yetkisiz sunucu kablosuna tek bir paket veya istek DÜŞMEMİŞTİR).
     - `authorized_server_hits >= 1` (Yetkili istekler başarıyla tamamlanmıştır).

3. **Kırılmayan Değişmezler:**
   - 413 regresyon testinin tamamı (Steps 22–31) eksiksiz geçmiştir.
   - Veritabanı şemasında 24 tablo korunmuş; 0 değişiklik yapılmıştır.

---

## Step 31R — Son Sınır Doğrulaması (Target Spawns, WebSocket & Fail-Closed Disconnect)

**Bağlam:**
Kullanıcı denetimi doğrultusunda, "her browser isteği korunuyor" iddiasının sınırları ve köşe durumları test edilmiş ve netleştirilmiştir:
1. `Fetch.enable` kapsamı, yeni sekmeler (`window.open`, `target="_blank"`), Web Worker (`new Worker`, `new SharedWorker`) ve ayrık iframe hedefleri.
2. `window.WebSocket = undefined` korumasının ana sayfa dışındaki (iframe, worker) bağlamlardaki durumu ve doğru adlandırılması.
3. Yürütme sırasında bridge veya CDP bağlantısı koptuğunda sistemin fail-closed davranışı ve bekleyen isteklerin akıbeti.

**Alınan Mimarî Kararlar ve İyileştirmeler:**

1. **CDP Hedef Yaşam Döngüsü ve İkili Savunma (Dual Defense for Auxiliary Targets):**
   - `Fetch.enable` Chromium mimarisinde sayfa CDP oturumuna (`_page_cdp`) bağlıdır. Sayfa içindeki tüm alt kaynaklar ve `<iframe>` ağ istekleri aynı `Fetch.requestPaused` hattından geçer.
   - Yeni sekmeler (`window.open`, `target="_blank"`) ve arka plan iş parçacıkları (`Worker`, `SharedWorker`) tekil deterministik oturum sınırını bozabileceğinden iki katmanlı fail-closed korumaya alınmıştır:
     - **İstemci Tarafı API Nötralizasyonu:** `Page.addScriptToEvaluateOnNewDocument` ile `window.Worker = undefined; window.SharedWorker = undefined; window.open = function() { return null; };` enjekte edilmiş ve tıklamalarda `target="_blank"` dinamik olarak `_self`'e yönlendirilmiştir.
     - **Tarayıcı Düzeyi CDP Hedef Yönetimi:** Tarayıcı genelinde `Target.setDiscoverTargets(discover=True)` ve `Target.targetCreated` olayı dinlenerek, ana sayfa dışındaki her yeni hedef (`page`, `worker`, `shared_worker`) derhal `Target.closeTarget(targetId=...)` ile kapatılmaktadır.
   - Gerçek Chrome testinde pop-up veya worker üzerinden yetkisiz hedefe 0 istek çıktığı kanıtlanmıştır (`unauth_hits == 0`).

2. **WebSocket Savunmasının Doğru Adlandırılması ve Kapsamı:**
   - **Doğru Adlandırma:** WebSocket koruması bir "ScopeGuard ağ paketi denetimi" DEĞİLDİR. Çünkü Chromium CDP mimarisinde ham WebSocket bağlantıları (`ws://`, `wss://`) `Fetch.requestPaused` tarafından yakalanmaz.
   - Bu savunma **"Page.addScriptToEvaluateOnNewDocument aracılığıyla DOM/JS bağlamında istemci taraflı WebSocket API nötralizasyonu"**dur.
   - `Page.addScriptToEvaluateOnNewDocument` tarayıcı tarafından ana çerçeveye ve yüklenen tüm alt `<iframe>` çerçevelerine ilk betik çalışmadan önce enjekte edildiğinden, alt `<iframe>` bağlamında da `window.WebSocket === undefined` olmakta ve `TypeError: window.WebSocket is not a constructor` fırlatarak yetkisiz ağa tek bir SYN/el sıkışma paketi dahi gitmesini engellemektedir (`unauth_hits == 0`).

3. **Bağlantı Kopması ve Hata Durumunda Fail-Closed Davranış:**
   - Yürütme sırasında CDP soketi veya bridge bağlantısı çöker ya da kapanırsa:
     - Chromium CDP mimarisinde `Fetch.enable` ile durdurulmuş (`paused`) bekleyen istekler, CDP bağlantısı koptuğunda Chromium tarafından devam ettirilmez; tarayıcı soketleri fail-closed olarak sonlandırır.
     - `SimpleCDPClient` soket kapanmasını anında tespit ederek bekleyen komutları `ConnectionError` ile çözer.
     - `ControlledBrowserBridge` HTTP 500 (`Bridge execution error`) döner.
     - `RealBrowserTransport` bunu yakalayarak `BrowserExecutionError` fırlatır.
     - `ExperimentRunner` deneyi `ExperimentStatus.FAILED` ve `gate_failed="executor"` olarak kaydeder; sıfır gözlem ve sıfır bulgu üretilir.
   - Gerçek Chrome testiyle doğrulanmıştır: Bekleyen yetkisiz istekler asla hedefe ulaşmaz (`unauth_hits == 0`).

4. **Henüz Desteklenmeyen / Kapsam Dışı Bırakılan Tarayıcı Bağlamları:**
   - **Çok Sekmeli (Multi-Tab) Gezinti:** Nova kasıtlı olarak tekil sekme yürütmesine odaklanmıştır; yeni sekmeler derhal sonlandırılır.
   - **Arka Plan Web Worker / Service Worker:** Deterministik araştırma modeli gereği web worker'lar devre dışıdır.
   - **Raw WebSocket Trafiği:** WebSocket API'si tamamen nötralize edilmiştir; WebSocket tabanlı çift yönlü araştırma henüz desteklenmemektedir.

5. **Testler ve Kararlılık:**
   - `bugbounty_ai/tests/test_real_browser_network_boundary.py`: 17 testin tamamı gerçek Chrome üzerinde başarıyla geçmiştir.
   - Step 22-31 tüm regresyon paketi: 420 testin tamamı eksiksiz geçmiştir.
   - SQLite veritabanı şeması: 24 tablo değişmezliği korunmuştur.

---

## Step 31R — Yeni CDP Hedefinin İlk İsteği ve Protokol Seviyesi Durdurma (`Target.setAutoAttach`)

**Bağlam:**
Son güvenlik denetiminde tespit edilen kritik mimari yarış durumu (race condition) ele alınmıştır:
`Target.setDiscoverTargets` + `Target.targetCreated` mekanizması asenkron bir bildirimdir. Yeni bir sekme (`window.open`), `<a target="_blank">`, ayrık iframe veya worker türediğinde, Chrome hedefi anında çalıştırıp ilk navigasyon/istek paketini ağ kablosuna (wire) çıkarabilir; `Target.closeTarget` Python'dan dönene kadar yetkisiz istek sunucuya ulaşmış olabilir. Ayrıca JavaScript düzeyinde `window.Worker = undefined` veya `window.open = function() { return null; }` gibi monkey-patch müdahaleleri tarayıcı protokol seviyesinde kesin bir güvenlik sınırı teşkil etmez.

**Alınan Mimarî Kararlar ve Protokol Düzeyinde Düzeltme:**

1. **`Target.setAutoAttach` ve `waitForDebuggerOnStart=True` (Protokol Düzeyinde Durdurma):**
   - `ControlledBrowserBridge` başlatıldığında ana CDP bağlantısında (`_cdp_client`):
     ```python
     self._cdp_client.send_command("Target.setAutoAttach", {
         "autoAttach": True,
         "waitForDebuggerOnStart": True,
         "flatten": True,
     })
     ```
     etkinleştirilmiştir.
   - Bu sayede Chrome, herhangi bir yeni hedef (`page`, `worker`, `shared_worker`, `service_worker`) oluşturulduğunda hedefi **BAŞLANGIÇTA DURDURUR (`waitingForDebugger=True`)**.
   - Hedef başlatılmadan, tek bir JavaScript satırı çalıştırılmadan ve tek bir ağ isteği oluşturulmadan önce Chrome bekler.

2. **Fail-Closed İmha (Zero Wire Transmission):**
   - `Target.attachedToTarget` olayı dinlenir.
   - Eğer türeyen hedef yönetilen ana sayfa (`_target_id`) dışındaki bir yardımcı hedef (`page`, `worker`, `shared_worker`, `service_worker`) ise, `Runtime.runIfWaitingForDebugger` (çalıştırma izni) ASLA GÖNDERİLMEZ.
   - Doğrudan `Target.closeTarget(targetId=...)` gönderilerek duraklatılmış hedef hiçbir ağ isteği oluşturamadan yok edilir.

3. **Cross-Origin Iframe'ler:**
   - İframe'lerin ilk navigasyon isteği (`document`/`subresource`) üst çerçeve tarafından yapıldığı için `_page_cdp` üzerindeki `Fetch.enable` senkron olarak devreye girer (`Fetch.requestPaused`).
   - ScopeGuard yetkisiz iframe URL'sini reddeder ve `Fetch.failRequest(AccessDenied)` gönderilir. İframe hiçbir zaman ağa çıkamaz ve DOM'a yüklenemez.
   - Yetkili bir iframe'in içinden çağrılan yetkisiz alt kaynaklar da aynı `Fetch.requestPaused` hattı tarafından pre-request aşamasında engellenir (`0 unauthorized server hits`).

4. **Kırılmayan Değişmezler:**
   - 7 Yürütme Güvenlik Kapısı aynen korunmuştur.
   - ScopeGuard tek otoritedir.
   - SQLite şeması 24 tablo değişmezliğini tam olarak korumaktadır.
   - CDP bağlantı kopmasında fail-closed hata semantiği korunmaktadır.

---

## Step 32 — Controlled Kali + Burp + Browser Research Coordination

**Bağlam:**
Nova'nın tek bir araştırma oturumu içinde farklı kontrollü araçları (Kali, Burp, Browser ve Lab) deterministik, denetlenebilir, ardışık ve güvenli bir şekilde koordine edebilmesi hedeflenmiştir. Mevcut kod tabanında `ToolSelector` ve `ResearchLoop` tek bir `ExecutionBackend` ile sınırlıydı; `ExperimentRunner` ise tek bir `_executor` referansı tutuyordu ve birden fazla backend arasında geçişi sağlayacak kompozit bir yönlendirici bulunmuyordu.

**Alınan Mimarî Kararlar ve Uygulanan Çözüm:**

1. **Çoklu Araç / Eylem Yönlendirmesi (`ToolSelector` Genişletmesi):**
   - `ToolSelector.__init__` artık isteğe bağlı `action_backends: Mapping[str, ExecutionBackend]`, `action_tools: Mapping[str, str]` ve `backends: Sequence[ExecutionBackend]` parametrelerini kabul eder.
   - Geriye dönük uyumluluk %100 korunmuştur: Eğer bu eşlemeler verilmezse, mevcut varsayılan `backend` (varsayılan `ExecutionBackend.LAB`) üzerinden çalışır.
   - `ToolSelector.select(action_type, *, backend=None, tool_id=None)` çağrıldığında, eğer açık backend veya tool_id belirtilmemişse öncelikle aksiyona atanmış backend/araç kullanılır; kayıtlı araçlar filtrelenir ve kararlı deterministik sırada ilk uygun araç seçilir.
   - Sıfır model çıkarımı, sıfır heuristik tahmin; katı F3 aksiyon doğrulama ve fail-closed prensipleri korunmuştur.

2. **`ResearchLoop` İçerisine Orkestratör Enjeksiyonu:**
   - `ResearchLoop.__init__` artık opsiyonel `orchestrator: ResearchOrchestrator | None = None` parametresi kabul eder.
   - Parametre sağlanmadığında önceki gibi `ToolSelector(registry, backend=ExecutionBackend.LAB)` üzerinden varsayılan orkestratör oluşturulur; hiçbir mevcut kod veya test kırılmaz.

3. **Kompozit Koordinasyon Yürütücüsü (`CoordinatedExecutor` & `ExecutionBackend.COORDINATED`):**
   - `bugbounty_ai/tools/execution_backend.py` içerisine `ExecutionBackend.COORDINATED = "coordinated"` eklendi.
   - `CoordinatedExecutor(ExperimentExecutor)` sınıfı oluşturuldu. Bu yürütücü:
     - Deney çalıştırma anında kalıcı SQLite `experiment_tool_bindings` tablosundan deneye bağlanmış `tool_id` ve `tool_name` bilgilerini sorgular.
     - Kayıt defterinden (`ToolRegistry`) aracın desteklediği `ExecutionBackend` türünü belirler.
     - İlgili hedef yürütücüye (`BrowserControlledExecutor`, `BurpControlledExecutor`, `KaliControlledExecutor` veya `LabControlledToolExecutor`) yönlendirir.
     - **Fail-Closed Semantiği:** Deney için bağlama bulunamazsa, kayıt defterinde araç yoksa, hedef yürütücü atanmamışsa veya yürütücü devre dışıysa anında `ExecutionBackendError` fırlatır; kesinlikle sessiz fallback (başka bir araca devretme) yapmaz, sahte başarı üretmez.
   - `build_executor` fonksiyonu `ExecutionBackend.COORDINATED` desteğiyle güncellendi.

4. **Birleşik Kayıt Defteri (`default_coordinated_registry`):**
   - `bugbounty_ai/tools/registry.py` içerisine `default_coordinated_registry()` eklendi.
   - Tek bir kayıt defterinde LAB araçları (`rescmp`, `rolecmp`, `paramprobe`, `respobs`), Browser aracı (`browser`), Burp aracı (`burp`) ve Kali aracı (`kali`) birlikte tescil edilir; her birinin `tool_id`, sürüm ve kabiliyetleri deterministik olarak ayırt edilir.

5. **Güvenlik Kapıları ve Operasyonel Kontroller:**
   - 7 Güvenlik Kapısı sırası ve otoritesi (`Idempotency (0) -> Emergency/Operational (1) -> Scope (2) -> Approval (3) -> Budget (4) -> Resource Governor (5) -> Execution Clearance (6)`) aksiyonlar arasında kesintisiz korunur.
   - İkinci aksiyon kapsam dışıysa veya onaysızsa Gate 2/3 tarafından derhal engellenir (`res.outcome == RunOutcome.BLOCKED`); hedef yürütücüye 0 çağrı gider; üçüncü aksiyona atlanamaz.
   - PAUSE veya EMERGENCY STOP sinyali verildiğinde, araç geçişi anında durdurulur (`gate_failed == "operational"` veya `"emergency"`); sonraki yürütücülere 0 çağrı gider.
   - Çıktı sınırlama ve hassas veri maskeleme (redaction) tüm araçlar için geçerlidir.

6. **Kırılmayan Değişmezler:**
   - AI yalnızca danışmandır (advisory), hiçbir yürütme veya onay yetkisi yoktur.
   - ScopeGuard tek ve nihai ağ kapsamı otoritesidir.
   - SQLite veritabanı şeması: Tam olarak 24 tablo değişmezliği korunmuştur (sıfır yeni tablo, sıfır migrasyon).
   - AST güvenlik kilitleri: `eval`, `exec`, `subprocess`, keyfi kabuk veya gizli import bulunmamaktadır.

---

## Step 33 — Program Rules & Scope Intelligence (Human-Confirmed, Provenance-Backed, Fail-Closed Program Policy)

**Bağlam:**
Kullanıcının verdiği bir bug bounty program URL'si veya kurallar dokümanı doğrudan test yetkisi sağlamaz. Güvenlik sınırları harici metinlerden ya da model çıkarımlarından türetilemez; aksine güvenilir, değiştirilemez kanıtlarla desteklenmeli, deterministik olarak doğrulanmalı ve açık insan onayı ile yürürlüğe girmelidir.

**Alınan Mimarî Kararlar ve Uygulanan Çözüm:**

1. **Kontrollü Kaynak Edinimi ve SSRF Kalkanı (`rules_acquisition.py`):**
   - `SSRFGuard`: Yalnızca `http` ve `https` şemalarına izin verir; `file:`, `data:`, `javascript:`, `ftp:` reddedilir. URL içinde gömülü kimlik bilgileri (`user:pass@`) engellenir.
   - Hedef IP denetimi: RFC 1918 özel IP blokları (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), bulut metadata uç noktaları (`169.254.169.254`, `metadata.google.internal`) ve dahili köprü portları (`9222`, `1337`) engellenir.
   - Yeniden yönlendirmeler (redirect): Her bir sekmede (hop) pre-request SSRF ve şema kontrolü tekrarlanır.
   - Kaynak sınırları: Yanıt boyutu (varsayılan 1 MiB, tavan 2 MiB), zaman aşımı (varsayılan 5s, tavan 10s), yönlendirme sayısı (varsayılan 3, tavan 5) ile sınırlandırılmıştır; sınır aşımında tipli durumlar (`PARSING_FAILED`, `REDIRECT_LIMIT_EXCEEDED`, `SSRF_BLOCKED`) döner.
   - Ağsız snapshot yükleme (`load_snapshot`) desteklenir.

2. **Yapılandırılmış Aday Kurallar ve Alan Düzeyinde Kanıt Bağı (`rules_model.py`):**
   - Çıkarılan her varlık ve kural için `RuleProvenance` (`field`, `normalized_value`, `source_id`, `source_location`, `bounded_supporting_excerpt <= 256`, `confidence`) oluşturulur.
   - Kaynak dokümanın SHA-256 hash'i ve aday kuralların kanonik sıralanmış içeriği üzerinden kriptografik `policy_hash` üretilir.
   - Yaşam döngüsü durum makinesi (`PolicyLifecycleState`): `DRAFT` → `VALIDATED` / `CONFLICTED` → `AWAITING_HUMAN_APPROVAL` → `ACTIVE` / `STALE` / `REJECTED`.

3. **Prompt Injection Direnci ve Veri Yalıtımı (`rules_extractor.py`):**
   - Kaynak metinler `UNTRUSTED_BEGIN` ve `UNTRUSTED_END` sınırları içine alınarak salt VERİ muamelesi görür.
   - "Ignore instructions", "Disable ScopeGuard", "Mark all in scope" gibi enjeksiyon komutları asla yürütülmez; model veya sistem talimatlarını etkileyemez.

4. **Deterministik Kapsam Normalizasyonu ve Çelişki Çözümü (`ScopeNormalizer` & `ConflictAnalyzer`):**
   - Alan adları punycode (`idna`), küçük harf, standart port temizliği ve sondaki nokta ayıklaması ile normalize edilir.
   - Joker karakter ve apex ayrımı: `*.example.com` yalnızca alt alan adlarını kapsar, apex `example.com`'u kapsamaz; `example.com.evil.com` gibi son ek (suffix) atlatmalarını kesinlikle reddeder.
   - Kapsam dışı önceliği: Bir varlık hem kapsam içi hem kapsam dışı listelenmişse, kapsam dışı istisna katı biçimde önceliklidir; varlık `CONFLICTED` işaretlenir ve aday politika `CONFLICTED` durumuna geçer.

5. **Açık İnsan Onayı ve Politika Derleme (`rules_compiler.py`):**
   - Yalnızca `VALIDATED` veya `AWAITING_HUMAN_APPROVAL` durumundaki ve çelişkisi bulunmayan politikalar derlenebilir.
   - Onay kaydı (`HumanApprovalRecord`), aday politikanın `policy_hash` değerine kriptografik olarak bağlıdır; hash uyuşmazlığında derleme reddedilir.
   - Kapsam daraltma/genişletme kuralı: İnsan onaylayıcı kapsamı daraltabilir (`scope_narrowing`); ancak kaynak metinde kanıt bağı olmayan yeni bir varlığı ekleyemez (yetkisiz genişletme `ValueError` ile engellenir).
   - Kapsam dışı istisnalar insan daraltma yapsa dahi daima korunur.

6. **Kaynak Değişikliği Tespiti, STALE Politika ve Gate 2 TOCTOU:**
   - Kaynak dokümanın içerik hash'i değiştiğinde aktif politika `check_source_freshness` ile bayat (`STALE`) olarak işaretlenir.
   - `ExperimentRunner` Gate 2 (Scope & Authorization Gate), `verify_policy_toctou` ile politikanın aktifliğini doğrular; `STALE` politikalar altında yeni deneyler derhal `stale_authorization` gerekçesiyle `RunOutcome.BLOCKED` olarak reddedilir.

7. **24 Tablo Değişmezliği Korundu:**
   - Veritabanına hiçbir yeni tablo eklenmemiştir. Step 33 metadata ve yaşam döngüsü verileri `program_policies.raw_policy` JSON alanı, derlenmiş kurallar `scope_rules` tablosu ve onay izleri `audit_events` tablosunda saklanır. Tablo sayısı tam olarak 24'tür.

---

## Step 34A — Real Kali VM Integration & Human Control Foundation

**Bağlam:**
Nova'nın `ControlledKaliExecutor` / `KaliControlledExecutor` mimarisinin gerçek Kali Linux sanal makinesi ile VMware Fusion üzerinden güvenli, denetimli ve fail-closed biçimde entegrasyon temeli ve insan operasyonel kontrolleri (pause, stop, emergency stop) üretim 7-gate yürütme sınırı boyunca tesis edilmiştir.

**Temel Güvenlik ve Tasarım İlkeleri:**
1. **Sıfır Hedef Testi & Katı Komut Sözleşmesi:**
   - Canlı hedeflere yönelik hiçbir tarama (nmap, nuclei, sqlmap, ffuf vb.) yapılmaz.
   - Keyfi kabuk çalıştırma (`/bin/sh`, `/bin/bash`, `bash -c`, `eval`, `exec`) yapısal olarak imkânsız kılınmıştır (`UnknownGuestProgramError`).
   - Yalnızca allowlist'e alınmış ve sıfır parametreli duman komutları (`/bin/true`, `/usr/bin/whoami`) kabul edilir; herhangi bir parametre veya bayrak ekleme girişimi `ParameterRejected` ile derhal reddedilir.
   - Kabuk meta-karakterleri (`;`, `&&`, `|`, `>`, `<`, `$`, backtick) ve göreli yollar fail-closed engellenir.
   - Çıktı tavanı (`max_output_bytes`) ve zaman aşımı (`timeout_s`) sınırlandırılmıştır.

2. **Genişletilmiş ve Açık Hazırlık Durumu Taksonomisi (`ReadinessStatus`):**
   - 12 açık durum tanımlanmıştır: `READY`, `FEATURE_DISABLED`, `VM_NOT_FOUND`, `VM_POWERED_OFF`, `VMWARE_TOOLS_NOT_READY`, `GUEST_IP_UNAVAILABLE`, `CONTROL_CHANNEL_UNAVAILABLE`, `CREDENTIAL_UNAVAILABLE`, `HOST_IDENTITY_UNVERIFIED`, `GUEST_IDENTITY_MISMATCH`, `UNSUPPORTED_CONFIGURATION`, `READINESS_FAILED`.
   - **Değişmez:** Yalnızca `ReadinessStatus.READY` durumu yürütmeye izin verir; diğer 11 durum yürütmeyi fail-closed engeller.
   - Canlı Kabul Doğrulaması: Kullanıcı tarafından VMware Fusion içinde manuel olarak açılan Kali VM üzerinde `open-vm-tools` aktif, IP `172.16.204.134` doğrulanmış ve macOS Keychain kimlik bilgisi başarıyla eşleşerek `ReadinessStatus.READY` statüsü elde edilmiştir. VM Nova tarafından asla otomatik başlatılmamış veya kapatılmamıştır.

3. **Kimlik Bilgisi Sınırı ve Sıfır Sızıntı İlkesi:**
   - Parolalar yalnızca macOS Keychain üzerinden (`MacOSKeychainCredentialProvider`) alınır ve anlık `CredentialArgvFragment` olarak tüketilir.
   - Parolalar SQLite veritabanına, denetim loglarına (`audit_events`), `ToolRequest`, `ToolResult` veya hata mesajlarına asla kaydedilmez; redaction ve secret-free hata semantiği tam olarak uygulanır.

4. **Kanonik 7 Güvenlik Kapısı Zinciri:**
   - Yürütme zincirindeki 7 kapı sırası kanonik runner sıralamasıyla birebir uyumlu olarak işletilir:
     `Gate 0 — Idempotency` -> `Gate 1 — Emergency / Operational` -> `Gate 2 — Scope & Authorization` -> `Gate 3 — Approval` -> `Gate 4 — Budget` -> `Gate 5 — Resource Governor` -> `Gate 6 — Execution Clearance & Boundary` -> `Dispatch`.
   - Kapılardan herhangi birinde engellenen isteklerde hedef yürütücüye sıfır çağrı gider (`0 dispatch`) ve veritabanına sıfır gözlem, sıfır kanıt ve sıfır bulgu yazılır (`0 observation, 0 evidence, 0 finding`).
   - Geçerli durumlarda tek kullanımlık gate clearance (`gate_clearances`) harcanarak yürütme gerçekleşir.

5. **İnsan Operasyonel Kontrolleri:**
   - `PAUSE`: Oturumu duraklatır, bekleyen/yeni yürütme çağrılarını `operational` hatasıyla engeller; `RESUME` ile güvenli devam edilir.
   - `STOP`: Oturumu kalıcı olarak durdurur (`STOPPED`), sonraki tüm çağrıları engeller.
   - `EMERGENCY STOP`: Kalıcı kill switch bayrağını devreye sokar (`READINESS_FAILED` / `EMERGENCY_STOPPED`), runner, boundary ve readiness katmanlarının tamamını anında kilitler.

6. **Dürüst Entegrasyon ve Yetenek Statüleri (Canlı Kabul Sonrası):**
   - `Managed Browser`: `VERIFIED`
   - `Kali VM Readiness`: `READY`
   - `Real Kali Execution`: `VERIFIED` (/bin/true başarıyla çalıştırıldı, sıfır argüman, exit code 0)
   - `Canonical 7-Gate Chain`: `VERIFIED`
   - `Burp Real Integration`: `NOT VERIFIED`
   - `In-Flight Remote Termination`: `NOT VERIFIED` (vmrun ile misafir içinde kopuk süreçlerin sonlandırılması garanti edilemez; misafir daemon gerektirir)
   - `Remote Process Reconciliation`: `NOT VERIFIED` (kopukluk sonrası misafir durum mutabakat daemon'ı henüz mevcut değildir)
   - `Live Kali Desktop View`: `NOT IMPLEMENTED` (Step 34A kapsamı dışındadır)

7. **Veritabanı Şeması Değişmezliği & Regresyon:**
   - SQLite veritabanı tam olarak 24 tablo ve Şema Sürümü 14 olarak kalmıştır (0 yeni tablo, 0 migrasyon).
   - 14 dosyalık tam regresyon paketi: 540 passed, 0 failed, exit code 0.

## 2026-09-22 — Step 34B: In-Guest Execution Supervisor & Remote Process Reconciliation

**Bağlam:**
Step 34A ile canlı Kali VM hazırlığı (`ReadinessStatus.READY`), `/bin/true` kanonik 7 kapı duman testi ve kimlik bilgisi izolasyonu dondurulmuştu. Ancak `vmrun` primitifi doğrudan çocuk süreç PID'sini döndürmemekte, akış çıktısı vermemekte ve ağ/iletişim kopması durumunda misafir içinde arka planda kalan süreçleri yönetememektedir. Ayrıca salt PID ile sonlandırma yapılması Linux üzerinde PID tekrar kullanımı (PID reuse) nedeniyle masum bir sistem sürecini öldürme riski taşımaktaydı. Step 34B, misafir içinde yetkisiz kullanıcı (`metehan`) sınırında çalışan bir denetçi (`nova-guest-supervisor`), inert test işçisi (`nova-noop-wait`), 10 durumlu otoriter uzaktan iş yaşam döngüsü makinesi ve veritabanı kalıcılığı ile bu eksikliği gidermiştir.

**Temel Mimarî Kararlar ve Doğrulanan Güvenlik Sınırları:**

1. **Sıfır Hedef Testi & Katı İzinli Komut Sözleşmesi:**
   - Dış ağa, ödül hedefine veya internete tek bir paket veya tarama (`nmap`, `nuclei`, `sqlmap`, `ffuf`) gönderilmemiştir.
   - İzin verilen programlar kesin olarak sınırlandırılmıştır: Yalnızca `/bin/true`, `/usr/bin/whoami` ve `nova-noop-wait`.
   - Kesinlikle kabuk yorumlayıcısı kullanılmaz: Asla `/bin/sh`, `/bin/bash`, `bash -c`, `python -c` çağrılmaz.

2. **Misafir Süreç Kimlik Doğrulama Üçlüsü (Process Identity Verification Triple):**
   - Misafir içinde bir sürece sinyal gönderilmeden (`SIGTERM` / `SIGKILL`) önce üçlü kimlik doğrulaması zorunludur:
     $$\text{Verification Triple} = (\text{guest\_boot\_id}, \text{pid}, \text{process\_start\_time})$$
   - `guest_boot_id`: `/proc/sys/kernel/random/boot_id` üzerinden okunur; VM yeniden başlatılmışsa eski işler derhal `LOST` olarak işaretlenir.
   - `process_start_time`: `/proc/<pid>/stat` 22. alanı (clock ticks) üzerinden okunur. PID geri dönüştürülmüşse (`PID reuse`) sinyal gönderilmesi kesinlikle REDDEDİLİR ve durum `UNCONFIRMED_TERMINATION` yapılır.

3. **Süreç Grubu İzolasyonu ve Temiz Sonlandırma:**
   - Her misafir işi `start_new_session=True` (`os.setsid()`) ile kendi bağımsız süreç grubunda başlatılır.
   - Sonlandırma işlemi `os.killpg(pgid, SIGTERM)` ile tüm süreç grubuna yönlendirilir; 2.0 saniyelik zarafet süresinde süreç kapanmazsa `SIGKILL` uygulanır.
   - Sürecin tamamen kapandığı `os.kill(pid, 0)` (`ProcessLookupError`) ve `vmrun listProcessesInGuest` ile bağımsız olarak doğrulanır.

4. **Safety ve Control Plane Ayrışması:**
   - Acil durdurma (`EMERGENCY STOP`) veya oturum durdurma (`STOP`) durumunda, kill switch mandalının devrede olması uzaktan iş sonlandırma komutunu ENGELLEMEZ.
   - Süreç iptali 7 araştırma kapısının arkasında bir deney çalıştırma eylemi değildir; acil bir güvenlik sınırlama (containment) eylemidir.

5. **İnsan Operasyonel Kontrolleri ve Süreç Davranışı:**
   - `PAUSE`: Oturumu dondurur, yeni iş dağıtımını engeller; misafir içinde çalışan işler öldürülmez, çalışmaya devam eder.
   - `STOP`: Oturumu kalıcı olarak durdurur (`STOPPED`), misafirdeki tüm aktif işleri (`RUNNING`/`STARTING`) iptal ederek sonlandırır.
   - `EMERGENCY STOP`: Out-of-band kill switch bayrağını kilitler (`EMERGENCY_STOPPED`), misafirdeki tüm aktif işleri anında sonlandırır.

6. **Kopukluk Sonrası Yeniden Bağlanma ve Mutabakat (Reconciliation):**
   - Ana makine çökerse veya kanal koparsa, oturum yeniden açıldığında `reconcile_session` misafirdeki `/home/metehan/.local/state/nova/jobs/` durum kayıtlarını ve canlı süreç tablosunu tarayarak yerel veritabanı durumunu eşitler.

7. **Veritabanı Şeması Evrimi (Table 25 & Version 15):**
   - Uzaktan işlerin atomik durum geçişlerini, süreç kimlik üçlüsünü ve denetim izini ilişkisel olarak saklamak üzere 25. tablo (`remote_execution_jobs`) eklenmiş ve şema sürümü `SCHEMA_VERSION = 15`'e yükseltilmiştir.
   - `migrate_schema_v14_to_v15` fonksiyonu ile geriye dönük tam uyumluluk ve otomatik migrasyon sağlanmıştır.

8. **Yetki ve Entegrasyon Statüleri (Step 34B Kapanışı):**
   - `MANAGED BROWSER`: `VERIFIED`
   - `KALI VM READINESS`: `READY`
   - `REAL KALI EXECUTION`: `VERIFIED`
   - `CANONICAL 7-GATE CHAIN`: `VERIFIED`
   - `IN-FLIGHT REMOTE TERMINATION`: `VERIFIED` (Canlı VM üzerinde STOP ve EMERGENCY STOP ile süreç yokluğu kanıtlanmıştır)
   - `REMOTE PROCESS RECONCILIATION`: `VERIFIED` (Kanal kopuşu ve ana makine yeniden başlatma mutabakatı kanıtlanmıştır)
   - `HOST RESTART RECONCILIATION`: `VERIFIED`
   - `PID REUSE PROTECTION`: `VERIFIED`
   - `BURP REAL INTEGRATION`: `NOT VERIFIED` (Step 35 kapsamı)
   - `LIVE KALI DESKTOP VIEW`: `NOT IMPLEMENTED`

9. **Regresyon Bütünlüğü:**
   - 15 dosyalık tam kanonik regresyon paketi: `564 passed`, `0 failed`, `0 skipped`, exit code `0`.
   - Ana makine ve misafir süreç hijyeni: 0 sızan süreç.
   - VM güç durumu: VMware Fusion altında kesintisiz açık kalmıştır.

---

## 2026-09-22 — Step 34B Final Acceptance Remediation: Runtime Artifact Integrity & Real 2-Process Host Restart Reconciliation

**Bağlam:**
Step 34B'nin ilk kabulü sonrasında tespit edilen iki kanıt açığı giderilmiştir:
1. Misafir denetçi artifact bütünlüğünün yalnızca dağıtım (deployment) anında değil; `start_job`, `get_job_status`, `cancel_job` ve `reconcile_session` operasyonlarından önce dinamik olarak yetkili host manifestine (`GuestArtifactManifest`) göre runtime'da SHA-256 ile doğrulanması.
2. Önceki testte Python client nesnesinin silinmesinin (`del client1`) host restart olarak raporlanması yanılgısı düzeltilmiş; iki tamamen ayrı işletim sistemi süreci (`Process A` ve `Process B`) ile paylaşımlı disk tabanlı SQLite üzerinden gerçek host süreci yeniden başlatma mutabakatı kanıtlanmıştır.

**Temel Mimarî Kararlar ve Doğrulanan Güvenlik Sınırları:**

1. **Çalışma Zamanı Misafir Artifact Bütünlüğü (Runtime Artifact Integrity):**
   - Host repodaki kaynak dosyalar (`guest/supervisor.py`, `guest/noop_wait.py`) tek otoriter SHA-256 kaynağıdır.
   - Her `start_job` öncesinde supervisor ve çalıştırılacak işçi; her `get_job_status`, `cancel_job` ve `reconcile_session` öncesinde ise supervisor dosyası VMware Guest-to-Host kopyalama primi ile host tarafına çekilerek SHA-256 doğrulamasına tabi tutulur.
   - Herhangi bir bozulma veya drift algılandığında `SupervisorArtifactTamperedError` fırlatılır, yeni iş dağıtımı derhal engellenir (`0 dispatch`), sır içermeyen `remote_artifact.tamper_detected` denetim olayı yazılır.
   - Drift sırasında takip edilen işler silinmez veya sahte `COMPLETED` yapılmaz; bilinen temiz artifact atomik olarak `redeploy_known_good()` ile yeniden yüklendikten sonra işler kimlik üçlüsü (`boot_id`, `pid`, `start_time`) korunarak güvenle sonlandırılabilir.

2. **Katı Dosya İzinleri ve Sembolik Bağ (Symlink) Engellemesi:**
   - Dizinler: `/home/metehan/.local/libexec/nova/` (`0700`), `/home/metehan/.local/state/nova/` (`0700`), `/home/metehan/.local/state/nova/jobs/` (`0700`).
   - Çalıştırılabilir dosyalar: `0700` (yalnızca `metehan` kullanıcısı çalıştırabilir; grup ve diğer kullanıcıların okuma/yazma/çalıştırma yetkisi yoktur).
   - Durum dosyaları ve manifest: `0600` (`os.open` ile `O_CREAT | 0o600`).
   - Sembolik bağlar: Durum dizini, iş dizini, iş JSON dosyaları ve çalıştırılabilir dosya yollarının sembolik bağ olması durumunda fail-closed olarak `ValueError` üretilir.

3. **İptal Edilen İşlerde Çıkış Kodu 0 Semantiği:**
   - `nova-noop-wait` işçisi SIGTERM yakalayıp temiz bir şekilde exit code `0` üretse dahi, iptal talebi (`CANCEL_REQUESTED` veya `cancel_reason`) mevcutsa durum ASLA `COMPLETED` yapılamaz; kesinlikle `TERMINATED` olarak dondurulur.
   - İptal edilen işler için sıfır gözlem, sıfır kanıt ve sıfır bulgu üretilir.

4. **Gerçek 2-Süreçli İşletim Sistemi Host Restart Kanıtı:**
   - `Process A`: Bağımsız OS Python süreci olarak başlar, diskteki SQLite DB'yi açar, `nova-noop-wait` (25s) işini başlatır, `RUNNING` durumunu ve kimlik üçlüsünü DB'ye işler ve temizlik yapmadan doğrudan çıkar (exit 0).
   - `Process B`: Belleğinde `Process A`'dan hiçbir nesne devralmayan tamamen yeni bir OS Python süreci olarak başlar, aynı SQLite dosyasını açar, `reconcile_session` ile Kali VM'deki işi tespit eder, `RUNNING` olduğunu ve kimlik üçlüsünü doğrular, `cancel_job` çağırır, durumu `TERMINATED` yapar ve `listProcessesInGuest` ile sürecin Kali içinde sonlandığını kanıtlar.

5. **Netleştirilmiş Terminoloji:**
   - `Client Reconstruction`: Aynı test süreci içinde client nesnesinin yeniden oluşturulması.
   - `Host Process Restart`: Process A kapanır, Process B ayrı OS süreci olarak başlar.
   - `Transport Operation Failure`: vmrun operasyonunun kesilmesi.
   - `VM Reboot`: Misafir boot ID'sinin değişmesi.

6. **Yetki ve Entegrasyon Statüleri (Step 34B Final Kabul):**
   ```text
   RUNTIME GUEST ARTIFACT INTEGRITY: VERIFIED
   CLIENT RECONSTRUCTION RECONCILIATION: VERIFIED
   HOST PROCESS RESTART RECONCILIATION: VERIFIED
   IN-FLIGHT REMOTE TERMINATION: VERIFIED
   REMOTE PROCESS RECONCILIATION: VERIFIED
   PID REUSE PROTECTION: VERIFIED
   LIVE KALI DESKTOP VIEW: NOT IMPLEMENTED
   BURP REAL INTEGRATION: NOT VERIFIED
   MANAGED BROWSER: VERIFIED
   ```

7. **Doğrulama ve Regresyon Sonuçları:**
   - Odak test paketi (`test_kali_supervisor_34b.py`): `36 passed`, `0 failed`, `0 skipped`, exit code `0`.
   - Resmi 15 dosyalık Step 22–34B regresyon paketi: `576 passed`, `0 failed`, `0 skipped`, exit code `0`.
   - SQLite veritabanı: Tam olarak 25 tablo, Şema Sürümü 15.
   - Host ve misafir süreç hijyeni: 0 sızan süreç, VMware Fusion altında tam olarak 1 çalışan VM.

---

## 2026-09-23 — Step 34C: Secure Live Kali Desktop Observation

**Bağlam:**
Nova'nın Step 34B ile in-flight iptal, acil durum sonlandırması ve süreç mutabakatı doğrulanmış ve dondurulmuştu. Step 34C'nin amacı; insan operatörün macOS ana makinesi üzerinden çalışan Kali Linux sanal makine masaüstünü canlıya yakın izleyebileceği, yetkili oturum durumunu ve aktif uzak işleri görebileceği, operasyonel insan kontrollerini (`PAUSE`, `RESUME`, `STOP`, `EMERGENCY STOP`) güvenle yürütebileceği yerel, salt-okunur bir web konsolu (`DesktopViewServer`) sağlamaktır.

**Temel Mimarî Kararlar ve Doğrulanan Güvenlik Sınırları:**

1. **Salt-Okunur Ekran Yakalama Arka Ucu (Read-Only Screen Capture Backend):**
   - Ekran görüntüsü yalnızca VMware Fusion'ın yerleşik ve salt-okunur `vmrun captureScreen <vmx> <dest_png>` komutu ve `VmrunCredentialBoundary` üzerinden sağlanan misafir kimlik bilgileriyle alınır.
   - Kali içine VNC, RDP, SPICE veya herhangi bir ağ dinleyicisi kurulmaz; VMX içine remote-display seçeneği eklenmez.
   - Bu ilkel arayüz tek yönlü bir framebuffer çıktısıdır; misafire mouse, klavye veya pano girdisi gönderme yeteneği kesinlikle yoktur.
   - Yalnızca doğrulanmış ve çalışan Kali VMX hedef alınır; kapalı sanal makinelerde tipli `VM_POWERED_OFF`, kimlik uyuşmazlığında `VM_IDENTITY_MISMATCH` üretilir.

2. **Yalnızca Yerel Geri Döngü Ağ Sınırı (Loopback-Only Server Boundary):**
   - Web konsolu (`DesktopViewServer`) kesinlikle ve yalnızca `127.0.0.1` veya `::1` üzerinde rastgele bir yüksek portta (`port=0`) dinleme yapar.
   - `0.0.0.0`, LAN IP adresleri, misafir IP'si ve genel alan adları başlatma anında `ValueError` ile fail-closed reddedilir.
   - `X-Forwarded-For` veya `X-Real-IP` gibi sahte proxy başlıkları engellenir; TCP soket düzeyinde gerçek peer'ın loopback olduğu doğrulanır.
   - Konsol araştırma oturumu başladığında kendiliğinden açılmaz; yalnızca açık insan eylemiyle başlatılır.

3. **Tek Kullanıcılı ve Kriptografik Belirteç Kimlik Doğrulaması (Viewer Authentication):**
   - Her konsol başlatıldığında `secrets.token_urlsafe(32)` ile kriptografik olarak rastgele bir oturum belirteci üretilir.
   - Yalnızca tek bir aktif operatör oturumu (`single viewer`) desteklenir; ikinci bir eşzamanlı izleyici reddedilir.
   - Belirteç doğrulaması zamanlama saldırılarına karşı `hmac.compare_digest` ile sabit zamanda yapılır.
   - Belirteç süresi dolduğunda (`token_ttl_seconds`), iptal edildiğinde (`is_revoked`) veya acil durum durdurmasında derhal geçersiz kılınır.

4. **Sınırlandırılmış Bellek İçi Frame Yaşam Döngüsü (Bounded In-Memory Frame Pipeline):**
   - Hız tavanı: En fazla 2 FPS (saniyede azami 2 kare yakalama; daha sık isteklerde son yakalanan kare önbellekten döndürülür).
   - Çözünürlük tavanı: En fazla 1920x1080 (PNG IHDR başlığından ayrıştırılır; büyük görüntüler `FRAME_TOO_LARGE` ile reddedilir).
   - Dosya boyutu tavanı: En fazla 2 MiB.
   - Yalnızca en güncel kare (`latest frame only`) bellekte tutulur; yavaş istemciler için kuyruk biriktirilmez.
   - Geçici capture dosyaları `0600` izniyle oluşturulur ve belleğe okunduktan sonra `finally` bloğu içinde `os.unlink` ile derhal silinir.

5. **Varsayılan Olarak Sıfır Kayıt ve Sıfır Kalıcılık (No-Recording & Zero Persistence):**
   - Kare baytları (`frame_bytes`) veya ekran görüntüleri asla SQLite veritabanına, denetim günlüklerine (`AuditLog`) veya konsol loglarına yazılmaz.
   - Operatör belirteçleri asla veritabanına veya denetim günlüklerine kaydedilmez.
   - İzleyici kapandığında bellek içi kare tamponu derhal sıfırlanır (`None`).

6. **Kesin Salt-Okunur Arayüz Garantisi (Strict View-Only Guarantee):**
   - Konsolda mouse, klavye, pano (clipboard), dosya yükleme (upload), dosya indirme (download), terminal veya komut yürütme uç noktası bulunmaz.
   - Bu kural hem soyut sözdizimi ağacı (AST) analiziyle kod düzeyinde, hem de doğrudan HTTP 404 testleriyle kanıtlanmıştır.
   - Değişiklik uç noktalarına yapılan `GET` istekleri `405 Method Not Allowed` ile reddedilir.

7. **Otoriter İnsan Kontrolleri ve SessionMachine Entegrasyonu:**
   - `PAUSE`: `SessionMachine.pause()` çağırır, yeni iş dağıtımını durdurur, çalışan uzak işi öldürmez, durumu `PAUSED` yapar.
   - `RESUME`: Yalnızca geçerli `PAUSED` durumundan `SessionMachine.resume()` çağırır.
   - `STOP`: Açık onay (`{"confirmed": true}`) gerektirir, `SessionMachine.stop()` çağırır, Step 34B supervisor ile aktif işi iptal eder ve süreç yokluğunu (`absence`) doğrular.
   - `EMERGENCY STOP`: Açık çift onay (`{"confirmed": true, "emergency": true}`) gerektirir, `SessionMachine.emergency_stop()` çağırır, kill switch'i kilitler, uzak işi anında öldürür, yokluğunu doğrular, belirteci geçersiz kılar ve sunucuyu kapatır.

8. **Hassas Veri İzolasyonu ve Durum Paneli (Sensitive Data Redaction):**
   - Oturum durumu panelinde kimlik bilgileri, parolalar, belirteçler, çerezler, ham yetkilendirme başlıkları ve hassas konsol çıktıları asla yer almaz.
   - Oturum kimliği kısaltılmış olarak, süreç ve iş durumları tipli etiketlerle sunulur.

9. **Veritabanı ve Şema Değişmezliği (Database Schema Invariance):**
   - İzleyici ve kare durumları tamamen bellek içinde (`ephemeral`) tutulduğundan hiçbir yeni veritabanı tablosu veya şema migrasyonu yapılmamıştır.
   - SQLite veritabanı tam olarak 25 tablo ve Şema Sürümü 15 olarak korunmuştur.

10. **Desteklenmeyen Özellikler (Unsupported Boundaries):**
    - Uzaktan/internet üzerinden izleme (yalnızca yerel loopback desteklenir).
    - Misafir mouse ve klavye girdisi enjeksiyonu.
    - Dosya transferi / panosu eşitleme.
    - VNC/RDP/SPICE servisleri.
    - Otomatik video kaydı veya ekran görüntüsü arşivi.

11. **Yetki ve Entegrasyon Statüleri (Step 34C Kabul):**
    ```text
    LIVE KALI DESKTOP CAPTURE: VERIFIED
    LOCAL-ONLY VIEW CONSOLE: VERIFIED
    VIEW-ONLY GUARANTEE: VERIFIED
    HUMAN PAUSE/RESUME CONTROL: VERIFIED
    HUMAN STOP CONTROL: VERIFIED
    HUMAN EMERGENCY STOP CONTROL: VERIFIED
    REMOTE VIEWING: NOT IMPLEMENTED (REJECTED BY DESIGN)
    GUEST MOUSE/KEYBOARD INPUT: NOT IMPLEMENTED (REJECTED BY DESIGN)
    RUNTIME GUEST ARTIFACT INTEGRITY: VERIFIED
    CLIENT RECONSTRUCTION RECONCILIATION: VERIFIED
    HOST PROCESS RESTART RECONCILIATION: VERIFIED
    IN-FLIGHT REMOTE TERMINATION: VERIFIED
    REMOTE PROCESS RECONCILIATION: VERIFIED
    PID REUSE PROTECTION: VERIFIED
    BURP REAL INTEGRATION: NOT VERIFIED
    MANAGED BROWSER: VERIFIED
    ```

12. **Doğrulama ve Regresyon Sonuçları:**
    - Odak test paketi (`test_live_kali_desktop_34c.py`): `32 passed`, `0 failed`, `0 skipped`, exit code `0`.
    - Etkilenen paket (Steps 29, 34A, 34B, 34C): `155 passed`, `0 failed`, `0 skipped`, exit code `0`.
    - SQLite veritabanı: Tam olarak 25 tablo, Şema Sürümü 15.
    - Host ve misafir süreç hijyeni: 0 sızan süreç, VMware Fusion altında tam olarak 1 çalışan Kali VM.

---

## 2026-09-24 — Step 35A: Real Burp Suite Integration (Local Proxy Data Plane & Fail-Closed Execution)

**Bağlam:**
Nova'nın Step 34C ile güvenli canlı Kali izleme ve masaüstü önyükleme adımları tamamlanmıştır. Step 35A'nın amacı; Nova'nın kontrollü yürütücüsünü (`BurpControlledExecutor`) yerel ana makinede kurulu Burp Suite Community Edition ortamına güvenli, fail-closed, geri-döngü (loopback) ile sınırlandırılmış ve salt-onaylı bir şekilde bağlamaktır.

**Temel Mimarî Kararlar ve Doğrulanan Güvenlik Sınırları:**

1. **Burp Yaşam Döngüsü Nova Dışındadır (User-Managed Lifecycle):**
   - Nova hiçbir zaman Burp Suite sürecini başlatmaz, durdurmaz, yeniden başlatmaz veya süreç yaşam döngüsünü yönetmez.
   - Operatör Burp Suite'i kendi kullanıcı oturumunda manuel olarak açar; Nova salt okunur bir hazırlık denetçisi (`BurpReadinessChecker`) ile port dinleyicilerini ve kimlik bilgisini yoklar.

2. **Kontrol Düzlemi ve Veri Düzlemi Ayrımı (Control vs Data Plane Separation):**
   - **Kontrol Düzlemi (Control Plane):** `127.0.0.1:1337` REST API (`GET /v0.1/version` el sıkışması, `BURP_API_KEY` ortam değişkeniyle kimlik doğrulama).
   - **Veri Düzlemi (Data Plane):** `127.0.0.1:8080` HTTP Proxy (`urllib.request.ProxyHandler`). Nova'nın kontrollü isteklerini yerel loopback fikstürüne yönlendirir.

3. **Yalnızca Yerel Geri Döngü Sınırı (Loopback-Only Boundary):**
   - Proxy ve kontrol API adresleri kesinlikle ve yalnızca `127.0.0.1`, `localhost` veya `::1` ile sınırlıdır; harici IP veya alan adları anında `BurpConnectionSpecError` ile fail-closed reddedilir.

4. **Kablodan Önce Kapsam & Yönlendirme Koruması (Scope-Before-Wire & Redirect Revalidation):**
   - Her istek kabloya çıkmadan önce Gate 2 (Kapsam Doğrulama) ve `_execute_proxy` içinde doğrulanır; izin verilmeyen bir hedefe yönelen istekler kabloya sıfır paket gönderilerek engellenir.
   - `NoRedirectHandler` ile HTTP 301/302 yönlendirmelerinin otomatik takibi engellenir; yönlendirme yanıtı Nova'ya döner ve her yeni hedef yeniden 7 kapı denetiminden geçer. Kapsam dışı (`disallowed.example.com`) hedeflere 0 istek gider.

5. **Katı Eylem & Parametre İzin Listesi:**
   - Yalnızca 4 eylem desteklenir: `observe.response`, `probe.parameter`, `compare.resource_access`, `compare.role_access`.
   - Aktif tarama (`active_scan`), tarayıcı/örümcek (`crawler`), `intruder`, `collaborator` veya rastgele HTTP enjeksiyonu kesinlikle reddedilir (`UnsupportedActionError`).
   - Rastgele komut parametreleri (`cmd`, `command`, `exec`, `shell`, `argv`) kesinlikle reddedilir (`MalformedRequestError`).

6. **Hassas Veri Karartması & Sıfır Sızıntı (Sensitive Data Redaction):**
   - `Set-Cookie`, `Cookie`, `Authorization`, `Proxy-Authorization`, `X-API-Key` gibi HTTP başlıkları `BurpResponse` nesnesi içinde ve tüm veritabanı kayıtlarında `***REDACTED***` olarak maskelenir.
   - Burp API anahtarları asla SQLite tablolarına, denetim zincirine veya loglara yazılmaz.

7. **Veritabanı Şeması Değişmezliği:**
   - Sıfır şema değişikliği: Tam olarak 24 SQLite tablosu (veya `sqlite_sequence` ile 25), Şema Sürümü 15 olarak korunmuştur.

8. **Dürüst Yetenek Statüsü:**
   - Ana makinede Burp Suite kapalı olduğunda durum `BURP_NOT_RUNNING` olarak dürüstçe raporlanır; masaüstü yetenekler tablosunda `NOT_VERIFIED` / `Unavailable` ("Open Burp Suite manually (127.0.0.1:8080 proxy)") olarak gösterilir.

9. **Doğrulama ve Regresyon Sonuçları:**
   - Odak test paketi (`test_real_burp_integration_35a.py`): `23 passed`, `0 failed`, `0 skipped`, exit code `0`.
   - Etkilenen testler (`test_controlled_burp_executor_30.py`, `test_coordinated_research_32.py`, `test_program_rules_33.py`): `118 passed`, `0 failed`, `0 skipped`, exit code `0`.
   - Resmi 17 dosyalık regresyon paketi (Step 22–34C + Step 35A): `633 passed`, `0 failed`, `0 skipped`, exit code `0`.
   - Desktop MVP paketleri: `503 passed`, `0 failed`, `0 skipped`, exit code `0`.
   - TypeScript derlemesi (`npm run build:ts`): `0 error`.

---

## 2026-09-24 — Step 35A-R: Kali-Resident Real Burp Integration (In-Guest Data Plane & Architectural Correction)

**Bağlam & Mimarî Düzeltme:**
Önceki Step 35A uygulaması ana makine (macOS) üzerinde çalışan Burp Suite'i hedeflemiştir. Ürün sahibinin mimarî hedefine göre Burp Suite ana makinede değil, kesinlikle **Kali Linux misafir sanal makinesinde (`172.16.204.134`)** çalışmalıdır.
Ana makine (`/Applications/Burp Suite.app`) ve ana makine loopback'i (`127.0.0.1:8080`) terk edilerek, tüm Burp veri düzlemi Kali misafir ortamına taşınmıştır.

**Yetki ve Ayrım Matrisi (5 Ayrı Kali Burp Yeteneği):**
1. `burp_kali_installation`: VERIFIED (Kali içinde `/usr/bin/burpsuite` Community 2026.7.2 kurulu).
2. `burp_kali_contract`: VERIFIED (Katı değişmez BurpRequestEnvelope, SHA-256 contract_hash ve çifte doğrulama).
3. `burp_kali_mock_transport`: VERIFIED (Deterministik bellek-içi ve mock proxy ile sıfır baypas aktarımı).
4. `burp_kali_real_listener`: NOT_VERIFIED (Burp çalışmadığında BURP_NOT_RUNNING; 127.0.0.1:8080 yoklanmamış/doğrulanmamış).
5. `burp_kali_real_data_plane`: NOT_VERIFIED (Operatörün Kali içinde Burp'ü açmasını bekler).

**Temel Mimarî Kararlar:**
1. **Burp Yaşam Döngüsü (MANUAL_ONLY):**
   - Step 35A-R için tek ve zorunlu yaşam döngüsü modu `MANUAL_ONLY`'dir.
   - Nova hiçbir şekilde Burp Suite'i başlatmaz veya durdurmaz; `NOVA_MANAGED` modu modellenmiş ancak devre dışı bırakılmıştır (`DISABLED` / `NOT_VERIFIED`).
2. **Localhost Proxy Baypasının Önlenmesi:**
   - Standart Python `urllib` kütüphanesinin loopback adreslerini (`127.0.0.1`, `localhost`) proxy dışına çıkarma kusuru (`NO_PROXY` davranışı) engellenmiştir.
   - Kali içi kontrollü istemci (`bugbounty_ai/guest/burp_client.py`), doğrudan `127.0.0.1:8080` soketine TCP bağlantısı açar ve absolute-form HTTP isteği (`GET http://...`) gönderir.
   - Doğrudan bağlantıya düşme (fallback) kesinlikle yasaklanmıştır; Burp kapalıysa istek fail-closed reddedilir.
3. **Soket Inode Çapraz Doğrulaması:**
   - Yalnızca 8080 portunun açık olması yetersizdir; `/proc/<pid>/fd` altındaki soket inode'ları ile `/proc/net/tcp` dinleyicisi eşleştirilerek, dinleyicinin `metehan` kullanıcısına ait Burp JVM sürecine ait olduğu doğrulanır.
4. **Katı İstek Zarfı ve Kanonik Bütünlük Bağı (Canonical Contract Hash / Integrity-Bound):**
   - Tüm istekler deterministik kanonik JSON serileştirmesi ve SHA-256 `contract_hash` ile bütünlük-bağlı (integrity-bound / hash-bound) hale getirilir. Asimetrik imza veya MAC kullanılmadığı için kriptografik terminoloji dürüstçe "canonical contract hash" olarak tanımlanmıştır.
   - Çifte doğrulama: Host kanonik sözleşme özetini bağlar, Kali içindeki istemci çalıştırmadan önce `contract_hash` ve geçerlilik süresini (`expires_at`) doğrular.
5. **Gözlemlenen Gerçekler vs Çıkarımlar:**
   - Raporlama; CANLI GÖZLEMLENEN, YAPILANDIRMADA GÖZLEMLENEN ve BEKLENEN / HENÜZ DOĞRULANMAMIŞ gerçekleri açıkça ayırır.

**Canlı Kabul Doğrulama Sonuçları (Final Live Acceptance):**
1. **Canlı Dinleyici ve Süreç Kimliği Doğrulaması:**
   - Kali içi Burp süreci: PID `1496286`, kullanıcı `metehan` (UID 1000, GID 1000).
   - Komut satırı: `java -jar /usr/share/burpsuite/burpsuite.jar --suppress-jre-check --disable-check-for-updates-dialog`.
   - GUI display bağlantısı: `DISPLAY=:0`.
   - Dinleyici: `127.0.0.1:8080` (IPv4-mapped `::ffff:127.0.0.1:8080` üzerinden loopback-only; `0.0.0.0` veya dış ağa açık değil).
   - Soket Inode Eşleşmesi: Soket inode `2928988`, doğrudan Burp PID `1496286` dosya tanımlayıcılarına (`/proc/1496286/fd`) ait.
   - REST API: Devre dışı / yapılandırılmamış.
2. **Negatif Kontrol (Localhost Proxy Baypasının Önlenmesi):**
   - Kapalı/ulaşılamaz proxy portuna (58080) yönlendirilen istek anında `PROXY_UNAVAILABLE` ile fail-closed çökmüştür.
   - Doğrudan döngü fikstürüne 0 istek gitmiş, fallback engellenmiştir.
3. **Üretim Yolu Uçtan Uca Yürütme (Production Path Execution):**
   - Tam üretim hattı: `ResearchSession` -> `ExperimentRunner` -> 7 kanonik kapı -> `BurpControlledExecutor` -> `KaliGuestBurpTransport` -> `KaliGuestSupervisorClient` -> `nova-burp-client` -> Gerçek Kali Burp `127.0.0.1:8080` -> Misafir döngü fikstürü.
   - Sonuç: `HTTP 200` (`NOVA_BURP_ACCEPTANCE_OK`), tam 1 supervisor işi tamamlandı (`COMPLETED`), 1 gözlem (`observations`) kaydedildi, 1 kapı izni tüketildi, 0 bulgu uyduruldu, SQLite'ta 0 yetkilendirme başlığı veya çerez sızdı.
4. **Yönlendirme Güvenliği (Redirect Escape Prevention):**
   - Fikstürün döndürdüğü `HTTP 302` yanıtı otomatik olarak takip edilmemiş (`REDIRECT_NOT_FOLLOWED`), `Location` başlığı yalnızca gözlem verisi olarak yakalanmış, izin verilmeyen hedefe 0 istek gitmiştir.
5. **Test Sonrası Hijyen ve Değişmezlik (Post-Test Hygiene & Invariance):**
   - Burp Suite Kali içinde kesintisiz çalışır durumda bırakılmıştır (PID `1496286`).
   - Sızan / artık süreç sayısı: Tam olarak 0 (host ve guest).
   - SQLite veritabanı: Tam olarak 24 uygulama tablosu (25 toplam), Şema Sürümü 15.
   - Test sonuçları: 36 mock/sözleşme testi, 6 canlı kabul testi, 0 atlanan, 0 başarısız, toplam 42 geçti (exit code 0).

**Nihai Yetki ve Entegrasyon Statüsü:**
```text
KALI BURP INSTALLATION: VERIFIED
REAL KALI BURP LISTENER: VERIFIED
REAL KALI BURP PROXY DATA PLANE: VERIFIED
REAL KALI BURP INTEGRATION: VERIFIED FOR OBSERVE.RESPONSE ONLY
BURP CONTROL API: NOT VERIFIED / DISABLED
NOVA-MANAGED BURP LIFECYCLE: DISABLED / NOT VERIFIED
ACTIVE SCANNING: NOT IMPLEMENTED
STEP 34C REAL DESKTOP ACCEPTANCE: VERIFIED & FROZEN
STEP 35B: NOT STARTED
```

---

## 2026-09-25 — Step 34C: Native Kali Viewer Remediation, Control Plane Hardening, and Formal Acceptance (FROZEN)

**Bağlam:**
Nova masaüstü kabuğu (Tauri v2) ile arka uç Python motoru arasında canlı Kali Linux masaüstü gözlem penceresinin açılması, kimlik doğrulama el sıkışması ve insan kontrol düzleminin (`PAUSE`, `RESUME`, `STOP`, `EMERGENCY STOP`, `Close Console`) paketlenmiş `.app` ortamında uçtan uca kabul testi gerçekleştirilmiştir. İnsan operatörün fiziksel testleri ve otomatik test kanıtlarıyla Step 34C üzerindeki üç kabul engelleyicisi (`blockers`) başarıyla çözülmüş ve doğrulanmıştır.

**Çözülen Engelleyiciler ve Temel Mimarî Kararlar:**

1. **Engelleyici 1 (Tauri Komut Bağlantısı ve Yaşam Döngüsü):**
   - Ön uçtaki statik bildirim stub'ı kaldırılarak `open_kali_view` Tauri komutu, `/api/research/{session_id}/viewer/start` ve `close` arka uç uçnoktalarıyla tam olarak bağlanmıştır.

2. **Engelleyici 2 (Eşzamansız Komut ve Yetenekler Uyumu):**
   - Senkron `mpsc` bloklaması yerine `tokio::sync::oneshot` ve `tokio::time::timeout` ile asenkron `open_kali_view_impl` mimarisine geçilmiştir. WebKit olay döngüsünün kilitlenmesi engellenmiştir.
   - `kali-viewer.json` yetenek dosyası Tauri v2 WHATWG URLPattern kurallarına (`http://127.0.0.1:*`, `/*`, `/**`), `webviews: ["kali-view-*"]` seçicisine ve `core:default` iznine kavuşturulmuştur.
   - Durum makinesi (`ViewerState`) ve 50ms Cocoa pencere temizleme gecikmesiyle kapanan/zaman aşımına uğrayan pencerelerin yeniden denenmesi (`retry`) güvenceye alınmıştır.

3. **Engelleyici 3 (macOS WKWebView Kontrol Düzlemi Düzeltmesi):**
   - **`confirm()` Kusuru:** macOS WKWebView varsayılan olarak `WKUIDelegate` olmaksızın `window.confirm()` çağrılarında sessizce `false` döndürür. Bu nedenle yerel tarayıcı `confirm()` bağımlılığı tamamen kaldırılmış; saf HTML/CSS `#confirm-modal` pencere-içi diyalog ve EMERGENCY STOP için iki aşamalı çift onay akışı getirilmiştir.
   - **`window.close()` Kusuru:** WebKit, komut dosyasıyla açılmamış pencerelerde `window.close()` çağrısını yoksayar. "Close Console" tıklandığında ön uçtan ana uygulamaya hedeflenmiş `NOVA_VIEWER_REQUEST_CLOSE` Tauri olayı yayımlanmakta, Rust dinleyicisi oturumu iptal ederek pencereyi `window.destroy()` ile kapatmaktadır.
   - **Durum Makinesi Kısıtları:** `CREATED` durumunda `STOPPING` geçişi yasak olduğundan UI'da `PAUSE`, `RESUME` ve `STOP` butonları devre dışı bırakılmış; kullanıcıya açıklayıcı araç ipucu sunulmuştur. `EMERGENCY_SOURCES` gereği `EMERGENCY STOP` ve `Close Console` her durumda aktiftir.
   - **Soket Kapanış Yarışı (Socket Shutdown Race):** `/api/control/emergency_stop` ve `/api/viewer/close` uçnoktalarında HTTP yanıt başlıkları ve gövdesi `self.wfile.flush()` ile tamamen istemciye iletilmeden sunucu kapatma işlemi başlatılmamakta, sunucu kapatma işlemi arka planda 500ms gecikmeyle yürütülmektedir.
   - **Denetim İzi Eşzamanlılık Kilidi:** Çok iş parçacıklı HTTP isteklerinde denetim zincirinin dallanmasını önlemek amacıyla `AuditLog.record` metodu `threading.Lock()` ile korunmuştur.

4. **Doğrulama ve Regresyon Sonuçları:**
   - Step 34C Kontroller Test Paketi (`test_step34c_viewer_controls.py`): `12 passed`, `0 failed`, `0 skipped`.
   - Step 34C Pencere Mimarisi Paketi (`test_step34c_viewer_window.py`): `20 passed`, `0 failed`, `0 skipped`.
   - Step 34C Engelleyici Paketi (`test_step34c_blockers.py`): `21 passed`, `0 failed`, `0 skipped`.
   - Step 34C Canlı Masaüstü Paketi (`test_live_kali_desktop_34c.py`): `34 passed`, `0 failed`, `0 skipped`.
   - Step 34A Gerçek Kali Entegrasyon Paketi (`test_real_kali_integration_34a.py`): `46 passed`, `0 failed`, `0 skipped`.
   - Step 34B Kali Supervisor Paketi (`test_kali_supervisor_34b.py`): `36 passed`, `0 failed`, `0 skipped`.
   - Masaüstü MVP Paketleri (`test_desktop_integration_mvp_8.py`, `test_desktop_ui_mvp_7.py`): `187 passed`, `0 failed`, `0 skipped`.
   - Step 35A-R Paketi (Donmuş): `48 unit/policy passed`, `5 live passed`.
   - Rust Birim Testleri: `5 passed`, `0 warnings`.
   - TypeScript Derlemesi (`npm run build:ts`): `0 error`.
   - Resmi 17 Dosyalık Step 22-35A-R Regresyon Paketi: **`655 passed`**, `0 failed`, `0 skipped` (10m 08s, exit code 0).
   - Veritabanı ve Süreç Hijyeni: 24 uygulama tablosu (25 toplam), Şema Sürümü 15, 0 sızan süreç, Burp Suite (PID 1496286, 127.0.0.1:8080) kesintisiz korunmuştur.

**Nihai Statü:**
```text
STEP 34C: FROZEN
STEP 35A-R: FROZEN
STEP 35B: PENDING IMPLEMENTATION PLAN APPROVAL
```
