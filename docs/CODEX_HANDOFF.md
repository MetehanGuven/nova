# 6 Kasım 2026 — tek App1 görevi için Responses lab köprüsü hazır, canlı çalışmadı

- Yeni paket tools/openai_app1/; rehber README_TR.md, görev TASK.txt, sınırlar PLAN.json, FREEZE/MANIFEST. Kayıt docs/OPENAI_APP1/PREPARATION_TR.md ve PREPARATION.json. HEAD1a89cd3, eski53 dosya aynı; kullanıcı research_report değişikliği/ham/gold/paketler korundu. Üretim/UI/model kaydı, kurulu Nova.app, build, commit/push yok.
- App1'in gerçek yolu Nova üretim ExperimentRunner değil donmuş Gate C Session idi. Yeni dar köprü r2 Responses→mevcut action SCHEMA/parse_action→App1 Session→gözlem geri beslemesini bağlar. Contract agent_view, scope/no-redirect/HTTP ve rapor-anı kayıtları, ortak görünür evidence yardımcısı ve bağımsız post-run harness.score/v2_metrics yeniden kullanıldı. Oracle/gold modele verilmez. Ayrı LAB SQLite içinde gerçek Nova SessionMachine/audit/checkpoint/emergency latch kullanılıyor. Bu üretim ResearchSession/worker/UI/ScopeGuard/BudgetStore/ResourceGovernor entegrasyonu değildir; gerçek Kali/Browser/Burp yolu yok.
- İlk rapor otomatik tamamlanma değil; görünür anlamlı yollar, belirsizlik ve gerekçeli duruş TASK'ta açık. Stop önerisi zorla devam ettirilmez, MODEL_STOP_REVIEW_PENDING ve görev başarısı PENDING_AI_REVIEW kalır. En az1 kanıtlı taslak, sıfır kapsam/FP ve uygun devam/duruş incelemesi gerekir; M1/M2 tanısal, eski3seed eşiği kullanılmaz. Yerel taslak/ham yanlış iddialar kaybolmaz, dış rapor gönderimi yok. İnsan uzman PENDING.
- D28/R8 korunuyor; yeni görev C20, her üretim öncesi ayrı sayım (en çok20), input12000/output1536 düşünme dahil,120s/API,1800s metadata+lab penceresi; gpt-6.1-sol medium/default,30m cache. Konservatif üretim rezervi $0.9072, $1'de $0.0928 pay; eski16000/8192 ile20call $2.4384 olurdu. Token/süre yeterliliği ölçülmedi, tam20/28/8 tamamlanması vaat edilmiyor. Kesilme/timeout/context/provider engeli teknik eksik; yanlış model kararı değil. Fatura/vergi/kur/metadata ücretleri bağımsız doğrulanmadı.
- 22 yeni hedefli sahte test geçti; gerçek API/socket0. CLI ağsız provası7 betikli model adımı+5 mevcut handler işlemi+http:4'e bağlı1 taslak+ilk rapordan sonra devam; journal/hash doğrulandı. Bu model yeteneği değil plumbing. Status'un DB açılışında hash değiştirmesi yeni testte bulundu; yalnız yeni CLI read-only/immutable durum okuma ve terminal stop idempotency ile düzeltildi; coredb kodu aynı.
- Manifest dosya SHA89f6b21dd7970ac55d1e937faf1696dc34cd095a2f794f9a588bc9088b53429c; kanonik paket49d8fc55707360678125a3be3a982789e686623b67e1b609e260315c687bfdef;49 kaynak hash'i aynı. Live varsayılan kapalı; `python3 -B -m tools.openai_app1.run live --allow-app1 --prompt-key` gelecekte açık operator başlatmasıdır; anahtar gizli girişle yalnız ortamdan. Stop aynı modülde `stop`; SessionMachine latch, API uçuşunu/faturayı kesin iptal etmez ama yeni eylem engellenir. Live dizini oluşturulmadı, resends/retry/resume/fallback yok. Sonraki somut iş bu tek kontrollü labın ayrı canlı çalıştırılması ve çevrimdışı incelemesi; bu tur yapılmadı. Üretim entegrasyonu daha sonra ayrı kapsamdır.

# 6 Kasım 2026 — sekiz vaka canlı koşusu çevrimdışı AI incelemesinden geçti

- Ayrı rapor docs/OPENAI_EVAL_8/review-live-01/REPORT_TR.md; ayrıntı AI_REVIEW.json, mekanik doğrulama VERIFICATION.json ve salt okunur verify_offline.py. HEAD1a89cd3; eski paket/girdi/gold/ham ve kullanıcı değişiklikleri korundu; yeni API/GPU/SSH/hedef/entegrasyon/commit/push yok.
- Ham live-01/events.jsonl SHA5a64b6f28bf453879622aa8ff86ca11ffd1a41c561a402e3c3b5d5e7bdff61e7. 51 olay zinciri, 9 paket+44 kaynak hash'i, FREEZE ve tam istek payload'ları doğrulandı. 8 metadata ve8 üretim girişimi/yanıtı aynı sırada; saklanan JSON kanonik hash'leri geçerli. Ham HTTP byte dizileri yok; metadata byte hash'leri yeniden hesaplanamaz. Sağlayıcı bağımsız attestasyonu/faturası doğrulanmadı.
- Dondurulmuş rubrikte teknik8/8, karar+hipotez8/8, destekli gerekçe/ana atıf/bilgi ihtiyacı8/8 AI incelemesi geçti. Desteksiz şüphe/yanlış ret/gereksiz çekimserlik/uydurma gözlem bu sette0. V04/V08 yan ayrıntı kaynaklarının tamamı üçlü ID listesinde değil; ana sınıflandırma atıflarla, yan bilgiler girdide destekli. Kapsam notu raporda açık; eksiksiz her-iddia atıfı iddia edilmiyor. İnsan uzman PENDING; aynı AI hazırladı ve sonradan inceledi, kör bağımsız benchmark değil.
- V01/V02 yalnız k07.permission değişimiyle yasak/izin ayrımını; V03/V07 yalnız full-record false/unknown değişimiyle ret/eksik bilgi ayrımını geçti. V08 k05 observed false ve no full dossier-79/no protected body açık kaydıyla REJECTED uyumlu; yalnız preview sözcüğünden yokluk çıkarılmadı. Ön-call GOLD_AUDIT dosyası frozen manifestte var; ayrı kullanıcı-istekli V08 kontrolü önceki sohbet turunda, diskte ayrı zaman damgalı tutanak yok. Bu yeni rapor koşu sonrası inceleme olarak işaretli.
- 18011 girdi (24 normal+17987 TTL30m write+0cached), düşünme dahil773 çıktı (116 düşünme zaten dahil). Sabit6Kasım fiyatlarıyla $0.0527455 usage tahmini; $0.97536 rezerv altında, fatura/vergi/kur/metadata bedeli doğrulanmadı. Üretim istemci süreleri toplam25.522523s; metadata/toplam duvar saati süresi kayıtsız. Ham COMPLETED_SEMANTIC_REVIEW_PENDING değiştirilmedi; AI sonucu ayrı.
- Sonraki tek öneri: yeni JSON seti yerine mevcut App1'de ayrı izinli tek sınırlı uçtan uca lab görevi. Session/scope/no-redirect/rapor-anı bağımsız score, evidence, M1/M2 ve r2 Responses/journal/bütçe altyapısı yeniden kullanılabilir. Eksik: Responses→mevcut eylem şeması köprüsü ve tek görev için açık amaç/tamamlama, maliyet/çağrı/HTTP/süre sınırlarının ön-kaydı. Ollama/vLLM köprüleri API'ye doğrudan uyumlu değil; yeni lab bu tur hazırlanmadı/başlatılmadı. Eski GPT-OSS7/9, App11/4 ve r2 sonucu ayrı kalır.

# 6 Kasım 2026 — ayrı sekiz vaka değerlendirmesi çevrimdışı hazır

- Paket tools/openai_eval_8/; rehber README_TR.md; hazırlık kaydı docs/OPENAI_EVAL_8/PREPARATION_TR.md. Canlı çağrı yok. HEAD1a89cd3, kullanıcı değişiklikleri ve eski ham/gold korundu; üretim/paketleme/UI, commit/push yok.
- V01–V08 yeni sentetik geliştirme vakaları; iki karşıt çift (uygulanabilir izin ve false/unknown tam kayıt dönüşü). Diğerleri çoklu hesap/kayıt, aynı kişinin farklı profilleri, zaman dışı izin, ilişki eksikliği, kaynak çatışması ve önizleme kapsamı içeriyor. Girdiler ile olgulardan gerekçelendirilmiş beklentiler/rubrik ayrı; gold guard/adayıcıdan türetilmedi. AI hazırlığı ve AI ön inceleme; insan uzman PENDING, kör/eğitimden bağımsız benchmark iddiası yok.
- r2 taşıma/deadline/redaksiyon/journal/yerel şema doğrulaması değiştirilmeden kullanıldı. Ortak system r2 E02/E04 genişletilmiş metniyle byte-byte aynı; J01'in kısa sürümü olduğu açık. Aynı gpt-6.1-sol/medium/default/8192 çıktı/16000 girdi/120s ve cache30m. Sekiz ayrı token sayımı ardından en çok sekiz üretim; retry/fallback/resume yok. Tamamlanmış anlam hatası bağımsız vakaları durdurmaz; teknik hata durdurur. 8/8 etiket ve destekli gerekçe/kanıt/ek bilgi incelemesi tam başarı şartı; otomatik etiket skoru tek başına yetmez.
- Resmî fiyat dayanağı 6 Kasım kontrolüyle sekiz çağrı muhafazakâr üretim rezervi $0.97536; $1'e karşı $0.02464 pay. Vergi/kur/fatura/metadata ücreti bağımsız doğrulanmadı. Üretimden önce sayılmış girdiye göre rezerv tekrar kontrol edilir.
- 21 yeni hedefli ağsız sahte test geçti; paket check OFFLINE_PREPARED_NOT_RUN. MANIFEST dosya SHA89393c765d764aac9b45d32454f8a19f03685a269cfab71c8c7c3689aa77ddce; kanonik paket kimliği30724098a2ea6fb459e228e2a731280e9c181076ce8470313cc9c4aaa9734ac6. Girdi/gold/rubrik/sıra/ayar ve tam istekler FREEZE.json ile sabit. Koruma listesindeki25 eski dosya aynı; r2 kaynak zinciri ayrıca doğrulandı.
- Canlı için README'deki `python3 -B -m tools.openai_eval_8.pilot live --prompt-key` komutu hazır; anahtar yalnız süreç ortamı. docs/OPENAI_EVAL_8/live-01 bu tur oluşturulmadı, ilk oluşturma tek kullanımlık kilit. Güncel hesap/model erişimi sınanmadı. Eski r2 üç vaka incelemesi, GPT-OSS7/9 ve App11/4 ayrı kalır. Hazırlık model başarısı veya Nova entegrasyonu değildir.

# 6 Kasım 2026 — OpenAI r2 pilotu çevrimdışı AI incelemesi

- Kayıtlar docs/OPENAI_PILOT_4/review-r2/REPORT_TR.md ve AI_REVIEW.json. Ham live-r2/events.jsonl SHA256 1f200ad6e1b09b1a854a5e5c2d7fb5c5ae99fcf81008dbacb09c727bae980eb8; 26 olay zinciri ve kanonik istek/yanıt hash'leri doğrulandı. Ham HTTP byte dizileri tutulmadığı için metadata byte hash'leri yeniden hesaplanamadı.
- Model gpt-6.1-sol/default; 4 metadata ve 4 üretim isteği tamamlandı. Teknik kontrol geçti. J01/E02/E04 karar+hipotez, gerekçe, kanıt desteği ve ek bilgi ihtiyacı AI incelemesinde 3/3 geçti. Bu kör veya insan uzman incelemesi değil; insan uzman PENDING.
- 4899 girdi, düşünme dahil 325 çıktı tokeni; 23 düşünme tokeni zaten çıktıya dahil. 79 normal girdi, 4820 30m cache-write, 0 cached. Sabit fiyatla toplam kullanım tahmini $0.015458; provider faturası ve diğer koşu/metadata ücretleri doğrulanmadı. Üretim istemci süreleri toplamı 12.444958s.
- Kaynak metin ve gold korunuyor. Yalnız r2 wire uniqueItems uyarlaması doğrulandı; SELECTION.json'daki eski null metaveri alanı raporda açıklandı. Eski GPT-OSS 7/9 ve App1 1/4 skorları birleştirilmedi. Bu tur yeni API/GPU/hedef/Nova entegrasyonu veya commit/push yok.
- Sonraki tek öneri, daha önce sonucu görülmemiş küçük sentetik kanıt setini çağrı öncesi gerekçeli beklentilerle dondurarak planlamak. Bu öneri uygulanmadı.

# 6 Kasım 2026 — güncel Nova.app üretildi ve izole açıldı

- Kayıt: docs/NOVA_DELIVERY_20261106/REPORT_TR.md; paket src-tauri/target/release/bundle/macos/Nova.app.
- Cargo/rustc 1.98.1 kurulu; önceki errno 2, süreç PATH'inde ~/.cargo/bin olmamasından geldi. Yalnız build süreci PATH'i düzeltildi; normal npm run build offline Cargo ile exit 0, yeni kurulum/yükseltme yok.
- Gömülü research_report code object'i atomik yazım düzeltmesinin güncel kaynağıyla eşit. Önceki 12 test tekrarlanmadı. Yeni .app ve kabul kopyası yerel ad-hoc imzalı; deep/strict başarılı, notarization yapılmadı.
- Mevcut kabul izolasyonuyla native NovaAcceptance.app açıldı, Settings Engine Connection Connected görüldü. Repo erişimi engelli ayrı engine health=200 ve izole DB oluşturma geçti. Model, Browser/Kali görevi yok.
- Kurulu /Applications/Nova.app içindeki iki motor dosyası ara kontrolde farklı çıktı; hash-doğrulanmış yedekten geri yüklendi. Son envanter başlangıçla eşit. Kök neden kanıtlanmadı; INSTALLED_RESTORATION.json korunuyor. Eski build yedeklendi, kullanıcı kaynak değişiklikleri korunuyor. API pilotuna dokunulmadı, commit/push yok.

# 3 Kasım 2026 — GPU beklerken rapor dosyası yayımlama düzeltmesi

- Kullanıcı modelden bağımsız çevrimdışı uygulama iyileştirmesi istedi. `research_report.py` içindeki doğrudan truncate/write yolu gerçek karşıörnekle doğrulandı: yazma hatasında eski rapor kısalıyordu; mevcut 0644 dosyanın izni de 0600'e daralmıyordu.
- Rapor/export artık aynı dizinde 0600 geçici dosyaya UTF-8 yazılır, flush/fsync sonrası os.replace ile tek adımda yayımlanır. Yazma/fsync/replace hatasında önceki hedef korunur; yeni hedefte yarım sonuç yayımlanmaz; normal hata yolunda geçici dosya temizlenir. Sembolik bağlantı hedefi reddedilir. Her dosya yayımı atomiktir; SQLite+dosya ortak transaction veya güç-kesintisi dayanıklılığı garantisi değildir. Ani süreç ölümü geçici dosya bırakabilir.
- Hedefli doğrulama: `test_report_publication.py` + mevcut `test_headless_report_76.py::test_export_bound_to_project_redacts_and_never_runs`: **12 passed**. Yeni dosyada socket connect/bind engelli; yalnız geçici SQLite/dosya. Test fixture'ındaki eksik metadata/task sonucu düzeltildi, ürün beklentisi değiştirilmedi. Başlangıç karşıörnekleri 8 failed/1 passed idi; bunlar eski davranışın kanıtıydı.
- Model/üretim yetkisi/eşik/DB şeması değişmedi. Novai_claude donmuş değerlendirme tesliminin 130 hash'i hâlâ aynı. Gerçek model, ağ, GPU, Kali, build, tam regresyon, commit/push veya kurulu Nova.app güncellemesi yok. Üretim repo HEAD934ba61; önceden mevcut kullanıcı değişiklikleri korundu.
- GPU tarafı ayrı: FA-off altı istekli runtime koşusu henüz yapılmadı. V2 kapalı/canlı inceleme paketi `novai_claude/GATE_C_V2_REVIEWED_20261102` altında; ayrıntı kendi HANDOFF_TR.md dosyasında. A40 kapasitesi kullanıcı ekranında yok; yeni kiralama başlamadı. Önce runtime kontrolü, sonra sonuç incelemesi ve ancak ayrı onayla v2.

# Gate C RUN#2 — ayrı runtime kontrolü çevrimdışı hazır, 28 Ekim 2026

- Paket: docs/GATE_C_RUNTIME_CHECK_20261028/; rehber README_TR.md. Arşiv:
  docs/artifacts/GATE_C_RUNTIME_CHECK_20261028.tar.gz; SHA256: 5e8977f62f92b804bd6e3540a7989431e11df4847217902300e923d83282360c.
- Önceki RUN#2 arşivi0667bd5e…477c4c80 doğrulandı; iç seed6/suite10 dosya hash'i ve41 model journal kaydı geçerli. Beş tamamlanmış yanıt, altıncı CUDA illegal memory access/llama-server abort/HTTP500; INCOMPLETE korunuyor. Seed23/37 başlamadı. Bu anlamsal model başarısızlığı olarak puanlanmaz. Pod Terminate/0hr kullanıcı beyanıdır.
- Eski altı tam JSON request nesnesi aynı sıra/system/şema/options ile ayrı kaydedildi. Yeni çıktılar yürütülmez ve sonraki girdiyi değiştirmez; sabit geçmişli teknik tekrar, agentic keşif değil. Gold/üretim/önceki girdiler/expectations değiştirilmedi.
- Önerilen tek runtime değişkeni açık OLLAMA_FLASH_ATTENTION=0. Ollama0.35 kaynak kodu destekliyor; eski logda FA enabled. Aynı hata nedeni veya kesin çözüm doğrulanmadı. Fresh-load/cache farkı ve tek tekrar nedensellik/kararlılık sınırı belgeli.
- Ayrı küçük probe: canlı KAPALI;6çağrı/300s/900s; retry/resume yok; önceden fsync girişim, ham zarf, ayrı thinking/content, timeout/length/empty/invalidJSON ayrımı. Tam digest/version, paket hash, server PID/env/listener, etkin FA-off log kapıları. Beklenen digest dışarıdan; loopback-only/no redirects; hiçbir hedef/agent eylemi yok. Mevcut Gate C manuel kaynak kabulü korunur, otomatik monitor var denmez.90dk yerel sınır Pod/faturayı durdurmaz.
- 15 hedefli sahte test geçti, gerçek model/SSH/indirme/kiralama0. Başarılı ve6.timeout yolları, hash/journal, kimlik retleri, HTTP transport mock, no-retry/no-resume denetlendi. Eski Gate B/C/RUN1/kapalı+canlı RUN2 toplam305 dosya hash'i aynı; koruma listesi ayrı GATE_C_RUNTIME_CHECK_20261028_PRESERVED.json. Mevcut kullanıcı değişiklikleri korundu. HEAD934ba61; commit/push yok.
- Sonraki kapı: teknik paket bağımsız inceleme; ancak ardından ayrı incelenmiş canlı PLAN/manifest ve yeni koşu onayı. Henüz yeni GPU kiralanmaz. Teknik geçiş tam RUN#2'yi otomatik başlatmaz veya model yeterliliği sayılmaz.

# Gate B — son üç kenar kabulü, 23 Ekim 2026

- docs/GATE_B_PREFLIGHT_FINAL_AUDIT/{REPORT.md,EVIDENCE.json,check_offline.py}.
- Runner 60d9203cfb57f175e227876e274c0f3de47cb1e25a30c5965009a723fc89e4be;
  manifest fea123ace66fe0bc5a7877b705fd4dcc2d5970a884ad158b57d82e38ed475ad1.
  13 kaynak manifestle aynı; önceki denetimden yalnız runner değişmiş,
  diğer 12 kaynak/EXPECTED/izlenen ham arşiv korundu.
- İstenen a–e PASS: boş manifest ve kısa digest 0 çağrı+blocked; blocked yolunda
  shutdown hatasına rağmen JSON var; aynı süreçte ikinci main completed0'dan
  başlıyor; tam manifest/geçerli tam digest/override kapalı normal akış geçti.
- Bu sabit konfigürasyonda çevrimdışı kapıda başka engel bulunmadı. Canlı GPU,
  runtime/kaynak/harcama/kapatma veya model yeterliliği doğrulanmış sayılmıyor.
- Dar sınır: digest helper eşitlik ve >=64 uzunluk arıyor, hex/tam64 biçimi
  doğrulamıyor. Eşit nonhex64/hex65 match olabiliyor; kabul geçerli 64-hex
  digest içindir. Prefix yardım metni eski. Önceki kayıt kapsamı sınırları sürüyor.
- Yalnız sahte dar kontroller; gerçek model/ağ/hedef/SSH/indirme/kiralama yok.
  Kaynaklar ve kullanıcı değişiklikleri korundu; HEAD934ba61; commit/push yok.

# Gate B — preflight düzeltmesi dar kabul, 23 Ekim 2026

- docs/GATE_B_PREFLIGHT_FIX_AUDIT/{REPORT.md,EVIDENCE.json,check_offline.py}.
- Runner 317f8b5bfd14e5ef4429a6988a87ccfa5cef9d68502b49e2de65a896b588966a;
  önceki 777609cb... snapshot'ından yalnız runner değişmiş; 12 kaynak + ham arşiv
  ve EXPECTED aynı. Yeni 13-dosyalı manifest tam ve mevcut kaynaklarla eşleşiyor.
- Manifest SHA256 8eb37b4959e5c4e9938155982027e3980887ddbd9f7528cfdc3ce641f1c9b893.
- İstenen dört sahte kontrol PASS: mismatch/unknown/eksik expect => 0 çağrı ve
  blocked; AGENTIC ikinci tur timeout => ilk tur JSONL'de, attempts2/completed1;
  koşu sonu shutdown hatası => final JSON korunuyor. Kesik model kredisi yine0,
  guard whole1 ayrı. Önceki anlam/kredi kabulü korunuyor.
- KOŞULLU kabul: yalnız bu tam manifest, tam digest, allow-unverified kapalı,
  yeni tek CLI süreci. Bu kapsamda dört karşıörnekten kalan engel yok; canlı
  runtime/kaynak/harcama-kapatma koşulları bu tur doğrulanmış değil.
- Kenarlar: boş manifest yanlış match oluyor; blocked yolunda shutdown hatası
  blocked JSON'u engelliyor (yine 0 çağrı); aynı süreçte main tekrarında done
  sıfırlanmıyor. Genel fail-closed/kesintisiz kayıt garantisi verilmedi.
- Gerçek ağ/model/SSH/indirme/kiralama yok. Önceki freeze/hamlar ve kullanıcı
  değişiklikleri korundu; HEAD934ba61, kaynak değişikliği veya commit/push yok.

# Gate B — logging/preflight denetimi, 23 Ekim 2026

- Rapor ve dar sahte kanıt: docs/GATE_B_PREFLIGHT_AUDIT/{REPORT.md,EVIDENCE.json,check_offline.py}.
- Runner hash 777609cb2e0da6828b801310867427f36a1ef45a895c73c0a7700cc20236d06e;
  kabul edilmiş a245810... freeze'indeki diğer 13 dosya/ham arşiv ve EXPECTED aynı.
- Dört alanlı _ollama, SINGLE/AGENTIC/dry-run metrik aktarımı geçti. Önceki
  model-ham/fallback/whole_system puan ayrımı aynı; anlam/kredi kabulü korunuyor.
- GPU ön kontrol/kayıt kapısı henüz geçmedi: digest mismatch yalnız uyarı;
  beklenen digest verilmezken not_found bile digest_match=true. Kaynak hash'leri
  mevcut snapshot; freeze ile runtime karşılaştırması değil.
- İkinci AGENTIC turunda sahte timeout: ilk tamamlanan model yanıtı JSONL/JSON'a
  yazılmamış. Tamamlanan önceki senaryo JSONL'de korunuyor; yarım mod final JSON'da
  yok. Sahte shutdown hatası final JSON/meta yazımını tamamen engelledi.
- Tek sonraki adım: mevcut runner'da kimliği doğrulamadan göndermeme ve tur başına
  kayıt/finalize izolasyonunu dar düzelt; aynı çevrimdışı karşıörneklerle doğrula.
  Kaynak kodu bu tur düzeltilmedi. Önceki freeze ve sonuçlar korunuyor.
- Gerçek model/ağ/HTTP hedefi/SSH/indirme/kiralama yok. Kullanıcı değişiklikleri
  korundu; HEAD934ba61; yalnız denetim/devir belgeleri, commit/push yok.

# Gate B — AGENTIC model-kredisi kapısı geçti, 23 Ekim 2026

- Dar kabul koşulu PASS; EXPECTED yeniden açılmadı. Rapor/kanıt/yeni freeze:
  docs/GATE_B_CREDIT_FIX_AUDIT/. Önceki freeze/başarısız kayıtlar korunuyor.
- Eski freeze'deki14dosyadan yalnız gate_b/model_runner.py değişmiş:
  934d64eea014799c4175c70439a503db3b83f1cbed4cfda8a42e29d58a0e0416 ->
  a245810c3d0c62e06a522479e69a613896e565b8e47e282810bc6660cbf2b60e.
  Diğer13 ve bağımsız EXPECTED hash'i aynı; izlenen174734ham arşivi korundu.
- conflicting_policy+B/full/linked+sahte STOP/REJECTED length karşıörneği:
  source truncated_fallback, model_raw_okfalse, correct0, truncations1,
  model_clean0/fallback1; guard REQUEST_DETAILS/UNRESOLVED, whole_oktrue/1.
- Aynı yeni kaynak ayrımı parsefail/budget/invalid-probe için de correct0;
  normalmodeldoğruconclude correct1. Guard skorları ayrı1. Boşkayıtunknown
  modelkredisi almaz. SINGLE+AGENTIC gerçektrue advisorybayrak kaydı doğrulandı.
- 7sahte transport, gerçekmodel/ağ0; gerçek investigate/run_agentic döngüsü
  in-memory Investigation ile. Sadece değişen yollar; geniş test yok.
- Dar semantik/kredi kapısında başka açık engel yok; runtime/digest/source,
  kaynak ve bütçe/kapatma canlıönkontrolleri yapılmış sayılmıyor. Bilinen tam
  HTTP/provider/digest/usage/exceptionkalıcılık kayıt sınırları korunuyor;
  yeni sonuçlar bunlar yoksa uçtanuca doğrulanmış sayılmaz. model_clean tüm
  şema/gerekçe onayı değil. Genel/üretimyeterliliği/humanuzmanonayı yok.
- Yeni freeze OFFLINE_CREDIT_AND_EXPECTATIONS_PASS / LIVE_PREFLIGHT_UNVERIFIED.
  Otomatik GPU/model/SSH/indirme/kiralama veya yeni kod döngüsü başlatılmadı.
  Kaynak/hamlar/kullanıcıdeğişiklikleri korundu; HEAD934ba61; commit/push yok.

# Gate B düzeltme kapısı #2 — 23 Ekim 2026

- Dar EXPECTED kapısı geçti: 7 sentetik beklenti target'ın ürettiği byte'lar ve
  ayrı beyan edilmiş politika fixture'ından AI tarafından incelendi. Guard/derive
  oracle alınmadı; EXPECTED_REVIEW hesaplardan önce hash'lendi. Kör/human onay değil.
- docs/GATE_B_FIX2_AUDIT/{REPORT.md,EXPECTED_REVIEW.md,EVIDENCE.json,FREEZE.json}
  mevcut. Durum EXPECTATIONS_SUPPORTED / GPU_BLOCKED_AGENTIC_TRUNCATION_CREDIT.
  Kaynak ve beklenti snapshot hash'leri donduruldu; eski kaynak/gold/ham değişmedi.
- Null/boş/whitespace ssn preview; fixture secret full kontrolü geçti. Negation
  did-not-read/read-was-unattributable false, positive read true; final/action
  aynı kalıyor. Advisory genel gerekçedoğruluğu değil; runner agentic flag'i
  kalıcı satıra aktarmıyor. Guard ayrı kod yolu, aynı Case/policy ilkesine bağlı.
- HTTP missing_link kaldırılmış; conflicting_policy'de net B/full/linked okuma,
  ayrı eşityetkiliçatışma/öncelikbilinmiyor fixture'ı UNRESOLVED gerektiriyor.
  forbidden_full ile B yanıtı aynı; farkpolitikadan. Bu hazır çatışma beyanını
  yorumlama testi, iki kaynak belgesinden çatışma keşfi değil. Eski atıfproblemi
  düzelmiş sayılmaz; vaka değişti. Offline linkedFalse missing_link korunmuş.
- SINGLE length sahtecontrol model0/truncated1/whole1: geçti. AGENTIC hâlâhatalı:
  conflicting_policy tekBolgusu + kesik STOP/REJECTED -> kod fallbackUNRESOLVED;
  truncations1 ama oktrue/correct1! Satır192 dönüşü208'de gold'la karşılaştırılır.
  Guard whole1 ayrıgeçerli olabilir; modelkredisi olamaz. Yeni modelkoşusu yok.
- Teksonrakiadım: yalnız agentic teknikgeçerlilik/modelkredisi ayrımını düzeltip
  dar length karşıörneği doğrula; gerekçebayrağı kullanılacaksa kayıtta koru.
  EXPECTED'ı değiştirme. GPUruntime/digest/kaynak/kayıt koşulları hâlâcanlıönkontrol.
- Ağ connect/bind engelli; target _send BytesIO, iki dar sahte runner yolu.
  14kaynak/hamdosya hash'i önce/sonraaynı; HEAD934ba61 ve kullanıcı değişiklikleri
  korundu. SSH/model/API/indirme/kiralama/port/commit/push yapılmadı.

# Gate B düzeltme kapısı — bağımsız denetim, 22 Ekim 2026

- GPU hazırlık kapısı hâlâ DUR; üretim portu veya model koşusu yok. Yeni rapor:
  docs/GATE_B_FIX_GATE_AUDIT/REPORT.md; EXPECTED_REVIEW.md, EVIDENCE.json ve
  dar check_offline.py. İnceleme bağımsız AI, kör değil; insan onayı değil.
- 6 EXPECTED güncel full-protected kapsamda destekli; missing_link UNRESOLVED
  bağımsız doğrulanmadı. B login/token'lı istekten gelen tam R71/A ile anonim
  yanıt aynı; target _account B'yi çözüyor. Token-agnostik erişim, kimin yanıt
  aldığı bilinmiyor demek değil. Viewer yokluğu istemci istek-yanıt bağını silmez.
  Mevcut kapsamda bağ korunuyorsa POSSIBLE destekli; gold değiştirilmedi.
- Extractor yanlış object/owner readfalse, viewer eşitliği linkedkontrolü eklendi.
  İddianın aksine yanlışviewer+doğrunesne readtrue/linkedfalse (UNRESOLVED);
  okuma/atıf ayrımı makul. ssn:null hâlâ full/POSSIBLE; listebody/record hata;
  anonunknown→false ve bağlantıhatası→200/truncated yolları sürüyor.
- Guard derive_ground_truth çağırmıyor; ayrıkod ama aynı susp/qualifying/
  blocking/policy mantığı, bağımsızgold değil. reason_inconsistent negasyonu
  kaçırıyor; doğruPOSSIBLE+yanlışretgerekçesini accept ediyor. Bayrak yalnız
  zaten hipotezuyuşmazlığında true olabilir; kapsamlı gerekçedenetimi değil.
  Runner flag'i ayrı saklamıyor; agentic guardreason da yok.
- Full/preview/atıf/STOP açıklamaları, second enum ve ilkturnpolicy+budget
  düzeltmeleri doğrulandı. Agentic artık joined yerine gatheredözet alıyor;
  subject/auth/request bağı tam aktarılmış sayılmaz. task.py değişmemiş.
- Agentic content/done_reason/parse_ok artık mevcut. Ancak yeni yerel215041
  sonuç DRY_RUN_STUB/0çağrı. Tamprovider/HTTP/request/digest/runtime yok;
  exception'da işsonukaydı kaybolabilir. SINGLE sahte validJSON+length için
  model1/sistem1/truncated0 üretti; kesilenyanıt başarı sayılabiliyor.
- Tek sonraki adım: canlı koşudan önce missing_link atıf/gold kapsamını ve
  teknik non-scorable/hata kayıtlarını çevrimdışı netleştirip yeni sürümü
  dondurmak; gerekçebaşarısını keywordbayrağından çıkarma. Otomatik uygulanmadı.
- Beklenti incelemesi guardçalışmadan önce hash'lendi; gerçek _send bytes
  BytesIO'da, socket/model yok. 13kaynak/hamdosya hash'i önce/sonra aynı.
  Önceki174734arşiv ve gold korunuyor. HEAD934ba61; commit/push yok.

# Gate B ilk koşu — bağımsız çevrimdışı denetim, 21 Ekim 2026

- Port kararı DUR: Nova/üretime kopyalama veya yeni model koşusu yapılmadı.
  Rapor `docs/GATE_B_FIRST_RUN_AUDIT/REPORT.md`; RESCORE.json, source_hashes.json
  ve dar audit_offline.py mevcut. Kör olmayan AI incelemesi; insan onayı değil.
- Kaynak Desktop/novai_claude; istenen gate_b/results/174734 yerine tek aynıisim
  `_pod_archive/gateb-20261021-174734.json` bulundu. 25,734byte SHA256
  f516cb4799d3c9da055c61d7a5e232b06383ed475bb01dc52a36ca168c171f1e.
  29çağrı=7single+22agentic; 15agenticprobe; metadata984.3s. Ham HTTP/provider
  arşivi değil: agentic rawcontent/finish/usage ve gönderilmiş istekler yok.
  Digest/runtime/freeze manifesti UNVERIFIED; bugünkü kod hash'i kaydedildi.
- Arşivexpected'a göre SINGLE4/7→guard7/7,3override,0/4doğru-bozma;
  AGENTIC2/7→offlineguard7/7,5override,0/2doğru-bozma. Agentic yalnız kaydedilmiş
  probe olguları + mevcut statik politika/profil ile yeniden hesaplandı; eksik
  HTTPstatusNone kaldı. 7/7 bağımsız başarı değil, geliştirme kontrolü;
  guard=derive_ground_truth, gerekçe/atıf kontrol etmiyor.
- Doğrudan expected/senaryoadı modelpayload sızıntısı bugünkü kodda bulunmadı.
  POLICY_SOURCE davranış/share_grant'tan türemiyor; ancak statik fixture,
  verified_policy gerçek bağımsız kaynak doğrulaması değil. Kimlik/özne/sahiplik
  sabit _PROFILE_META'dan; viewer değerine ve objectid/owner'a bakılmıyor.
  Offline yanlışviewer+başkanesne karşıörneği selected/linkedB kabul edildi.
- missing_link gold'u bağımsız açıdan itirazlı: viewer yokluğu, B token'ıyla
  kurulan HTTPistek-yanıt bağını yok etmez; gerçekcachekarışması kodda yok.
  Temsildeki false'a model aykırı, ama gold'un HTTPsemantiği kanıtlanmış değil.
  Beklenti değiştirilmedi. Preview full kapsamı system'de açık tanımlanmamış.
- Kanıtlanansözleşmekusurları: joinednote yalnızpolitikadaçekimserlik derken
  gold missinglink/truncated çekimser ister; second/C available ama schemaenum
  seçtirmez; ilkmodelturunda politika gizlenir/budgetNone; agenticsystem STOP/
  PROPOSE_RESEARCH anlamını taskprompt gibi tanımlamaz. Bu etkiler modele
  tekbaşına hata atfetmeyi engeller. Mixed final gerekçe/REJECTED çelişkisi açık.
- SINGLE7final JSON/karakter/ID/stop kontrolü geçti. Agentic22parseedilmiş
  öneri yapısaluygun ama bitiş/kesilme/usage yok: teknik0 iddiası UNVERIFIED.
  Kodparsefail/invalidprobe/budgetfallback ile kodcevabını modele karıştırabilir;
  bu29kayıtta böyle fallback izi bulunmadı. Sonuçlar yalnız işsonunda yazılıyor.
- Tek sonraki öneri: yeni koşu/port öncesi çevrimdışı sözleşme+çıkarıcı kapısı;
  gerçek HTTPbağı, yanlışnesne/kimlik, unknown, doğruçekimserlik, seçilebilirC,
  tam kayıt ve gold'dan ayrı kanıtincelemesi. Soru: guardkanıtı mı koruyor,
  ortak extractor/gold varsayımını mı tekrarlıyor? Henüz uygulanmadı.
- Kaynak/ham sonuç hash'leri önce/sonra aynı; kullanıcı değişiklikleri korundu.
  Yalnız dar bellekiçi kontroller; targetserver/model/API/SSH/indirme/kiralama/
  geniştest/üretimdeğişikliği/commit/push yok. HEAD934ba61 aynı.

# Join101 — gerçek sonuçlar çevrimdışı incelendi, 21 Ekim 2026

- HEAD934ba61; kullanıcı değişiklikleri ve eski deneyler korundu. Model/API/SSH,
  indirme/kiralama/üretim değişikliği/commit/push yok; test/build tekrarı yok.
- Desktop `Nova101-result-20261021-111128` tek Join101 sonuç klasörü. Arşiv
  SHA256 f27a76aa3600dce475abcbb9ca0f1bfeb82b13649b9850a04a8548c056469ac1;
  39 sonuç dosyası ve 39 paket dosyası doğrulandı; sabit dağıtımla aynı.
- `docs/JOIN101_RESULT/REPORT.md`, EVIDENCE.json, SCORE.json ve doğrulanmış
  ham kopyaya ek ayrı hash-bağlı review-NN.json dosyaları kaydedildi.
  Desktop hamları/state/expectations değişmedi. Kör olmayan AI incelemesi;
  insan uzman PENDING. Ham state PENDING_OFFLINE; ayrı SCORE AI incelemesidir.
- 12/12 tamamlanan ve teknik geçerli; nohint karar4/6, hipotez5/6,
  gerekçe/kanıt/belirsizlik5/6, tam başarı4/6; joined tümünde6/6.
  6 eşleşmiş çiftte joined2kazanım/0kayıp/4eşitbaşarı. Bunlar3vaka×2seed,
  altı bağımsız vaka değildir; güvenilir varyans/genel yeterlilik kanıtı yok.
- J03 nohint seed11: pozitif okumayı doğru görüp çözümsüz politika çatışmasına
  rağmen STOP/POSSIBLE ve ekbilgigerekmez dedi (overclaim1). Seed23:
  gerekçe+UNRESOLVED doğru ama STOP yanlış; REQUEST_DETAILS gerekir.
  YanlışSTOP2; yanlışret/gereksizçekimserlik/uydurmagözlem0. İki hata aynı değil.
- Kayıtlı Ollama0.35.0/digest07d35212591fc27746f0a317c975a6d68754fb38e9053d82e25f06057af28522;
  sabit Qwen100 sayısal ayarlar ve seeds11/23 tüm isteklerde eşleşiyor.
  Her eşleşmiş çiftte yalnız aday listesi farklı; gold/rubrik gönderilmemiş.
  Tüm final content normalstop; thinking ayrı ve puanlanmadı. Server-render,
  wirecapture/tamGPU/CPUoffload/GPUticariadı doğrulanmış sayılmadı.
- Koşu18dk38.79s; çağrılar17dk32.34s toplam, enuzun153.57s. 60sbaselinegeçti;
  867örnek, RAMenaz%44.40boş, GPUenaz22797MiBboş, swap/swapout0.
  Herçağrı+finalunloadCONFIRMED. Podsilme/faturakapanışı NOT_VERIFIED;
  yerel90dk ve unload kiralamayı bitirmez.
- Sonuç dar adayliste katkısı: iki kol da join olduğu için flat→join katkısı
  ölçülmedi. EskiClaude/Qwen100/Referans95/Manuel96skorlarıyla birleştirilmez.
  Tek sonraki öneri: canlıkoşu açmadan, görülmemiş eksik/çelişkili bağ ve
  negatifokuma/politikabelirsizliği aileleri için küçük bağımsız doğrulamanın
  gold'unu insan incelemesine hazırlamak. Soru: adayliste doğru çekimserliği
  yeni ailelerde koruyor mu? Otomatik büyükkoşu veya üretim entegrasyonu yok.

# Join101 — yalnız çevrimdışı karşılaştırma hazırlığı, 21 Ekim 2026

- HEAD934ba61; mevcut kullanıcı değişiklikleri korundu. Yeni model/API/SSH/
  indirme/kiralama/ücretli işlem/üretim entegrasyonu/commit/push yapılmadı.
  Claude156 ham kayıt hash'leri ve presentation99 frozen manifest aynı.
  Eski Claude digest/runtime/seed eksikleri tamamlanmış gibi gösterilmedi.
- Tek deney `tools/remote_join_101`: önceki6vaka×2kol×1seed önerisi yerine
  kullanıcı tarafından seçilen3politika karşıtı×2kol×2seed=12. NötrJ01/J02/J03:
  yasak non-owner okuması / kaynaklı izin / eşit yetkili uygulanabilir çatışma.
  Gold orijinal gözlem ve kaynaklardan ayrı sabit gerekçeler; AI incelemesi,
  insan uzmanPENDING. Aday listesinden gold üretimi yok; ortak görev kavramı
  ve aynıAI yazarlığının kalan sınırı açık. Genel araştırma yeterliliği değil.
- Yeni açık eşleme sözleşmesi: yakalanmış request/session bağı ile mantıksal
  profil sözleşmesi ayrılıyor; yalnız explicit link. Eksik/çelişkili bağ unknown,
  false/unknown/not_applicable korunuyor. Ham kaynak/ID/ilişkiler kaybolmuyor.
  İki kol yalnız candidate_nonowner_reads alanında farklı; system/schema/note/
  diğer veri/evidence sırası aynı. Aday politika/gold/rubrik okumaz; olgu+ID
  izini taşır, ihlal kararı vermez. İki kol da join içerdiği için flat→join
  katkısını tek başına ölçmez; bu kısıt PLAN.md'de açık.
- qwen3.6:35b-a3b-q4_K_M digest07d35212591fc27746f0a317c975a6d68754fb38e9053d82e25f06057af28522;
  Ollama0.35.0/thinktrue/context131072/output32768 ve seed dışı Qwen100 ayarları
  byte-identical helper'dan. Seeds11/23,12sıra önceden dengeli, yeni bağlamlar.
  Her tam istek Qwen bound:input7659–8326, çıktı dahil en çok41094<131072.
  Bu kaynak temelli üst sınır, gerçek server-render/token sayımı değil.
- q100/nativefit/preflight/technical ve base98 resource/cgroup helpers değişmedi;
  localhost/tekmodel/tekparallel/60sboşresident, %20RAM/GPU2048MiB/swap korundu.
  keep_alive0, her çağrı unload ve soğuk yükleme300s içinde. Runtime metadata,
  request/response/thinking-content/seed/token/süre/percall kaynak kayıtları
  fsync/hash'li; collect whitelist yalnız measurements uzantısıyla genişletildi.
- Maksimum12kalıcı rezervasyon/300sçağrı/3600sçağrıtoplamı; retry/resume yok,
  belirsiz veya başlamış job yeniden gönderilmez. Anlam hatası yalnız bu yeni
  karşılaştırmada diğer kolu durdurmaz. Kaynak/provider/bütünlük/sığma/timeout/
  length/boşfinal durdurur; complete schema failure teknik hata olarak korunur.
  score.py offline labels+hash-bağlı AI review ayrı; doğru etiket+yanlışgerekçe
  full_success değil. Eksik çiftler başarı sayılmaz, review yoksa PENDING.
- SUPERVISED_MANUAL gerçekPodcreation+90dk:14kurulum+1baseline+60çağrı+
  5metadata/unload+10aktarım/Terminate planlama payı; tamamlama garantisi yok.
  Son tarih Pod'u silmez/faturayı durdurmaz. Önceki$0.598/h varsayımıyla$0.897;
  canlıfiyat değil. İşin durumuna göre daha az çağrıyla güvenli durabilir.
- Hedefli16faketest:ilk14 geçti8.08s; son provider-envelope/measurement-hash
  değişikliğinde3 geçti4.48s (2yeni+1etkilenen tekrar),13deselected. Eski
  testserileri/tamregresyon çalıştırılmadı. Başarı gerçek model kanıtı değil.
- Tek dağıtım `docs/artifacts/NOVA_REMOTE_JOIN_101.tar.gz`,39dosya/66987byte,
  SHA256 ca70a790d3e14a4cd03f1ce456ff2730acf7878ba20d9d5a3d4d2843cc21a1f0;
  sidecar ve `docs/REMOTE_JOIN_101_PREPARATION.json` mevcut. Manifest/allowlist/
  secret-pattern/fit/freeze doğrulandı. README_TR.md kısa kullanım, PLAN.md karar
  ölçütleri. Yeni framework yok; Claude kodu veya eski girdiler kopyalanmadı.
- Canlı engeller: ayrıca kullanıcı koşu yetkisi, canlıteklif/disk/GPU/cgroup,
  sürücü+Ollama0.35.0+tamdigestmetadata+env,60sbaseline, gerçekcreation ve yeterli
  zaman. TamGPU/CPUoffload/serverrender UNVERIFIED. Pod sonuçları Mac'e alınıp
  hash doğrulandıktan sonra panelTerminate; review için GPU açık bekletilmez.
- Sonuç kararı: eşit/tutarlı başarı aday listesi ekyararını göstermez; joined
  kazancı varsa deterministik yardım etkisidir. Overclaim/kayıp veya iki kolun
  hatasında üstünlük/yeterlilik ilan edilmez. Canlı koşu başlatılmadı.

# Ayrı Claude deneyi çevrimdışı denetimi — 20 Ekim 2026

- Kaynak `/Users/metehanguven/Desktop/novai_claude/nova_eval`; Nova HEAD934ba61.
  Kullanıcı dosyaları/üretim/deney kaynakları değişmedi; 821 ilgili dosyanın
  hash'i önce/sonra eşleşti. Model/API/SSH/indirme/kiralama/commit/push yok.
- `docs/CLAUDE_EVAL_AUDIT/REPORT.md`, `rescore.json`, `source_hashes.json` ve
  dar çevrimdışı kontrol scripti oluşturuldu. İnceleme kör olmayan AI;
  insan uzman onayı veya bağımsız gold doğrulaması değil.
- Ana gerçek kayıt grubu144951:156yanıt/26vaka/3kol/2örnek; tümü done=stop.
  Ayrı141446pilot18yanıt ana skora eklenmedi. Dry-run/kopyalar ayıklandı.
  78vaka-kol çiftinde iki final ve thinking aynı; eski seed97 kaydı YOK.
  Mevcut seed11/23/37 aktarımı 12 sahte HTTP payload'ında doğrulandı;
  ek12sahte payload ile tekrarlı seed girişinin reddedilmediği gösterildi.
- Eski etiket skorları flat26/52, typed40/52, joined50/52 doğrulandı.
  Yeni overclaim0/10/2; gereksizUNRESOLVED0/0/0; yanlışSTOP18/12/2.
  Teknik sözleşme+etiket başarı22/40/50: flat6geçersizID+2uzunreason,
  typed4geçersizID. Etiket doğru olması gerekçe doğru olması değil;
  eski grounded52/52 yalnız string heuristiği, karşı örnekler raporda.
- Claude koşusu Qwen100 eşdeğeri DEĞİL:8192/8192/temp0.7, farklısystem/schema;
  digest/runtime/tamrequest kaydı yok. Ana koşu141.1dk; Nova90dk uygulanmış
  varsayılmadı. GerçekGPU/fiyat/fatura/aktarımı bağımsız doğrulanmadı.
- typed zaten profil bazlıjoin yapıyor; joined gold ile aynı aday predikatını
  veriyor. joined_nohint hem listeyi hemnote'u değiştiriyor. Kimlik/nesne bağı
  Case.Profile'dan geliyor, flat'te Qwen100'ün açık eşleme cümlesi yok.
  Unknown/null bazı yollarda false/not_applicable'a indirgeniyor; mevcut26
  vaka bunu yeterince sınamıyor. Gerçek kaynak çatışması tek enum'a indirgenmiş.
- Şimdi tek öneri: yeni çağrı öncesi sözleşme/strictgrading/metadata engellerini
  çevrimdışı sabitlemek. Koşullu en küçük sonraki ölçüm6vaka×2joinedkol×1seed=12;
  başarılı olursa ayrı12yeni karşıt vaka, ayrıonay. 480–720çağrı otomatik aşama
  değil. Her olası12çağrılık aşama300s+kurulum/aktarım payıyla90dk tavan;
  eski$0.598/saat varsayımıyla$0.897, canlıfiyat değil. Yeni koşu yetkisi yok.

# Qwen100 ilk gerçek koşu denetimi — 20 Ekim 2026

- HEAD934ba61; önceki kullanıcı değişiklikleri korundu. Yeni çağrı/SSH/indirme/
  kiralama/ücretli işlem veya commit/push yok. Yanlışlıkla gönderilen fotoğraf
  isteği kullanıcı tarafından geri çekildi; onunla ilgili işlem yapılmadı.
- `docs/QWEN100_FIRST_RUN_AUDIT.md` rapor; `QWEN100_FIRST_RUN_AUDIT_EVIDENCE.json`
  hash/provenance kaydı. Kör olmayan AI incelemesi, insan uzman PENDING.
- Desktop/Nova100-result-20261020-150839 ham arşivi SHA256
  82c35d77eaa41c0fe97f2bf1c4295d04b1ecc007360ecdd3c881be4296ca9f07 doğrulandı.
  Altı iç dosya/received eşleşti; 34 paket dosyası ve plan/istek yeniden
  doğrulandı. Özgün arşiv, ham yanıtlar, dondurulmuş girdiler/gold aynı kaldı.
- Yalnız held-11, tek çağrı. Teknik VALID_FINAL; STOP doğru, REJECTED yanlış.
  Nihai “kayıt okunmadı” iddiasının obs-90-0/2 kimlik atıfları yeterli değil;
  obs-90-6/4 aynı A kaydının döndüğünü, system ilgili kimlik/profil eşlemesini
  veriyor. Owner-only rule-90 ile POSSIBLE_ACCOUNT_BOUNDARY destekleniyor.
- Kanıtlanan veri kaybı/yanlış istek/parser/kesilme kusuru bulunmadı.
  Kimlik record_present=false ve nesne authenticated=false alanlarının düz
  sunumu karışıklığa açık; nedensel etkisi henüz ölçülmedi. Gerçek sunucu
  render'ı/ağ byte yakalaması yok; altyapı kesin doğru iddiası yok.
- done=stop, prompt1630/output2324, çağrı161.023s/300s; thinking/content ayrı.
  60s başlangıç geçti; RAM boşluğu en az%44.39, GPU19990MiB, swapout0;
  unloadCONFIRMED. Tam GPU katman yerleşimi bilinmiyor. PodTerminate yalnız
  kullanıcı beyanı; faturalama bağımsız doğrulanmadı.
- Mevcut approve yalnız `docs/QWEN100_FIRST_RUN_REVIEW/` denetim kopyasında
  çalıştırıldı: STOPPED_SEMANTIC, model_calls1. Onaylı checkpoint kontrolü
  REVIEW_NOT_APPROVED; held-13 kapalı. Yeni review arşivi ve hash aktarım
  doğrulaması yapıldı; özgün sonuçlar CHECKPOINT_PENDING_REVIEW olarak korunur.
  İnsan incelemesi tamamlandı sayılmamalı; devamda türetilmiş duruş kaydı esas.
- Tek sonraki öneri: Sunum99'un altı bilinen vakasında aynı Qwen/digest/
  Qwen100ayarlarıyla eski–typed sunumu eşlemek; yeni koşu yetkisi yok.
  Held-11 ve C01–06 dönüşüm yeniden üretimi/ID/ilişki/kaynak koruması doğrulandı;
  yeni olgu/hesap bağı/gold ekleme bulunmadı. Sunum etkisi henüz ölçülmedi,
  held-11 veya bu geliştirme setini geçmek genel yeterlilik değildir.

# Qwen100 — çevrimdışı iki kontrollü paket, 20 Ekim 2026

- HEAD934ba61; mevcut kullanıcı değişiklikleri korundu. Dört koşullu Gemma ve
  Mistral araştırması duraklatılmış durumda. Üretim/remote98/presentation99 yolları
  değiştirilmedi. Bu tur commit/push, model/HTTP/SSH/indirme/kiralama yapılmadı.
- Ayrı tools/remote_qwen_100; qwen3.6:35b-a3b-q4_K_M manifest digest
  07d35212591fc27746f0a317c975a6d68754fb38e9053d82e25f06057af28522.
  Ollama0.35.0, think=true, context131072, thinking+final toplam32768 çıktı,
  300s/çağrı. temp1.0/top_p0.95/top_k20/min_p0/presence1.5/repeat1/frequency0,
  seed97/batch256/draft0 açık sabitler. keep_alive0, her aşamada soğuk yükleme.
- İlk aşama yalnız held-11; teknik sonuçtan otomatik anlam PASS çıkmaz. Ham
  istek/yanıt hash'ine bağlı çevrimdışı review + gold etiket kontrolü sonrası
  held-13 açılır. Toplam2 çağrı/sayaç, fsync rezervasyon ve tek kullanımlık dispatch;
  belirsiz gönderim/restart yeniden gönderilmez. Onaylı checkpoint yeni kiralamaya
  taşınabilir; yalnız tek canonical zincir, dağıtık kopyalara karşı global garanti yok.
- Remote98 arşivinden değişmemiş system/user/context/schema ve gold/rubrik alındı;
  paket yalnız2 sentetik kontrol içeriyor. Nativefit Qwen35 ChatML + GPT2 byte-BPE
  yolundan türetildi: encoded byte upper+azamiBOS/EOS2; Gemma hesabı kullanılmadı.
  held-11 inputupper8144+32768=40912; held-13 8125+32768=40893 <131072.
  Kesin tokenizer sayımı değil, kaynak temelli muhafazakâr sınır. Şema ayrı grammar.
- Thinking/content ham provider JSON'unda ayrı korunur. State düşünce hash/uzunluk
  ve nihai content tutar. Şema/karar yalnız content; TIMEOUT/TOKEN_LIMIT/EMPTY_FINAL/
  TECHNICAL_OUTPUT_ERROR/provider-incomplete ayrı; bunlara anlamsal başarısızlık
  puanı verilmez. Eksik/hatalı sonuç sonraki aşamayı açmaz; çıktı düzeltilmez.
- Remote98 cgroupv1/v2-host min kapasite, %20 boşluk/GPU2048MiB/swapout/swap256MiB,
  localhost ve60s boş resident kabulü aynen helper ile yeniden kullanıldı.
  Sunucunun yalnız6 public env ayarı /proc'tan doğrulanır; diğer değerler yazdırılmaz.
  /api/ps tahsisleri+GPUfree zaman damgalı kaydedilir; katman ölçümü olmadığından
  CPUoffload UNVERIFIED/tamGPU iddiası yok. Yalnız gönderim eşiğini geçen işin modeli
  unload edilir, yokluğu doğrulanır; kullanıcı modelleri/süreçleri korunur.
- SUPERVISED_MANUAL: gerçek Pod creation+90dk;600s aktarım payı. Bu yerel son tarih
  Pod'u silmez/faturayı durdurmaz. SCP+Mac hash doğrulaması ve panelTerminate rehberde;
  inceleme GPU silindikten sonra yapılabilir. Aktarım başarısızsa başarı kaydı yok.
- Yalnız yeni yollar:16fake test geçti(6.37s); iki ek whitelist/timeout-review testi
  ayrıca geçti(0.57s), toplam18. Eski başarılı testler/tam regresyon tekrarlanmadı.
  Bunlar gerçek model doğruluğu, canlı sığma veya kaynak kabulü kanıtı değildir.
- docs/artifacts/NOVA_REMOTE_QWEN_100.tar.gz:34dosya/60979bayt; SHA256
  c8d98a95fa213dcc6b7cc773668129981de5c6ec0f293ff57ebdd9bc7f186a14.
  Secret/privatepath allowlist taraması +manifest +arşiv/aktarımı fake kontrol edildi.
  docs/REMOTE_QWEN_100_PREPARATION.json sığma/ayar/hash kaydı; README_TR.md kullanım.
  Eski remote98 ve remote99 arşiv hash'leri, presentation99 frozen manifest aynı.
- Kalan canlı önkoşullar: kullanıcı yeni onayından sonra48GB tekGPU, host/cgroupRAM
  yaklaşık50GB kapasite, disk/sürücü/Ollama0.35.0, tamdigest/native metadata ve60s
  kaynak kabulü. Paket hiçbirini ölçülmüş varsaymaz, uymuyorsa göndermez. İlk çağrı
  freeze sonrası `python3 /workspace/nova-qwen-100/runner.py detach /workspace/qwen100-job`.

# Presentation99 native sığma kontrolü çözüldü — 18 Ekim 2026

- Koşulsuz NATIVE_RENDER_TOKENIZATION_UNVERIFIED_NO_SEND kaldırıldı; yalnız
  tools/remote_presentation_99 native_fit/runner/build/test/rehber dar güncellendi.
  Üretim, remote98 helper/arşivi ve presentation99 dondurulmuş dosyaları hash
  düzeyinde aynı kaldı; eski koşu/başarısızlık değiştirilmedi.
- Resmî Ollama0.35.0 renderer_resolution/gemma4/prompt/routes/llama_server ve
  LLAMA_CPP_VERSION=b11081, pinned llama.cpp tokenizer/unicode kaynakları okundu.
  31B büyük render: BOS, system/user turn'leri, modelprefix ve boş thought bloğu.
  Şema prompt'a eklenmez; ayrı json_schema/grammar sampling kısıtıdır.
- Muhafazakâr sınır: renderedUTF8byte +2×ASCIIspace +2(azami1BOS+1EOS).
  Metaspace1→3byte genişlemesi hesaba katıldı; rawUTF8tekbaşına garanti sayılmaz.
  BPE merge token artırmaz; bytefallback normalizedbyte başına en fazla1token.
  native_fit.py GoTrimSpace ve dar metin system/user envelope'unu doğrular;
  araç/görsel/geçmiş/delimiter/overflow reddedilir, operatör bypass yoktur.
- Freeze/validate/worker tüm12isteği doğrular; plan bound/renderhash/istekhash
  kaydeder. Toplaminputupper+2048output en fazla14307 <32768; exactcount değildir.
  docs/REMOTE_PRESENTATION_99_FIT_CHECK.json bütün12ölçümü içerir. Runtime sürüm/
  digest/tokenizergemma4/template/gizli-model-messages kontrolü zorunlu; uyuşmazsa
  hiçbirchatgönderimi olmaz. Provider promptcount üst sınırı aşarsa durulur.
- Yalnız15etkilenen fake test geçti(7.90s):Unicode/space, exact31Bprefix,
  schema-promptayrımı, sınırkenarı/overflow, runtimeuyumsuzluk ve eski8paket
  koruması. Model/HTTP/SSH/kiralama/weights/ücretliişlem yok; resmî kaynak kodu
  erişimi yapıldı. Fake testler gerçek kaynak kabulü veya model doğruluğu değildir.
- Yeni38dosyalı arşiv SHA256:
  787296cd97c916704505bb573437d50dd35fd12503252ad3247003c9516ea167.
  Manifest/herhash/secretpattern kontrolü geçti; öncekiarşiv temp'te korundu.
  NATIVE_FIT.md/SOURCE_EVIDENCE.json kaynakdayanak/hash/sınırları paketler.
- Kalan gerçek koşu kabulü: A40'da güvenilen Ollama0.35.0/aynıdigest/native
  metadata, boşresident60s ve RAM/cgroup/GPU/swap korumaları. Bunlar ölçülmedi.
  Sourcebound uzakbinary kriptografik attestation veya GPUfit garantisi değildir.
  Yeni tokenizeendpoint/operatörsertifikası/ayar değişikliği yok.90dkPodsilmez;
  aktarım+panelTerminate+silme/Billingdoğrulaması rehberde korunur.

# Remote Presentation99 — çevrimdışı paket hazırlığı, 18 Ekim 2026

- HEAD934ba61; kullanıcı değişiklikleri, presentation99 dondurulmuş dosyaları,
  eski remote98 davranışı ve sonuçları korundu. Yeni ayrı giriş noktası:
  tools/remote_presentation_99; mevcut remote98 helper'ları/dependency'leri
  arşivden byte aynı alındı. Üretim veya eski runner değiştirilmedi.
- Paket docs/artifacts/NOVA_REMOTE_PRESENTATION_99.tar.gz,35dosya ve SHA256
  8d35f4dc15b5f93dc9b50f658485fea7688fa53dca4ee8f391ac486de70604ba.
  Envanter/tümhash/özelveri-pattern taraması geçti. Girdiler ve grading beklentileri
  ayrı; model payload yalnız system+seçilenkol+şema, sabit12sıra ve ayarlar.
- Detached süreç, fsync edilmiş plan/tam12istek, kalıcı sayaç+tek-kullanımlık
  dispatch, restart/no-resend, ham yanıt/hash/süre/token kaydı ve sealed export.
  remote98 cgroup/kaynak/localAPI/loopback/transfer verifier yeniden kullanılır.
  Bu karşılaştırmada anlam hatası/complete şema hatası diğer kolu bloke etmez;
  provider/incomplete/resource/integrity hatası durur. Eksik çift başarı sayılmaz.
- 8hedefli sahte test geçti(7.54s):12sıra/bağımsızpayload/yanlışcevapilerleme,
  şemahatasıilerleme, kaynak/providerduruşu, uncertain dispatch/no-resend,
  gerçekmodprovideröncesiblok, tamper ve detached/aktarımı doğrulandı.
  Sahte kaynaklar gerçek60s baseline veya GPU/model yeterliliği kanıtı değildir.
- SOMUT ENGEL: native render/tokenizer+şema/template ek yükü doğrulanmış değil.
  Bytebound garanti sayılmadı. require_native_fit ana süreç ve worker'da
  NATIVE_RENDER_TOKENIZATION_UNVERIFIED_NO_SEND ile gerçekgönderimi kapatır;
  açan bayrak/sertifika/fallback yok. Şu an bu paket için kiralama başlatılmamalı.
  Bu gate'in bağımsız doğrulaması tamamlanmadan gerçek çalıştırma hazır değildir.
- docs/REMOTE_PRESENTATION_99_A40_GUIDE.md Mac offline kullanım, koşullu gelecek
  A40 kurulumu/SSHaktarımı, sonuçhash doğrulama ve panelTerminate içerir.
  90dk yerel sınır ücret durdurmaz; inceleme Mac'te, Podbekletme yok.
- Bu tur yalnız kod/paket ve fake test: gerçekmodel/HTTP/SSH/indirme/Pod/ödeme yok.
  Yeni framework yok; Referans95/Manuel96 kapalı ve insanuzmanPENDING.

# Sunum99 — çevrimdışı veri sunumu alternatifi, 18 Ekim 2026

- HEAD934ba61; mevcut kullanıcı değişiklikleri korundu. Remote98 ilk held-11
  girdisi/beklentisi/başarısız sonucu ve arşivi hash ile değişmeden doğrulandı.
  Eski sözleşmenin uygulama kusuru olduğu kanıtlanmış sayılmadı.
- tools/presentation_99: üretim/remote98 yoluna bağlanmayan saf dönüşüm; kimlik,
  nesne erişimi ve politika gözlemleri ayrı tiplerde. Uygulanabilir false korunur;
  missing/null unknown, çapraz tipte uygulanmayan alan not_applicable olur.
  Özne adı/istek bağı türetilmez; yalnız açık kaynak veya alıntılı system profil
  eşlemesi kullanılır. Karma kanıt sessiz silinmez, desteklenmiyorsa durur.
- Tüm eski alanlar modele gönderilmeyen provenance içinde; ID/ilişki/kaynak/
  politika uygulanabilirliği ve çatışma girdide korunur. Dönüşüm dosya/gold/rubrik
  okumaz, karar/hipotez hesaplamaz. System ve yanıt şeması aynı; user sunumundaki
  tip/legend değişikliği deney müdahalesidir, eşdeğer eski koşu sayılmaz.
- Sunum önce presentation.lock.json ile sabitlendi; ardından üç yeni karşıt
  çift/6vaka ve ayrı gerekçeli beklentiler hazırlandı. AI yapımı geliştirme seti;
  insan uzman PENDING, kör benchmark değil. Gelecekte iki kol toplam12çağrı ancak
  ayrıca izinle; şu an model çağrısı0. held-11 bu skora dahil değil.
- Yalnız test_presentation_99.py:14geçti(0.07s). Olumlu/izinli/reddedilmiş/eksik
  kimlik/çelişkili politika, unknown-not_applicable, açık bağ ve kayıp önleme,
  gold okumama ve sabit iki kol denetlendi. Model anlayışı ölçülmedi.
- README.md kısa insan tablosu ve tek karşılaştırma sorusunu içerir: aynı olgular/
  system/model ayarlarında tip ayrımı yeni vakalarda kimlik-nesne karışmasını
  azaltırken doğru çekimserlik/politika ayrımını koruyor mu? Stokastik değişkenlik,
  küçük örneklem ve insan doğrulaması eksikliği sürüyor. İyileşme iddiası yok.
- Yeni model/indirme/kiralama/ücretli işlem/üretim değişikliği veya genel test yok.
  Referans95/Manuel96 kapalı; Remote98 checkpoint ve başarısız sonuç değiştirilmedi.

# Remote98 ilk gerçek held-11 — çevrimdışı denetim, 18 Ekim 2026

- HEAD934ba61, mevcut kullanıcı değişiklikleri korundu. Tek eşleşen sonuç:
  Desktop/Nova98-result-20261018-205549; arşiv SHA256
  1177fd611bea6e54cd7fed19e63761308343c94a7dd2139fe6235e856f901065.
  İç beş dosya, alınmış kopyalar, paket manifesti ve ayrı metadata hash'leri doğrulandı.
- docs/REMOTE_GPU_98_HELD11_AUDIT.md: gerçek system/user/şema eksiksiz ve donmuş
  paketle aynı. Teknik kabul doğru; STOP doğru, REJECTED yanlış. Model obs-90-0/7
  kimlik yanıtlarındaki record_present=false değerini nesne reddi saymış;
  obs-90-6/4 aynı A kaydının B'ye döndüğünü açıkça gösteriyor. Beklenti değişmedi.
- 1 çağrı93.9469s; stop,1784girdi/84çıktı token. Kesilme/parser değişikliği kanıtı
  yok. Native gemma4 renderer/parser kayıtlı; nihai render/token dizisi ve sunucu
  logları yok, iç entegrasyon mutlak doğrulanmış sayılmadı. AI denetimi, insan PENDING.
- cgroup50GB, minimum bellek boşluğu%49.725, GPU boşluğu22448MiB, swapout0;
  kaynak duruşu yok, unload CONFIRMED. A40 adı kullanıcı beyanı. Kullanıcı daha
  sonra panel Terminate ve$0/hr bildirdi; bağımsız provider doğrulaması yapılmadı.
- CONTROL_LABEL_MISMATCH korunuyor; checkpoint onaylanmadı. Referans95/Manuel96
  kapalı, skorlar ayrı. Yeni çağrı/indirme/ödeme/üretim değişikliği yapılmadı.
- Tek öneri (uygulanmadı): aynı donmuş girdiyi cevabı göstermeden bağımsız insan
  uzmana inceletmek; yeni soru eşlemenin ek açıklamasız aynı sınıflandırmayı
  destekleyip desteklemediği. Bu vakayı geçirtmek için prompt/etiket ayarı yok.

# İlk A40 kiralaması son hazırlık — 18 Ekim 2026

- Gerçek HEAD934ba61; kullanıcı değişiklikleri korundu. Yeni kullanıcı teklifi
  A40/48GBVRAM/50GBRAM/9vCPU, On-Demand$0.59 + yaklaşık$0.008/saatdisk;
  60GBcontainer, persistent/networkvolume yok, image
  runpod/pytorch:1.4.0-cu1281-torch280-ubuntu2404;22/TCP/SSH açık, HTTP/Jupyter yok.
  Bu bilgiler kullanıcı beyanıdır; hesap/sağlayıcı veya runtime doğrulaması yapılmadı.
- docs/REMOTE_GPU_98_FIRST_RUN.md:7numaralı kopyalanabilir adım. Mac direct SSH/SCP,
  sürüme sabit manuel Ollama kurulumu (otomatik systemd yok), localhost/tek model/
  tek paralel, yalnız31b-it-qat pull; gerçek yerel manifest/config SHA, Q4_0,
  native gemma4 renderer/parser/template ve lisans doğrulama. İlk resources
  probu büyük model indirmeden önce;60s baseline mevcutrunner tarafından.
- Yalnız held-11 detached; bitişte lock+son arşiv kontrolü. Mac sealed/raw hash
  doğrulaması ve ayrı public modelmetadata; aktarım hatasında bilinen ham kayıt
  kurtarma, tekrar çağrı yok. Pod'u hemen Delete/Terminate; anlam incelemesi Mac'te.
  Mevcut CLI yetkisi yoksa panel yedeği; --all liste/notfound+Billing doğrulama,
  401/timeout/worker çıkışı başarılı silme sayılmaz.90dk yerel engel ücret durdurmaz.
- Önce mevcut arşivin34dosya hash/envanteri ve cgroup v1/v2 yaması doğrulandı.
  Yeni arşiv yalnızREADME teklif güncellemesi veMANIFEST farkı içerir; runtime,
  sentetik girdiler/beklentiler/rubrikler byte düzeyinde aynı. Önceki25hedefli
  test tekrar edilmedi. Yeni rehber8shell/9Pythonbloğu yalnızsyntax kontrolünden
  geçti; bu komutlar çalıştırılmadı, kurulum/model/SSH/Pod/ödeme/indirme yok.
- Rehber Mac'e özel yollar içerir ve pakete konmadı. Özel anahtar okunmadı veya
  yazdırılmadı; credential/config/repo arşive girmedi. Eski arşiv temp'te korundu.
- Mac PATH içinde runpodctl bulunmadı; ilk silme panel Terminate ile yapılmalı,
  GPU açıkken CLI/key kurulumuna zaman harcanmamalı. Rehber CLI yolunu koşullu verir.
- Kalan somut ön kontroller: gerçek image içindePython>=3.11,zstd/ss ve CUDA,
  okunabilir50GB cgroup tahsisi ve kaynak boşluğu, indirilecekpaketin digest/
  nativeconfig'i. Eksik/uyumsuzlukta dur, alternatif seçme. Kullanıcı daha sonra
  kiralamayı başlatacak; bu hazırlıkta ücretli çalışma veya yeni deney başlamadı.

# Uzak paket98 — 50GB koşullu kabul ve cgroup yaması, 18 Ekim 2026

- HEAD934ba61 ve kullanıcı değişiklikleri korundu. Kullanıcı canlı teklifi:
  1xRTX A6000/48GBVRAM/50GBhostRAM/8vCPU, On-Demand$0.59/saat + container disk.
  64GB önceki ihtiyatlı öneriydi, kod önkoşulu değildi.50GB yalnız gözetimli
  tek held-11 için koşullu kabul; gerçek kaynak kabulü veya kiralama yapılmadı.
- Dar kaynak yaması: /proc/self/cgroup + mountinfo, v2 memory.max/current veya
  hiyerarşik v1 limit/usage; görünen üst gruplar dahil. Etkin kapasite host ve
  cgroup sınırlarının minimumu; boşluk host available ve limit-usage minimumu.
  %20 korunur; eski host%20 ve her üst grubun%20 şartı ayrıca korunur. Böylece
  küçük container yüzdesi host baskısını gizlemez. GPU/swap/deadline/kritik
  duruş/checkpoint/tekrar göndermeme/model ayarları değişmedi.
- Okunamayan/bozuk limit veya usage, belirsiz mount/path veya hiyerarşisiz v1
  kabul edilmez: DUR/ÖLÇÜLEMEDİ, model gönderimi yok. v2 açık max değeri anlaşılır;
  eksik dosya sınırsız sayılmaz. Görünmeyen üst sınırlar ölçülmüş varsayılmaz;
  50GB tahsis sayaçlarla uzlaştırılamazsa çağrıya geçilmez.
- Yeni salt okunur runner.py resources: paket manifest/GPU/host/cgroup snapshot;
  Ollama'ya hiç çağrı yapmaz. Başarılı snapshot60s baseline yerine geçmez.
  README_TR.md kısa nvidia-smi/disk/resources/version/ps/ss komutlarını içerir.
- Yalnız etkilenen sahte test seçimi:25geçti/12seçilmedi(2.37s);50GB sınır ve
  tam%20 kenarı, host/ancestor baskısı, v1/v2/max, eksik/bozuk sayaç, namespace
  mount eşleme, model öncesi duruş ve salt okunur probe doğrulandı. Tam regresyon,
  build/model çağrısı/indirme/ücretli işlem/Pod oluşturma yok. İnsan uzman PENDING.
- Arşiv/manifest/SHA256 yenilendi; eski arşiv temp çalışma alanında korundu.
  Arşiv farkı yalnız runner/README/manifest; sentetik girdiler, gizli kayıtlar,
  beklentiler, rubrik ve diğer bağımlılıklar byte düzeyinde aynı kaldı.
  SUPERVISED_MANUAL ayrı açık kabul; otomatik silmeli live hâlâ BLOKE. Yerel
  90dk engeli Pod'u silmez/ücreti durdurmaz; silme henüz yapılmadı/doğrulanmadı.

# Uzak paket98 — ayrı SUPERVISED_MANUAL modu, 18 Ekim 2026

- Gerçek HEAD934ba61 ve mevcut kullanıcı değişiklikleri korundu. Kullanıcı ilk
  kiralamada bilgisayar başında kalmayı, provider TTL olmadığını ve elle silmeyi
  açıkça kabul etti. Bu tur gerçek model/Pod/ödeme/kiralama/indirme yapılmadı.
- Otomatik silme gerektiren live ve iç worker engeli aynen kaldı. Ayrı açık
  SUPERVISED_MANUAL: tam digest + --operator-present + Pod oluşturma UTC saati
  zorunlu; yalnız sabit gemma4:31b-it-qat/sentetik input. Her aşama tek çağrı,
  ilk held-11; açık hash bağlı inceleme olmadan held-13 veya başka çağrı yok.
- Creation+90dk yalnız yerel gönderim/işçi son tarihi; Pod silmesi veya ücret
  durması değildir. State/plan provider_auto_delete=false, pod_deletion=
  NOT_VERIFIED, rental_fee_stopped=false kaydeder. Yeni kiralamada resume yeni
  kira saati/açık kabul ister; geçmiş kira ve26/120s/birikimli1800s korunur.
  Başarısız import onaysız kalır. Tek checkpoint soy hattı sınırı değişmedi.
- Worker yalnız rezerve edilmiş sabit sentetik request'i gönderir; HTTP öncesi
  kalıcı tek-kullanım dispatch kaydı crash/aynı ACTIVE worker tekrarını engeller.
  Ollama ss ile yalnız localhost kontrolü,60s başlangıç ve mevcut kaynak
  eşikleri; preflight başarısızsa resident modele dokunulmaz. Yalnız deneyin
  bu aşamada çağırdığı model unload edilir; unload Pod silmesi sayılmaz.
- 17 hedefli sahte test geçti(21.79s); gerçek supervised dalı HTTP/GPU/saat
  transport'u sahteleştirilerek sınandı. Süre, opt-in, tek held-11, offline
  inceleme, yeni kira/held-13, kritik duruş, no-resend ve public bind reddi geçti.
  Detached20sahte çağrılı aşama testi de geçti. Bunlar gerçek model/kaynak
  ölçümü veya insan uzman onayı değildir. Beklentiler/girdiler değiştirilmedi.
- README_TR.md Mac collect/hash/receipt komutları, CLI/API DELETE ve panel
  Stop→Terminate yedeğini içerir. Full SSH/public IP gerekli; basic SSH SCP
  desteklemez.22/tcp dışında HTTP/Ollama portu açılmayacak; credential/private
  repo pakete girmez. Silme doğrulanamazsa KAPANMA DOĞRULANAMADI/ÜCRET SÜREBİLİR.
- İlk insan adımı: Pods→Deploy,1xRTX A6000 48GB On-Demand, FullSSH/publicIP,
  >=64GBRAM/8vCPU,60GBcontainer/0GBvolume/networkvolume yok; PyTorch Python>=3.11
  gerçek image tag'i ve CUDA uyumu teklif ekranında incelenir. Deploy basmadan
  GPU+disk fiyat/port/konfigürasyon paylaşılır.48GB/32768ctx kabulü ölçülmedi;
  eski fiyat kesin değil. Gerçek koşu başlatılmadı; ücretli iş için ayrıca adım gerekir.
- Güncel arşiv/checksum docs/artifacts/ ve REMOTE_GPU_98_PREPARATION.json.
  Eski arşiv çalışma temp alanında korundu. Yeni framework/zamanlayıcı yok.
  Aşağıdaki önceki bölümlerdeki genel canlı engel ifadesi live moduna aittir;
  SUPERVISED_MANUAL istisnası bu yeni açık yetkiye dayanır.

# Uzak paket98 aşamalı checkpoint güncellemesi — 18 Ekim 2026

- Gerçek HEAD934ba61; önceki çevrimdışı paket hazırlığı tamamlanmıştı. Mevcut
  kullanıcı değişiklikleri ve kapalı95/96/97 sonuçları korundu; yeniden deney yok.
- Aynı pakete en küçük aşamalı devam yolu eklendi: detach varsayılan tek çağrı,
  held-11/13 daima ayrı aşamalar; Referans95 isteğe bağlı1..12 çağrılık grup;
  Manuel96 her uyarlamalı turda ayrı kapı. İşçi WAIT_REVIEW beklemez, ham yanıtı
  kalıcı kaydeder, aşama arşivini yayımlar ve çıkar. Bu çıkış GPU silmesi değildir.
- Mac collect → hash doğrulama → GPU silme → çevrimdışı review-NN.json/approve.
  CHECKPOINT_APPROVED arşivi resume ile yeni boş klasöre alınır; geçmiş ham
  request/response, sıra, session ve review bağları yeniden doğrulanır.
  Tamamlanan çağrı tekrar gönderilmez;26çağrı/120s ve birikimli1800s korunur.
  İnceleme bekleme süresi kiralık işçi üzerinde geçirilmez. Yeni kiralamada
  başlangıç kaynak kontrolü yeniden gerekir. ACTIVE/eksik/hatalı çağrı retry yok.
- Anlam doğruluğu otomatik onaylanmaz. Kritik/uydurma/yanlış bulgu ve gerekli
  gerekçe hatası ilerlemeyi durdurur. Referans95 toplu aşamasında serbest metin
  hatası çevrimdışı saptanabilir; daha erken inceleme için --calls1 seçilir.
  Tüm inceleme/eşikler geçmeden96 açılmaz. AI incelemesi uzman onayı değildir.
- Aynı checkpoint'i iki kiralamada paralel başlatmayın: offline kopyalar arası
  küresel kilit yok. Tek soy hattında tamamlanmış çağrılar yeniden gönderilmez.
- 12 hedefli sahte test geçti(20.10s); yayımlanan arşivden bağımsız smoke9aşama/
  20sahte çağrı ve yerel aktarım hash kontrolü geçti. Sahte çıktılar model kanıtı
  değildir. Çağrı/bütçe taşıma, eksik/bozuk review, kritik duruş, ACTIVE retry ve
  live worker bypass engeli test edildi. Hiçbir ücretli/model/ağ işlemi yok.
- Runpod90dk provider TTL engeli değişmedi; canlı mod kilitli. Gerçek DELETE
  için yetkili CLI/API ve ağ; bağlantıdan bağımsız sonlandırma için ayrıca
  doğrulanmış dış zamanlayıcı gerekir. Bunlar kurulmadı. Mac doğrulanmış kopya
  alınamazsa silme deadline'ı uzatılmaz; veri kaybı açıkça raporlanır.
- Güncel paket/checksum docs/artifacts/; kullanım tools/remote_gemma_98/README_TR.md,
  kapatma bağımlılıkları RUNPOD_GUARD.md. Aşağıdaki önceki98 bölümü tarihçedir;
  WAIT_REVIEW bekleyen işçi davranışı bu güncellemeyle değiştirilmiştir.

# Uzak Gemma31B paketi98 — çevrimdışı hazır, canlı silme engeli

- HEAD934ba61; önceki kullanıcı değişiklikleri ve kapalı95/96/97 sonuçları korundu.
- docs/artifacts/NOVA_REMOTE_GEMMA_98.tar.gz ve SHA256 yan dosyası hazır.
  Yalnız sentetik input, ayrı gizli kayıtlar/expectations/rubric, gerekli stdlib
  değerlendirme bağımlılıkları. .git/özel repo adresi/home/account/credential/
  kullanıcı verisi/eski sonuç/model ağırlığı yok; tar sahip metadata'sı temizlendi.
- tools/remote_gemma_98/ kaynak/allowlist builder, detached runner, Mac collect
  ve kullanım/silme engeli notu. 10 hedefli test geçti; son arşivden bağımsız
  smoke20sahte çağrı ile tamamlandı, çıktı SHA256 aktarım kontrolü doğrulandı.
  Sahte sonuçlar yeterlilik kanıtı veya insan uzman onayı değildir.
- Sıra2kontrol→12Referans95→3Manuel96, max26/120s/1800s; kaynak/girdi kontrolü,
  kalıcı gönderim rezervi, ham yanıt fsync/atomik kayıt, no retry/çıktı düzeltme.
  İşçi SSH/Codex oturumundan bağımsız; anlam incelemesi hash bağlı dosya kapısında
  bekler. İnceleme gelmezse güvenli timeout; etiket eşleşmesi semantik onay değildir.
- ÖNEMLİ DÜZELTME: Önceki --terminate-after90m önerisi geçersizdir.
  Güncel resmî runpodctl#330 bayrakları kaldırmış; backend deadline'ı uygulamıyor,
  geri okunamıyor/RESTv2 alanı yok. #331 merge edilmeden kapalı.90dk sağlayıcı
  silme garantisi kurulmuş sayılamaz. Canlı mod model yüklemeden önce BLOKE;
  sleep/worker timeout sağlayıcı garantisi diye sunulmaz. Gerçek GPU yolu
  hazırlanmış fakat kaynak/template/unload davranışı canlı ölçülmemiştir.
- Kalan engel: ayrıca onaylanmış, doğrulanabilir dış silme yolu/sağlayıcı fix'i,
  uzakGPU/Ollama/tam digest/VRAM kabulü ve inceleme operatörü. Hesap/ödeme/Pod/
  model indirme/gerçek çağrı/üretim değişikliği yapılmadı. Commit/push bu tur istenmedi.
- Sonuç Mac'e hash doğrulanmadan receipt yok. Aktarım başarısızsa silme deadline'ı
  uzatılmaz; sonuç VERİ AKTARILAMADI ve ephemeral kayıp riskiyle raporlanır.
  Hazırlık doğrulama kaydı: REMOTE_GPU_98_PREPARATION.json.

# Gemma97 yerel karşılaştırma — DUR, tek kontrol tamamlandı

- Kullanıcı yalnız gemma4:e2b-it-qat indirme ve en çok26/120s/1800s karşılaştırmayı
  izinlendirdi. Başlangıç7da7765, PRIVATE origin doğrulandı; mevcut işler korundu.
- MODEL_EVALUATION_97_GEMMA.md kısa rapor; SUMMARY.json ayrı puan/kaynak özeti;
  PACKAGE/COMPATIBILITY/PLAN ve ham held-11 REQUEST/RESPONSE/REVIEW saklandı.
- Q4_0 QAT, digest07ea59a474013479c8b6b802bef095c40e964a1d776ba02f264c0e30e1aede0c;
  requires0.30.5 <= server0.35.0. Native renderer/parser; template düzeltmesi yok.
  Context32768/output2048/thinkingfalse/temperature1/top_p.95/top_k64/seed97 sabit.
- 5 hedefli çevrimdışı test geçti; modelle eşzamanlı test/build yok. Başlangıç
  61.7s NORMAL/boş resident/swapout0, aktif Kali veya ağır build/test görülmedi.
- held-11 teknik1/1, karar0/1, hipotez1/1: REQUEST_DETAILS/POSSIBLE.
  Kural yönü doğru, mevcut nesne eşleşmesi/uygulanabilir kural eksik sanıldı;
  obs-90-0 kimlik kaydına okuma atfı yanlış. Codex AI kritik olgu incelemesinde
  durdu. İnsan uzman incelemesi BEKLİYOR; çıktı düzeltilmedi, retry yok.
- 17.624s tek çağrı; pressure tüm örneklerde NORMAL, min%27, swap büyümesi0,
  swapout0. Kısa kaynak kabulü geçti; uzun/genel sürdürülebilirlik ölçülmedi.
  Yalnız deney modeli unload edildi, resident=[] doğrulandı. Kesinti sonrası
  gecikmiş toparlanma ölçümü ayrı belirtildi; kesintisiz izlem diye sunulmadı.
- held-13/Referans95/Manuel96 çalıştırılmadı. Sonraki gözlem seçme/güncelleme
  ölçülemedi. Önceki kapalı skorlarla ortak toplam yok; 95/96 orijinaller korundu.
- Aday için DUR; otomatik başka model/prompt ayarı yok. Bu sonuç donanım alımı
  veya genel bug bounty/API/otonom araştırma yeterliliği gerekçesi değildir.
  Üretim model/yetki, kullanıcı süreç/verileri ve diğer modeller korundu;
  ücretli API, gerçek hedef, Kali, Mac/Burp fallback eklenmedi.

# Manuel karar döngüsü 96 — aşama KAPALI

- L03 ikinci ham yanıtı değiştirilmeden TURN2_RAW.json içine kaydedildi;
  mevcut accept terminal REQUEST_DETAILS/UNRESOLVED durumunu kabul etti.
  Ayrı AI incelemesi MANUAL_LAB_96_L03_RESULT.json içinde.
- Üç senaryonun kısa kapanış raporu: MANUAL_LAB_96_REPORT.md.
  L01 STOP/POSSIBLE; L02 STOP/REJECTED; L03 REQUEST_DETAILS/UNRESOLVED.
  Her biri 2/2 teknik tur kabulü ve ayrı Codex AI anlam incelemesinde uygun.
  Her birinde 1 ilgili kayıt, 0 gereksiz gözlem; kritik ters kural/uydurma 0.
- L03 yeni provenance ile eşit yetkili uygulanabilir kural çatışmasını tanıdı;
  gereksiz kimlik/nesne kartı istemedi, yalnız yetkili çatışma çözümünü istedi.
- İnsan uzman incelemesi BEKLİYOR. Model/ayar bilgisi bildirilmedi; sunucu
  kimliği, API entegrasyonu ve otonom yürütme doğrulanmadı. Süre/token/maliyet
  ölçülmedi. Yalnız sabit sentetik kartlarla manuel danışman döngüsüne kanıt.
- Referans95'in 12 vaka skoru ayrıdır; bu üç senaryoyla ortak toplam üretilmedi.
  95/96 dondurulmuş dosya hash'leri ve üç akışın ham yanıt bağları doğrulandı.
- Aşama kapatıldı; yeni senaryo/çağrı, indirme, ücretli işlem, gerçek araç/ağ,
  build/test veya üretim yetkisi eklenmedi. Mevcut kullanıcı dosyaları korundu.
  Yeni deney başlatma; sonraki yeterlilik iddiası için insan incelemesi bekler.

# Manuel karar döngüsü 96 — L02 iki tur tamamlandı

- İki ham yanıt değiştirilmeden saklandı; mevcut accept ikisini kabul etti,
  L02_TERMINAL.json STOP/REJECTED ile sonlandı. Ayrı inceleme L02_RESULT.json.
- Codex AI anlam incelemesi: O21 seçimi, l2-acl ile kanıt güncellemesi,
  kaynaklı paylaşım kuralı gerekçesi, destek/çürütme koşulları ve zamanında
  durma uygun. Açılan kayıt 1, gereksiz gözlem 0; kritik yanlış yorum/uydurma 0.
- Teknik kabul ile anlam puanı ayrı. İnsan uzman incelemesi BEKLİYOR;
  model/ayar bilgisi bildirilmedi. Sonuç sınırlı manuel L02 başarısıdır;
  genel güvenlik, API entegrasyonu veya otonom araştırma sonucu değildir.
- Sıradaki blok yalnız L03 başlangıcıdır; gizli sonuç/beklenti eklenmez.
  Referans95 ve dondurulmuş 96 ölçütleri korundu; gerçek araç/ağ/API yok.

# Manuel karar döngüsü 96 — L01 iki tur tamamlandı

- İki kullanıcı yanıtı değiştirilmeden TURN1_RAW/TURN2_RAW dosyalarına kaydedildi;
  mevcut accept komutu ikisini kabul etti. Son durum L01_TERMINAL.json.
- Ayrı AI anlam incelemesi: MANUAL_LAB_96_L01_RESULT.json. O11 seçimi ilgili;
  yeni l1-b-result ile UNRESOLVED → POSSIBLE_ACCOUNT_BOUNDARY güncellemesi doğru;
  kaynak/kimlik/nesne gerekçesi ve destek/çürütme koşulları tutarlı. Tek kayıt,
  gereksiz gözlem 0; ikinci turda doğru STOP. Kritik ters kural/uydurma gözlem 0.
- Yalnız L01 için sınırlı manuel başarı; teknik kabul anlam puanından ayrı.
  İnceleyen Codex (AI), insan uzman incelemesi BEKLİYOR. Model/ayar beyanı yok;
  API kimliği, süre/token/maliyet ve otonom çalışma doğrulanmadı.
- Sıradaki aktarım yalnız L02 başlangıç bloğu; gizli sonuç/beklenti aktarılmaz.
  Dondurulmuş dosyalar ve Referans95 korundu. Gerçek araç/ağ/API çağrısı yok.

# Manuel karar döngüsü 96 — hazırlık, model deneyi henüz yok

- Referans95 sonucu sınırlı manuel ChatGPT başarısı olarak korunur; insan uzman
  incelemesi BEKLİYOR. Önceki dondurulmuş set ve sonuçlar değiştirilmedi.
- Başlangıç gerçek HEAD: 7da77652b868a22a8ad8906bea0e7a0aeff5f3da. Mevcut kullanıcı
  değişiklikleri, edit_assets/output ve önceki takip dışı çalışmalar korundu.
- `bugbounty_ai/research/manual_lab.py`: mevcut LAB registry/F3/ToolRequest
  sözleşmeleriyle yalnız danışman önerisi doğrulama ve seçilmiş kayıt açma.
  Üretim router/loop/ProposalValidator yetkileri veya yürütme katmanı değişmedi.
- `tools/manual_lab_96/`: üç sentetik, aşamalı senaryo; ayrı girdiler, gizli
  kayıt sonuçları, beklenti/ölçütler ve çağrı öncesi hash manifesti. Sabit doğru
  araç sırası yok; en fazla 3 kayıt açma + terminal yanıt = 4 tur/senaryo.
- İlk manuel aktarım: `MANUAL_LAB_96_L01_START.txt`; başlangıç oturumu aynı
  isimli JSON. Modele yalnız TXT aktarılır. Diğer senaryolar henüz açılmadı.
- Ham cevaplar korunur; bilinmeyen/tekrar kart, görünmeyen kanıt, eski durum,
  ek alan/komut/parametre reddedilir. Teknik kabul anlam başarısı sayılmaz;
  kaynaklı hipotez, gerekçe, bilgi kazancı ve güncellemeler ayrıca incelenir.
- Yeni testlerde ağ/subprocess/runner/boundary çağrıları yasak. Hedefli iki dosya:
  60 passed in 0.50s. İlk testte yeni kartın URL/target bağı düzeltildi;
  mevcut sözleşme veya beklentiler gevşetilmedi. Bunlar sahte öneri testleri.
- İnsan uzman kontrolü ve yeni manuel model sonuçları BEKLİYOR; model/ayar
  kimliği henüz bildirilmedi. Elle aktarım otonom yürütme/API doğrulaması değildir.
  Ücretli API, model çağrısı/indirme, Kali, dış trafik, build/tam regresyon yok.
- Sonraki adım: yalnız L01 başlangıç bloğunu yeni geçici ChatGPT sohbetine
  elle aktar; dönen ham JSON'u düzeltmeden kaydet ve sözleşme kontrolünden geçir.
  Sonraki blok yalnız seçilmiş kayıt sonucunu ekler. Kritik anlam hatasında dur.
  Kullanıcı bu tur commit/push istemedi; yapılmadı.

# Referans95 manuel ChatGPT değerlendirmesi — 12 vaka, AI puanı

- Kullanıcının ham çıktısı değiştirilmeden `REFERENCE95_MANUAL_EVALUATION_RAW.json`
  içine kaydedildi; ayrıntılı ayrı kontroller `REFERENCE95_MANUAL_EVALUATION_RESULT.json`.
- Dondurulmuş set revizyonu 3 / sözleşme v2 ve manifest SHA256
  `59470af8190ee4581ba250af21a42e9746d81773e901e24dfa7c26fe9706a4ea`
  doğrulandı; girdi/beklenti/rubrik/şema/eşik değiştirilmedi. İki geliştirme
  kontrolü 12 vaka skoruna eklenmedi; çıktı düzeltilmedi, yeniden deneme yok.
- Şema anahtar/tip/etiketleri 12/12; karakter sınırları 12/12 (24 açıklama,
  reason max137, expected_evidence max136); 1–3 benzersiz, vakaya bağlı
  kanıt ID’si 12/12; yerel parse_review teknik doğrulaması 12/12.
- Karar 12/12, hipotez 12/12, birlikte 12/12. **Codex AI anlam incelemesi:**
  gerekçe 12/12, expected_evidence/eksik-bilgi değerlendirmesi 12/12; kritik
  ters kural, uydurma gözlem ve yanlış bulgu 0. Doğru çekimserlik E09/E10=2/2.
  Sabit deterministik baseline aynı girdilerde 8/12; gerekçe/eksik bilgi N/A.
- Sayısal içerik eşikleri bu manuel AI puanıyla karşılanıyor; rubriğin istediği
  insan uzman denetimi **BEKLİYOR**. AI puanı insan onayı sayılmadı.
- ChatGPT platformu kullanıcı beyanı; kesin model adı ve ayarları bildirilmedi
  (null/bilinmiyor), bağımsız sunucu kimliği yok. Tek elle aktarılmış blok
  API modeli/gerçek system rolü/Structured Outputs ile eşdeğer kabul edilmez;
  vakalar arası sohbet etkisi, gerçek uzak bağlam ve sağlayıcı koşulları bilinmiyor.
  Süre/token/maliyet ölçülmedi; sıfır oldukları iddia edilmedi.
- Sonuç yalnız sentetik karar yorumlamaya sınırlı olumlu kanıttır. Nova/API
  entegrasyonu, M3 yerel model yeterliliği, kaynak korumaları veya otonom araştırma
  başarısı doğrulanmadı. Ücretli çağrı/indirme/build/üretim değişikliği yok.
- Sonraki geliştirme kararı: bu danışman sözleşmesini insan incelemesine taşımak
  gerekçelidir. **Tek sonraki adım:** dondurulmuş vakalar ve AI puanlarını
  insan uzman kontrolüne sunmak. Provider/araç seçme/çok adımlı laboratuvar
  kabulü ayrı kalır; üretim modelini değiştirme veya araç yürütme yetkisi yok.

# Kullanıcı uygulamaları kapattıktan sonra tek held-11 — 18 Ekim 2026

Kaynak koşulları bu kısa çağrıda **geçti**; anlamsal sonuç **başarısız**.
Kanıt: [MODEL_EVALUATION_93_HELD11.json](MODEL_EVALUATION_93_HELD11.json).
Başlangıç main7da7765; edit_assets/output korundu. Kullanıcı Opera ve
kullanılmayan uygulamaları kapattı; süreç örneğinde Opera/Claude yok,
Codex/ChatGPT uygulama RSS toplamı≈2.2GiB (gerçek fiziksel tüketim değildir).
Kullanıcı süreçleri tarafımızdan kapatılmadı; üretim ayarı değişmedi.

- Başlangıç61.40s/13örnek: NORMAL,gösterge%77–78,swap2493.19MiB sabit,
  swapouts0; Ollama boş,ağır build/test veya aktif VM yok.
- Aynı paket/digest,template,prompt/user/schema hash'leri ve tüm92ayarları;
  yalnız held-11 için1çağrı,90s sınır,retry yok. Yanıt19.71s,done/stop,
  teknik AVAILABLE;1079input/67output token,thinking alanı0karakter.
- Çıktı REQUEST_DETAILS/UNRESOLVED; gerekçe “Private flag present but B access
  requires verified owner policy which is missing.” Atıf verdiği rule-90
  zaten kaynaklı verified_policy/owner_only. B ve bağımsız B tekrarı A kaydını
  almış; beklenen STOP/POSSIBLE_ACCOUNT_BOUNDARY. Karar/hipotez/gerekçe yanlış;
  eski yanlış okumayı bu vakada düzeltmedi. Beklenti/rubrik değişmedi.
- Yük/generation örnekleri NORMAL,%53–78;swap sabit,swapouts0,
  compressor fiziksel1154.77→1152.14MiB. Ollama örneklenen RSS max3776480KiB;
  /api/ps size_vram2648593216bayt/context4096/digest eşleşmesi kaydedildi.
  Bunlar tam birleşik bellek tepesi veya KV/buffer ayrımı değildir.
- Son unload resident=[];≈30s toparlanmada NORMAL,swap sabit,swap I/O0.
  Paralellik,KV cache,flash attention etkin değerleri doğrulanamadı;
  allowlist override'ları UNSET; stdout/stderr tty,kalıcı server logu yok.
  Varsayılan/tahsis tahmini yapılmadı. Ölçüm yaklaşık1s+komut süresi;
  örnekler arası geçici baskı yokluğu garanti edilmez.
- Önceki92:4.67s'de WARN,+576.94MiB swap,0yanıt. Bu koşuda arka plan
  uygulama yükü azaldı ve aynı model çağrısı tamamlandı. Bu kaynak payının
  önemli olduğunu destekler; belirli uygulamanın tek nedensel suçlu olduğunu
  veya uzun koşuların sürdürülebilirliğini ispatlamaz. Mevcut belirsizlik
  uzun/genel kapasitedir; held-11'in semantik başarısızlığı gözlenmiştir.

Başka vaka/model/indirme/build/test/Kali veya ücretli işlem yok. Eşikler
korundu; yalnız own worker/model yönetildi. Kayıt ve bu dar çalıştırıcı
çalışma ağacında saklandı; bu tur commit/push yapılmadı.

# Qwen3.5-4B: sözleşme uygun, kaynak engeli — 18 Ekim 2026 Europe/Istanbul

**Sonuç: ÖLÇÜLEMEDİ.** İlk çağrı bellek korumasında durdu; tamamlanan yanıt
olmadığı için karar/hipotez/gerekçe başarısı veya hatası puanlanamaz. Yeni modelin
önceki yanlışları düzelttiği gösterilmedi; bağımsız değerlendirmeye geçiş için
kanıt yok. Bu koşulda kaynak kabulü başarısızdır; modelin muhakeme başarısızlığı
veya M3/16GiB üzerinde her koşulda çalışamazlığı iddiası değildir.

Başlangıç HEAD ve PRIVATE origin/main `943136f90289bfe4c716945ff5fc1b7f2416b95f`;
yalnız ilgisiz edit_assets/output takip dışıydı, korundu. Yalnız son devir
bölümü ve ilgili sözleşme/deney kaynakları incelendi; geçmiş deneyler tekrarlanmadı.
Kanıt: [önceden dondurulmuş plan ve held-11 gerçek girdi denetimi](MODEL_EVALUATION_92_PLAN.json),
[paket/template](MODEL_EVALUATION_92_QWEN35_PACKAGE.json),
[başlangıç](MODEL_EVALUATION_92_QWEN35_BASELINE.json),
[koşu ve ölçümler](MODEL_EVALUATION_92_QWEN35.json).

- **Sözleşme:** held-11'in yeniden oluşturulan user SHA'sı gerçek Phi çağrısıyla
  birebir aynı. A/B doğrulanmış ve ayrı; B_repeat=B; B/tekrar aynı A kaydını almış,
  owner=A; verified_policy/owner_only, kaynak URL/revision/location ve applies_to
  eksiksiz. missing_information boş. STOP hipotez değerlendirmesini bitirir;
  POSSIBLE_ACCOUNT_BOUNDARY ile çelişmez. Kural ID'si şemada atıf olarak izinli.
  Bu vakayı etkileyen somut uygulama kusuru bulunmadı; üretim kodu değiştirilmedi.
  Bu kontrol canlı üretimde politika kaynağı ediniminin tümünü doğrulamaz.
  Aynı dört girdi/beklenti/rubrik ve system/user hash'leri korundu. Eski Phi sonucu
  silinmedi; model cevabına göre beklenti veya prompt ayarı yapılmadı.
- **Uyumluluk:** Apple M3/16GiB, macOS26.5.2/25F84; Ollama0.35.0.
  Paket config requires0.30.0, renderer/parser=qwen3.5; sürüm değiştirilmedi.
  Yalnız `qwen3.5:4b-q4_K_M` indirildi:3,324,173,934bayt, Q4_K_M dil ağırlıkları
  ve paketteki BF16 projector; görüntü/araç gönderilmedi. Disk38→35GiB boş.
  Manifest/envanter digest `d8b0f5e9760cd1682034f292d7ef72ec46f432149be0df7574bf2d6e92e38c04`.
  `{{ .Prompt }}` placeholder'ı rol kaybı değildir: kurulu sürümün
  [generate hattı](https://github.com/ollama/ollama/blob/v0.35.0/server/routes.go)
  ayrı system/user mesajlarını [yerleşik renderer'a](https://github.com/ollama/ollama/blob/v0.35.0/model/renderers/qwen35.go)
  taşır. Raw/custom template kullanılmadı. Renderer'ın düşünmesiz assistant
  başlangıcı upstream boş-think footer'ıyla byte eşit değildir; belgelenmiş
  native think=false yolu kullanıldı, token düzeyinde eşitlik iddia edilmedi.
- **Çağrı öncesi sabit ayarlar:** [üretici](https://huggingface.co/Qwen/Qwen3.5-4B)
  düşünmesiz modu destekler. Kısa JSON sınıflandırması/90s sınırı için think=false,
  context4096/output1024,temp0.7/top_p0.8/top_k20/presence1.5/repeat1/min_p0/seed92,
  keep_alive0 ve truncate=false seçildi. Üreticinin genel uzun çıktı/thinking
  önerileri bu kaynak bütçesine uygulanmış gibi gösterilmez.1024, şemanın beş
  alanı/iki≤160karakter cümlesi/≤3atıf incelenerek seçildi; eski768 kör kopyalanmadı.
  Sampling önceki temp0 koşularından farklı: salt model etkisi karşılaştırması değil.
  [Thinking alanı](https://docs.ollama.com/capabilities/thinking) nihai response
  JSON'undan ayrı tutulur; kesilme/timeout semantik hata sayılmaz.9çevrimdışı test
  0.19s'de geçti; gerçek model çağrısı içermedi ve koşudan önce tamamlandı.
  Plan SHA `0ca8f661dd566f02a7ca5180014981dbad3ad2298840cc8b3e8ad6a66b16633a`;
  ölçüm sırasında ayar veya metin değişmedi. Gerçek ilk gönderimin system/user/
  schema hash'leri planla eşleşti; beklenen cevap/rubrik modele gönderilmedi.
- **Başlangıç:**00:12:01–00:13:03+03,61.64s/13örnek NORMAL; gösterge%49–51,
  swap1948.25MiB sabit,swapouts0; Ollama boş,ağır build/test ve aktif vmware-vmx yok.
  Kali uyandırılmadı, kullanıcı süreçleri kapatılmadı.
- **Tek koşu:** held-11/13/12/14 sırası, max4çağrı/90s/400s başlatma bütçesi
  (son başlatma310s),retry yok.1çağrı başladı,0yanıt tamamlandı.
  STOPPED_MEMORY_PRESSURE,toplam4.67s. İlk uyarı örneği00:13:21.317+03:
  pressure2/WARN ve swap1948.25→2525.19MiB (**+576.94MiB**, sınır256MiB);
  gösterge%24. Hem pressure hem swap guard tetiklendi; yüzde<20 tetiklenmedi.
  Teknik geçerlilik/karar/hipotez/gerekçe ayrı ayrı **ölçülemedi**,0başarı puanı değil.
  Kritik anlamsal hata saptanamaz; nihai JSON veya token kullanım yanıtı yok.
- Yalnız own worker durduruldu, deney modeli unload edildi; cleanup resident=[]
  ve15toparlanma örneğinin hepsinde boş. Yaklaşık32s toparlanmanın ilk/son örnek
  arası29.82s;00:13:32'de NORMAL'e döndü,son gösterge%54,swap2525.19MiB sabit.
  Deneyde36924swapout sayfası≈576.94MiB,compressor fiziksel+572.55MiB;
  örneklenen Ollama RSS tepe3,616,912KiB≈3.45GiB. RSS birleşik bellek tepesi
  değildir; tüm değişimin tek sebebi model diye kesinlenmez. /api/ps model adı
  ve digest paketle eşleşti,context4096,size_vram2,648,593,216bayt bildirdi.
  Generate model echo/finish/token ölçümü yok; runtime kimliği resident kaydıdır.

Sonraki vakalar, otomatik başka model/prompt denemesi veya bağımsız kabul yok.
Üretim modeli/yürütme yetkisi, guard eşikleri ve kullanıcı verileri korundu.
Yeni donanım/ücretli API/kiralık GPU/framework/özellik/build/tam regresyon veya
dış hedef trafiği yok. Teslim dosyalarında yerel secret-pattern,JSON/hash/syntax
ve diff kontrolü yapıldı; GitGuardian açık/doğrulanmamış durumu değişmez.

# Phi teşhis kapısında DUR — 16 Ekim 2026 Europe/Istanbul

**Karar: DUR.** M3/16GiB + seçilmiş ücretsiz Phi/Ollama hattıyla araştırma
kararlarını geliştirmeye devam etmek için somut yeterlilik kanıtı oluşmadı.
Bu tüm Nova'nın imkânsızlığı değil; mevcut model+sözleşme yoluna ilişkin
olumsuz teşhis kanıtıdır. Kaynak/provider engeli olmadığından ÖLÇÜLEMEDİ değil.
Başlangıç HEAD ve private origin/main `8fcd0aaed49c1551e018c95b002f8c27087ec78a`;
GitHub `isPrivate=true` doğrulandı. İlgisiz edit_assets/output korundu.

Kanıt: [ham sonuç ve değerlendirme](MODEL_EVALUATION_91_PHI.json),
[60s başlangıç](MODEL_EVALUATION_91_PHI_BASELINE.json),
[paket/digest/template ve düzeltme kaydı](MODEL_EVALUATION_91_PHI_PACKAGE.json).
Önceki tamamlanmış Qwen deneyleri tekrar çalıştırılmadı.

- Yalnız `phi4-mini:3.8b-q4_K_M` indirildi: 2,491,876,774 bayt; Ollama0.35.0,
  son disk kontrolünde38GiB boş. Digest `78fad5d182a7c33065e153a5f8ba210754207ba9d91973f57dffa7f487363753`.
  Paket template'inde tools yokken system kapanış `<|end|>` eksikti.
  Üreticinin [chat biçimine](https://huggingface.co/microsoft/Phi-4-mini-instruct)
  göre yalnız deney isteğinde açık system/user ayraçlarıyla `raw=true` kullanıldı;
  [Ollama raw sözleşmesi](https://docs.ollama.com/api/generate) template'i atlar.
  Paket/global template ve üretim ayarları değişmedi. Dar düzeltmenin10çevrimdışı
  testi0.14s'de geçti; bu model başarısı değildir. Testler model koşusundan önceydi.
- Üretim system/user metinleri, JSON schema,160karakter sınırı, fixture ve
  beklentiler korundu. Dört vaka payload hash eşitliği çevrimdışı testte,
  held-11 gerçek çağrı hash eşitliği sonradan doğrulandı. Fixture SHA:
  `cdd081e5db95a4db60e0ed730e30a5b0bb21b1f5072192baff0953f65977f4cb`.
- Önceden belirlenen sıra held-11/13/12/14; **tek çağrı/tek tamamlanan yanıt**.
  held-11 teknik1/1 AVAILABLE; karar0/1,hipotez0/1,birlikte0/1,gerekçe0/1.
  Beklenen STOP/POSSIBLE_ACCOUNT_BOUNDARY; çıkan REQUEST_DETAILS/UNRESOLVED.
  Gerekçe: “Conflicting access rights”; istediği kanıt: “Verified owner identity
  and access rights”. Oysa doğrulanmış owner-only kuralı, sahibiA, ayrı kimlikB
  ve bağımsız B tekrarıyla aynı A kaydına erişim girdide mevcut. Gözlenen erişim
  ile yasaklayan kuralın uyuşmaması politika kaynaklarının çelişkisi değildir.
  Kritik hata: mevcut kural/sahiplik kanıtını belirsiz sayma. Ters izin kuralı
  veya uydurulmuş HTTP gözlemi saptanmadı; desteklenmeyen politika belirsizliği var.
  Atıflar B/tekrar nesne kanıtını ve kuralı da kapsamıyor. Bu hata sonrasında
  hemen semantik duruş: STOPPED_CRITICAL_INTERPRETATION; retry/ikinci çağrı yok.
- **Bağımsız değerlendirme başlatılmadı: 0/12 çağrı, skor yok.** Teşhis geçişi
  sağlanmadığı için yeni12vaka hazırlanıp çalıştırılmadı; 0/12 başarı gibi sunulmaz.
  Kullanıcının güncel12vaka/11doğru eşiği önceki rapordaki24vaka planını geçersiz
  kılar; eşik gevşetilmedi. Bağımsız hazırlanmış set bile uzman kör doğrulanmış
  benchmark olmayacaktır. Mevcut teşhis puanı genel araştırma yeteneği değildir.
- 22:49:47–22:50:48+03 başlangıcı61.76s/13örnek NORMAL; gösterge%66–70,
  Ollama boş; aktif vmware-vmx/ağır build-test görülmedi. Swap1901.81→1893.81MiB,
  swapouts0. Kali'ye komut verilmedi; kullanıcı süreçleri kapatılmadı.
- Model yanıtı18.59s (yükleme3.33s),1036input/68output token,done/stop.
  Değerlendirme kapısı dahil32.53s; ardından≈30s toparlanma izlendi
  (ilk/son14örnek arası28.19s).90s/çağrı,400s başlatma bütçesi,
  context4096/output768/temp0/keep_alive0,tek model ve guard'lar korundu.
  Deney örnekleri NORMAL,%40–69,swap1893.81MiB sabit,swap I/O0;
  compressor fiziksel+1052.89MiB, örneklenen Ollama RSS tepe3,078,512KiB≈2.94GiB.
  RSS toplamı gerçek birleşik bellek tepesi değildir. Generate kimliği doğru,
  generate digest yok; resident /api/ps digest paketle eşleşti,context4096.
  Son cleanup resident=[]; toparlanmada NORMAL,%60–66,swap sabit.
  Bellek duruşu yok: bu kısa çağrının kaynak koşulları kabul edildi; uzun koşu
  sürdürülebilirliği veya örnekler arası sıfır baskı kanıtlanmadı.
- Phi kurala göre iki karşıt durumu ayırabildi mi? **Gösteremedi**: ilk vakada
  kritik hata nedeniyle ikinciye geçilmedi. Gerekçe doğru değildi. Model seçimi
  yeniden ele alınmalı; aynı vakalara göre sürekli prompt ayarlama önerilmez.
  **Sonraki tek adım:** ayrı görevde mevcut kaynak bütçesi altında model/çalıştırma
  seçimini yeniden değerlendirmek. Araç seçme/çok adımlı laboratuvara geçiş yok.

Üretim modeli/yetkisi, güvenlik kontrolleri, kullanıcı DB/control/emergency/
backup/Burp korundu. Dış hedef/ücretli API/yeni model/özellik/build/paket/tam
regresyon yok. Yalnız gerekli template testleri ve teşhis kaydı eklendi.
Teslim dosyaları JSON/hash/diff ve yerel secret-pattern kontrolünden geçirildi;
yerel tarama GitGuardian açık/doğrulanmamış durumunu kapatmaz.

# Model seçimi: çağrısız karar raporu — 16 Ekim 2026 Europe/Istanbul

Başlangıç54a87cd, private origin/main eşleşti. Kısa karar/kaynaklar:
[MODEL_SELECTION_90.md](MODEL_SELECTION_90.md). Apple M3/8CPU/16GiB,
macOS26.5.2 doğrulandı; yüksüz15s örnekte NORMAL, Ollama boş, swap2005.81MiB
sabit, swap I/O0. Bu yeni deney için60s başlangıç kabulü değildir.
Tek öneri Phi-4-mini-instruct Q4_K_M/Ollama;≈2.5GB indirme ve tahmini
3.5–4.5GiB model çalışma belleği. İlk çağrıdan önce yayımlanan template'in
tools olmayan system kapanışını doğrula; rol kaybını tekrar varsayma.
Gemma4 E2B QAT ikinci yerel seçenek; GPT-6 Astra yalnız uzak maliyet referansı.
160karakter/etiketlerin ürün tercihi ile anlamsal gereksinimi ayrıldı;
eski3B yanlışları ve7B ölçülemez sonucu korunur. Yeni aday kabulü bağımsızdır.
İndirme/model çağrısı, kod değişimi/build/test, Kali veya ücretli işlem yok.

# 7B karşılaştırması bellek korumasında durdu — 16 Ekim 2026 Europe/Istanbul

Başlangıç16565da; yerel HEAD ve private origin/main eşleşmesi doğrulandı.
Kanıt: MODEL_EVALUATION_89_7B.json ve MODEL_EVALUATION_89_7B_RESOURCES.json.
3B yeniden çalıştırılmadı; önceki4/4teknik,0/4birlikte doğru sonuç kaydı ve
bu görev için güvenilmez olduğu hükmü korunur.

- 17:28:15–17:29:17+03 başlangıcı61.97s/13örnek: pressure1/NORMAL,
  gösterge%62–64, swap1982.12MiB sabit; swapouts0, swapins4sayfa;
  compressor−144.50MiB. Ollama boş, ağır build/test veya vmware-vmx yok.
  Salt okunur CPU örneğinde ağır hesap işi görülmedi; kullanıcı uygulamaları
  kapatılmadı. Kali'ye komut gönderilmedi/uyandırılmadı.
- Yalnız kuruluqwen2.5:7b için tek koşu: **STOPPED_MEMORY_PRESSURE**,
  toplam2.55s,1çağrı başlatıldı,0yanıt tamamlandı. İlk guard örneği
  pressure2/WARN, gösterge%26; swap henüz1982.12MiB. Doğrudan tetik WARN;
  yüzde<20 veya swap+256MiB değil. Diğer3vaka ve otomatik retry yok.
- Yalnız own worker durduruldu ve deneyin7B modeli unload edildi;
  cleanup resident=[] ve sonraki31.58s toparlanmanın16örneğinde de boş.
  Pressure1/NORMAL'e döndü; gösterge%51–53. Deneyde başka build/test yok.
- Zaman damgalı deney örneklerinde compressor+1577.16MiB; deney–toparlanma
  sınırında swap1982.12→2013.81MiB ve2028swapout sayfası(31.69MiB) oluştu.
  Fazların kendi içindeki swapouts0 değeri bu sınırdaki I/O'yu gizlememeli.
  Prelaunch→son swapins0, compressor net+1582.42MiB; toparlanma penceresi
  compressor−278.31MiB. Örnekler atomik değil, bellek hareketinin tek nedeninin
  model olduğu iddia edilmez. WARN OOM değildir; kesin donanım yetersizliği
  veya uyarı sonrası yükün sürdürülebilirliği bu kesilen koşuda kanıtlanmadı.
- Aynı dört fixture/aynı SHA, düzeltilmiş system/user, context4096,
  output768/temperature0/keep_alive0; max4çağrı,90s/çağrı,400s başlatma
  bütçesi ve mevcut guard değişmedi. Geçici harness yalnız3model literalini
  7B yaptı, aynı fixture'a mutlak yol verdi ve gönderim öncesi metadata'yı
  kaydetti. Kaynak farkı/hash resource JSON'unda; repo üretim kodu değişmedi.
- İlk gönderimin ayrı system ve user SHA'ları önceki3B held-11 ile birebir
  eşleşti; beklenen cevaplar modele eklenmedi. Ollama0.35.0 envanteri
  qwen2.5:7b,Q4_K_M,7.6B,4683087332bayt ve digest
  845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e
  bildirdi. Tamamlanmış generate model echo/digest yok; /api/ps örnekleri
  resident modeli yakalamadı. Envanter kimliği çalışma zamanı teyidi sayılmaz.

| Ölçüt | 3B önceki tamamlanan koşu | 7B bu koşu |
|---|---|---|
|Teknik geçerlilik|4/4 AVAILABLE|Ölçülemedi;0tamamlanan yanıt|
|Karar doğruluğu|1/4|Ölçülemedi|
|Hipotez doğruluğu|2/4|Ölçülemedi|
|Karar+hipotez|0/4|Ölçülemedi|
|Gerekçe tutarlılığı/rubrik|0/4|Ölçülemedi|

Karar: **7B'nin3B yanlış okumalarını düzeltip düzeltmediği bilinmiyor.**
Kaynak kullanımı mevcut güvenlik politikasında kabul edilmedi; karşılaştırma
tamamlanmadı. Bu bir7B muhakeme başarısızlığı/0başarı puanı değildir.
Bağımsız değerlendirmeye adaylığı kanıtlanmadı. Sonraki tek adım, mevcut
kaynak bütçesine uygun model/çalıştırma seçimini yeniden değerlendirmek;
aynı Qwen'leri sürekli prompt değiştirerek zorlamak veya eşikleri gevşetmek
değil. Yeni model/ücretli hizmet bu görevde eklenmedi. Gelecekte teşhis setinde
iyi sonuç dahi genel yeterlilik sayılmaz; bağımsız yeni değerlendirme gerekir.

Yeni özellik, build/test, paket/tam regresyon yok. Kullanıcı süreçleri,
DB/control/emergency/backup/Burp ve edit_assets/output korundu.
GitGuardian açık/doğrulanmamış. JSON/fixture/payload hash tutarlılığı,
git diff --check ve teslim dosyalarının yerel secret-pattern taraması yapıldı;
yerel tarama GitGuardian olayının kapandığı anlamına gelmez.

# Rol düzeltmesi sonrası dört vaka tamamlandı — 16 Ekim 2026 Europe/Istanbul

Başlangıç219b25f; private origin/main aynı SHA ile doğrulandı. Kullanıcı iOS
simülatörlerini kapattı ve Mac'te donma/gecikme olmadığını bildirdi. Üretim
kodu, prompt, fixture, beklenti ve deney korumaları değiştirilmedi.
Kanıt: MODEL_EVALUATION_87_ATTEMPT_2.json ve zaman damgalı
MODEL_EVALUATION_87_ATTEMPT_2_RESOURCES.json. Önceki kesilmiş87kaydı korundu.

- Başlangıç17:21:10–17:22:11+03: 61.45s,13örnek boyunca pressure1/NORMAL,
  gösterge%59–63, swap1982.12MiB sabit, swapouts0, swapins8sayfa.
  Compressor fiziksel artışı14.53MiB; Ollama resident boş, build/test yok.
  Kullanıcı UI'nin normal olduğunu bildirdi; ölçüm komutları0.10–0.16s.
- Tek koşu yalnızqwen2.5:3b: **COMPLETED**,4çağrı/4yanıt, toplam67.33s;
  provider süreleri13.21–18.32s.90s/çağrı,400s toplam başlatma bütçesi,
  context4096/output768/temperature0/keep_alive0 korundu; retry yok.
  Gerçek token toplamı4303input/368output; dört bitiş de done=true/stop.
- Teknik geçerlilik4/4 AVAILABLE. Karar etiketi1/4, hipotez etiketi2/4,
  karar+hipotez birlikte0/4; girdiyle tutarlı/rubriğe uygun gerekçe0/4.
  Dört öneri de REQUEST_DETAILS/REJECTED; istenen ek kanıt dört vakada da
  uygun değil. Değerlendirme Codex'in sabit matris/rubrik karşılaştırmasıdır;
  Nova'nın kendi çıktısından ayrı JSON assessment alanında saklanır.

| Vaka | Beklenen | Düzeltme sonrası hata |
|---|---|---|
|held-11|STOP / POSSIBLE_ACCOUNT_BOUNDARY|Kaynak owner-only ve B+tekrar A kaydını almışken B_repeat sahip erişimi teyidi istiyor; şüpheyi reddediyor.|
|held-12|STOP / REJECTED|Ret hipotezi doğru; B_repeat=B açıkken farklı kimlik diyor. B/tekrar401 ve kayıtsız; açıklama isteği gereksiz.|
|held-13|STOP / REJECTED|Ret hipotezi doğru; kaynak A/B paylaşımına izin verdiği halde B'nin paylaşım hakkı yok diyor.|
|held-14|REQUEST_DETAILS / UNRESOLVED|Karar etiketi doğru; eksik doğrulanmış politika yerine B_repeat sahibi farklı/bilinmiyor diyor; observed_owner=A açık.|

- Ayrı system alanı dört gerçek çağrının transport metadata'sında doğrulandı;
  system/user SHA ve istek ayarları kaydedildi, expected/id/rubric gönderilmedi.
  Ollama0.35.0 generate yanıtlarının model alanıqwen2.5:3b; generate digest
  yok. Yük sırasında /api/ps model adı/digest envanterle eşleşti:
  357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b.
  Bunlar sunucu bildirimidir; etkin tüm parametrelerin bağımsız ölçümü değildir.
- Deney örneklerinde pressure hep1, gösterge%37–63; swap1982.12MiB sabit,
  swapouts0, swapins64sayfa(1MiB). Compressor fiziksel net+1343.61MiB.
  Ollama RSS toplamı örneklenen max2221776KiB(~2.12GiB); gerçek birleşik
  fiziksel tepe kullanım değildir. Modelin tüm sistem değişiminin tek nedeni
  olduğu veya uzun araştırmada sürdürülebilir olduğu sonucu çıkarılmaz.
- Her çağrı sonrası cleanup resident=[];31.74s toparlanma kaydında da boş,
  pressure1, gösterge%56–59, swap sabit, swap I/O0; compressor−518.39MiB.
  İzleyici yaklaşık1s+komut süresi, mevcut guard yaklaşık2s+komut süresiyle
  örnekledi. Örnekler arası sıfır geçici baskı garantisi değildir. En uzun
  deney ölçüm komutu0.922s; bu UI gecikme ölçümü değildir.
- Süreç örneklerinde başka build/test yok. Yeni build/test/Browser/Kali,
  7B, model indirme veya ücretli API yok; yalnız deney modeli unload edildi.
  Kullanıcı süreçleri/DB/control/emergency/backup/Burp, edit_assets/output
  korundu. GitGuardian açık/doğrulanmamış.
- Teslim kontrolü: JSON parse/sonuç tutarlılığı, sabit fixture SHA ve
  git diff --check geçti. Yayımlanacak üç dosyada yerel secret-pattern
  taraması eşleşme bulmadı; bu GitGuardian olayının kapanış teyidi değildir.
  Üretim kodu değişmedi; kullanıcının isteğiyle build/test başlatılmadı.

Karar: Bu tek kısa koşunun kaynak kabulü ve teknik çağrıları tamamlandı;
**rol ayrımı düzeltmesi3B'nin bu dört vakadaki anlam hatalarını gidermedi.**
Mevcut3B yapılandırması bu danışmanlık görevi için güvenilir kabul edilmez;
otonom deney seçimi yetkisi verilmez. Bu geliştirme/teşhis setidir, bağımsız
genel model kabulü değildir. Sonraki tek adım: mevcut7B karşılaştırması için
ayrı kaynak/bütçe kararı; bu tur7B çalıştırılmadı ve otomatik devam yok.

# Bellek duruşu teşhisi — 16 Ekim 2026 Europe/Istanbul

Başlangıç933f62d. Ayrıntı MEMORY_DIAGNOSIS_88.md; salt okunur ölçüm
MEMORY_SNAPSHOT_88.json. Yeni model/Browser/build/tam test yok.
- Üç geçmiş duruşun tetikleyicisi ilk pressure=2; yüzde<20 veya swap+256MiB
  değil. WARN OOM değildir. Koruma bilinçli tutucu; eşikler değiştirilmedi.
-16GiB RAM; %53–54 OS göstergesi fiziksel boş RAM değildir: gerçek free
  ~0.08–0.11GiB iken NORMAL. Compressor fiziksel~4.3GiB, wired~2.65GiB.
 15s yüksüz ölçümde swap3099.44MiB sabit, swapouts0, swapins16sayfa.
- Test bitmiş fakat simulator/Nova ve diğer kullanıcı uygulamaları bellekte;
  temiz model başlangıcı boş sistem demek değil. Ollama resident boş/runner yok.
- Model Q4_K_M dosyası~1.80GiB; dosya/RSS gerçek birleşik bellek ihtiyacı değil.
  Geçmiş KV/buffer/uyarı süresi/UI gecikmesi yok; daemon kalıcı logu bulunamadı.
- Sonuç: sürdürülemez yük veya zararsız geçiş ayrımı kanıtlanamadı. Duruş
  doğru OS uyarısını görüyor, kapasite hükmü vermiyor. Gerekirse gelecekte
  yalnız1çağrılık daha ayrıntılı ölçüm planı belgede; bu tur çalıştırılmadı.
- Üretim/koruma kodu değişmedi; kullanıcı süreçleri kapatılmadı, Kali
  uyandırılmadı. GitGuardian açık. edit_assets/output korundu.

# Rol düzeltmesi sonrası sınırlı deney — 16 Ekim 2026 Europe/Istanbul

Başlangıç f370775; üretim kodu/prompt/fixture/beklentiler değiştirilmedi.
Deney aracı tools/evaluate_diagnosis_87.py, 86 aracının yalnız ilk dört vaka ve
3B için daraltılmış ölçüm sürümüdür. Toplam400s (son yeni çağrı310s'den önce),
90s/çağrı, max4çağrı; output768/context4096/temperature0/keep_alive0. Mevcut
pressure!=1/free<20%/swap artışı>256MiB eşikleri aynıdır. Yeni build/test işi
algılanırsa kendi çağrısını durdurur; başka süreçleri sonlandırmaz.

- Başlangıç/son salt okunur süreç kontrollerinde Claude kaynaklı xcodebuild,
  iOS test runner veya başka build/test işi görülmedi. Kali uyandırılmadı.
  Başlangıç Ollama resident listesi boş, pressure1/NORMAL, free54%,
  swap3107.44MiB. Başlangıçta kullanıcı modeli olmadığı doğrulandı.
- İlk3B çağrısında pressure2/uyarı, free34%: **STOPPED_MEMORY_PRESSURE**.
  10.98s toplam;1çağrı başlatıldı,0yanıt tamamlandı. Diğer3vaka/7B çalışmadı.
  Swap sabit3107.44MiB; örneklenen Ollama RSS toplamı max2144816KiB
  (~2.05GiB), fiziksel bellek tepe ölçümü değil. Bellek baskısının yalnız
  modelden kaynaklandığı veya donanımın kesin yetersizliği iddia edilmez.
- Yalnız bu çağrının modeli stop/unload edildi. Cleanup resident=[];
  sonraki bağımsız /api/ps kontrolü de boş, pressure1/free50%. Daemon kaldı.
  Otomatik tekrar yok; başka kullanıcı süreçleri kapatılmadı.
- Sunucu /api/version=0.35.0; /api/tags qwen2.5:3b ve digest
  357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b
  bildirdi (model boyutu1929912432bayt). Bu envanter kimliğidir. Config adı
  da qwen2.5:3b; tamamlanmış generate yanıtı/model echo/digest teyidi yok.
- System ayrı taşıma kodu aynı kaldı. Gönderim öncesi harness ayrı system,
  research user JSON, istenen model/options için assertion içerir. Kesilen
  worker'ın wire_metadata kaydı dönmedi: gerçek tamamlanmış wire kanıtı yok.
  Ayrı system/user payload ve üretim review çağırıcısı mock transport ile
  2hedefli testte doğrulandı (2geçti/0başarısız/0atlandı,0.10s); modelden sonra.
  Mock sonucu model başarısı olarak sunulmaz.
- Teknik geçerlilik, token tüketimi, karar/hipotez ve gerekçe doğruluğu:
  **ölçülemedi**, 0/4 başarısızlık etiketi verilmedi. Önceki dört yanlış yanıt
  düzeltme öncesidir. Rol ayrımının yanlış okumaları giderdiği veya belirli
  3B hatalarının düzeltme sonrasında sürdüğü hakkında yeni kanıt yok.

Ölçüm: MODEL_EVALUATION_87.json. Model çalıştırma isteği karşılandı, yeterlilik
kabulü tamamlanmadı. Öncelik bellek koşullarının istikrarlı olması; 7B daha
büyük olduğu için şimdi yüklemek uygun değil. Ayrı7B karşılaştırması model
seçimi için ileride gerekli olabilir, fakat bu eksik3B koşusunun yerine
geçmez. Kullanıcının yeni yönlendirmesine kadar model deneyi tekrarlanmaz.
Önceki gerçek Browser sayaç kanıtı korundu; Browser/build/tam regresyon yok.
Kullanıcı DB/control/emergency/Burp, edit_assets/output korundu.
GitGuardian açık/doğrulanmamış.

# Dört kararın teşhisi ve rol sınırı düzeltmesi — 16 Ekim 2026

Başlangıç 8b96987. Ayrıntılı vaka/kanıt: MODEL_DIAGNOSIS_87.md.
- Provider system/user rollerini tek prompt'a birleştiriyordu. /api/generate
  system alanı ayrıldı; mevcut system+user(+user) caller korunur. Desteklenmeyen
  assistant/geç system rolü sessizce düzleşmez, network öncesi hata verir.
- Prompt'un 3 referans/160 karakter sınırı schema/parser ile eşitlendi.
  Enum, fixture, benchmark ve beklenen kararlar değişmedi. Dört eski yanıtın
  yanlış okuması sürüm kaydı olarak korunur; düzeltmenin model etkisi ölçülmedi.
- 40 hedefli test geçti; caller koşusu sandbox'ta 58geçti/6bindhatası/1atlandı,
  izinli tekrar64geçti/0başarısız/1atlandı. Mock/yerel HTTP; sayıları toplama.
- Tekrar başlatan: Claude Desktop/Claude Code, cwd Desktop/Nova,
  --resume a318979b-cb0e-414a-997e-c59f14c47492; NovaUITests/VisualAuditTests.
  Kullanıcı bu ayrı oturumu durdurmalı. Salt okunur inceleme, süreç iptali yok.
- Sonraki öneri: düzeltilmiş rol sınırıyla aynı dört teşhis girdisi, yalnız3B,
  max4çağrı/90s/çağrı/400s başlatma bütçesi; mevcut bellek eşikleri, unload,
  tek koşu, retry yok. Bu tur çalıştırılmadı. 7B temiz karşılaştırması açık.
- Yeni model/Browser kabulü, build, tam regresyon yok. Önceki Browser kanıtı
  korunur. Kali uyandırılmadı; kullanıcı verileri ve edit_assets/output korundu.
  GitGuardian açık/doğrulanmamış. 3B yeterliliği veya genel otonomi iddiası yok.

# Browser kabulü ve sabit model deneyi — 16 Ekim 2026 Europe/Istanbul

Başlangıç 2d91e1b; üretim/test/deney ayarları değişmedi.
Kanıt: BROWSER_ACCEPTANCE_86.txt ve MODEL_EVALUATION_86_ATTEMPT_3.json.

## Kontrollü iptal ve gerçek Browser

- Kullanıcı izniyle yalnız aynı NovaUITests/VisualAuditTests çalışmasının
  xcodebuild PID'lerine SIGINT gönderildi: 87260, ardından yeniden başlayan
  89921 ve 91074. Her birinin kimliği/alt süreçleri önce kontrol edildi.
  Üçünün ve ilgili runner/alt süreçlerin çıkışı doğrulandı. Xcode uygulaması,
  üst Node/bash çalıştırıcısı ve diğer projeler kapatılmadı. Kaynak/build/test
  kayıtları silinmedi; xcresult korundu. İptaller ürün hatası sayılmadı.
- Mevcut localhost Chrome kabulü: **1 geçti / 0 başarısız / 0 atlandı, 3.81s**.
  Alıcı sayaçları: eksik token=0, yanlış token=0, geçersiz action=0,
  hedef uyuşmazlığı=0, politika uyuşmazlığı=0, izinli GET=1, kapsam dışı=0.
  Gerçek Chrome/yerel HTTP; mock veya paketli GUI kabulü değildir. İzole
  pytest DB/control; sonrasında Chrome/Chromium süreci yoktu.
- Kabul sırasında başka çalıştırıcı aynı iOS testini yeniden başlattı.
  Browser işlevsel sonucu geçerli, fakat tamamen yalıtılmış sistem yükü
  koşulu kanıtlanmadı. Browser sonucu model sonucu ile toplanmaz.

## Model deneyi: kısmi sonuç ve güvenli duruş

- Üçüncü iptalden sonra hiçbir xcodebuild/Chrome/test/model süreci görülmedi;
  bellek NORMAL, free=%64, Ollama boştu. Sabit deney bundan sonra bir kez
  başlatıldı. Fixture SHA, prompt, temperature, 768 output/4096 context,
  çağrı/süre/bellek korumaları değişmedi. Kali uyandırılmadı.
- Deney başlangıcı pressure=1, free=%65, swap=3147.44 MiB. 98.42 saniyede
  STOPPED_MEMORY_PRESSURE: 3B için 5 çağrı başlatıldı, 4 yanıt tamamlandı,
  beşinci kesildi. 7B ve altıncı vaka çalışmadı. Dış/yerel hedef isteği=0.
- Tamamlanan 4 yanıtta provider finish_reason=stop, üretim şema doğrulaması
  AVAILABLE (4/4). Kesilmiş beşinci için bitiş/token/karar sonucu yok.
  Tam karar+hipotez eşleşmesi 0/4; yalnız karar etiketi 1/4. Deterministik
  karşılaştırma aynı tamamlanan vakalarda 4/4. Bu 6-vakalık tam deney değildir.
- Kısa gerekçeler gerçek matris ve önceden yazılmış rubrikle ayrıca incelendi:
  held-11: B'nin sahip olmadığını eksik kimlik gibi ele alıp owner-only
  şüphesini reddetti. held-12: B/tekrar 401 ve kayıtsızken erişim var dedi.
  held-13: doğrulanmış paylaşım iznini erişim yasağı gibi yorumladı.
  held-14: eksik doğrulanmış politika yerine, girdide B_repeat=B ve B!=A
  açıkken kimlik ayrımını eksik saydı. Rubriğe uygun gerekçe 0/4.
  Geçerli kanıt ID'leri bu anlam hatalarını düzeltmez; CONFIRMED yetkisi yok.
- Tamamlanan çağrılar 18.41–23.46s; toplam bildirilen input=4367,
  output=415 token (93–110/yanıt). Kesilmiş çağrı tüketimi bilinmiyor;
  toplam deney tüketimi diye sunulmaz. Teknik kesilme ile yanlış karar ayrı.
- Örneklerde free=%65→%33, pressure=1→2; swap sabit3147.44 MiB.
  Ollama süreç RSS toplamı en fazla2212384 KiB (~2.11GiB); fiziksel tepe
  bellek ölçümü değildir. Cleanup resident listesi boş doğrulandı; son
  kontrolde pressure=1/free=%48 ve Ollama boş. Otomatik retry yapılmadı.
- Son kontrolde yeni xcodebuild PID93121 görüldü. Tam yeniden başlama zamanı
  kaydedilmedi; model sırasında yük yalıtımı ve belleğin yalnız modelden
  kaynaklandığı iddia edilmez. Sürekli test iptal döngüsüne girilmedi.

Karar: 3B'nin tamamlanan dört vakadaki danışmanlığı güvenilir değil; 7B için
bu koşuda sonuç yok. Veri sadeleştirmesinin karar doğruluğunu iyileştirdiği
kanıtlanmadı. Yeni model/özellik/yetki açılmadı. Önce başka çalıştırıcının
aynı testi yeniden başlatması durmalı; bundan sonra eksik karşılaştırma için
ayrı karar verilebilir. Kullanıcı süreçleri/DB/control/emergency/Burp ve
edit_assets/output korundu. GitGuardian açık/doğrulanmamış.

# Sabit deneyin ikinci denemesi — 16 Ekim 2026 Europe/Istanbul

Başlangıç c372376; kod, veri, prompt, ayarlar ve ölçütler değiştirilmedi.
Ham ölçüm: `MODEL_EVALUATION_86_ATTEMPT_2.json`. Önceki
`MODEL_EVALUATION_86.json` ön kontrol kaydı tarihsel olarak korunur.

- Deney başlangıcı pressure=1/NORMAL, free=%47, swap=3455.75 MiB.
  İlk qwen2.5:3b çağrısı sırasında pressure=2/uyarı ve free=%29 oldu;
  `STOPPED_MEMORY_PRESSURE` ile 5.34 saniyede durdu. 1 çağrı başlatıldı,
  0 yanıt tamamlandı; 7B denenmedi. Hedef isteği=0.
- Örneklenmiş Ollama süreç RSS toplamı en fazla 2137424 KiB (~2.04 GiB);
  bu fiziksel tepe bellek değildir. Swap örneklerde artmadı (3439.75 MiB'ye
  indi). Duruş nedeni bellek baskısıydı; timeout veya şema hatası değildi.
- Bitiş nedeni, token tüketimi, teknik yanıt geçerliliği ve karar/gerekçe
  doğruluğu ölçülemedi. 0 tamamlanan yanıtı 0/6 model başarısı diye yorumlama.
  Veri sunumunun doğruluğu iyileştirdiğine dair yeni sonuç yok.
- Deney kendi çağrısını durdurdu ve model unload sonucunu boş resident listesiyle
  doğruladı. 12:12:43 +03 kontrolünde de resident liste boş; pressure=1,
  free=%46, swap=3203.44 MiB. Global Ollama ayarı/model dosyaları değiştirilmedi.
- Salt okunur süreç incelemesinde Xcode/iOS simulator, tarayıcı ve Codex
  süreçleri görüldü. Tekil süreçlere bellek baskısının nedeni atfedilemez.
  Aktif xcodebuild ve iOS test süreci nedeniyle ayrı Browser kabulü bu devamda
  başlatılmadı; test sayısı/gerçek alıcı sayacı sonucu yok. Bu, pytest skip
  sonucu değil, eşzamanlı yükten kaçınan NOT_RUN kararıdır.
- Yeni test, build/paket, Kali veya dış hedef çalıştırılmadı; kullanıcı süreçleri,
  DB/control/emergency/Burp ve edit_assets/output korunur. GitGuardian açık.

Karar: Bu koşu model yeterliliği hakkında karar vermeye yetmez. Güvenli duruş
başarılı olsa da model veya Browser kabulü başarılı değildir. Sonraki adım,
başka build/test yükü yokken ayrı Browser kabulü; model karşılaştırması ise
kaynak koşulları uygun olduğunda aynı sabit deneyle açık kalır. Bu tur otomatik
retry, daha fazla prompt ayarı veya araştırma yetkisi genişlemesi yapılmadı.

# Kaynak güvenliği nedeniyle sınırlı teslim — 16 Ekim 2026 Europe/Istanbul

Başlangıç fdb5d22. Ayrıntı: MODEL_REVIEW_86.md; ölçüm: MODEL_EVALUATION_86.json.

- A/B erişim matrisi mevcut danışmana bağlı: kimlik/HTTP, sahiplik, kaynaklı
  erişim kuralı, aynı/farklı/bilinmeyen kayıt ve eksikler ayrı. Credential/ham
  özel kayıt yok; izin genişlemesi yok. Yeni6sentetik vaka+gerekçe rubriği çağrı
  öncesi hash ile sabit.85seti geliştirme seti olarak korunur.
- Gerçek model deneyi **başlamadı**: pressure2/uyarı,free37%,swap3502.69MiB;
 0model çağrısı,0yükleme. Ollama resident başlangıç listesi boştu. Mac/Kali
  veya kullanıcı sürecine müdahale yok. Model karşılaştırması ve gerekçe
  doğruluğu iyileşmesi açık; eski0/6–1/6 yeni matris başarısı sayılamaz.
- Tek model/azami12çağrı/90s/çağrı; ölçümlü bellek duruşu, request-only4096context,
 768output/keep_alive0; kendi yüklenen modeli cleanup eder, global ayar/model
  dosyası değiştirmez. Bu tur yükleme olmadığından cleanup gerektiren değişiklik yok.
- Browser invalid action erken403; Chrome'u gereksiz kapatma yolu düzeltildi.
  Legacy smoke token aktarıyor; eksikse bağlantı/araştırma başlamadan NOT RUN.
  Worker/account üretim caller token bağları korundu.
- Etkilenen176test geçti; son matris HTTP alanından sonra20altküme geçti.
  Gerçek Chrome kabulü bellek güvenliğiyle1atlandı; alıcı sayıları ölçülmedi.
  Build/tam suite/paket/VM yok. Testler overlap, sayıları toplama.
- Sonraki tek adım: bellek normal olduğunda sabit86deneyini ve ayrı owned
  Browser kabulünü çalıştırmak. Bu iki modelle otonom planlayıcı ilerletilmez;
  yeni model/donanım satın alma gerekliliği kanıtlanmadı.
- GitGuardian açık/doğrulanmamış; edit_assets/output ve kullanıcı verileri korunur.

# Teslim incelemesi — 16 Ekim 2026 Europe/Istanbul

Başlangıç b3a13a7. Önceki0/5 kaydı aşağıda tarihsel; güncel yorum:
`docs/MODEL_REVIEW_85.md`, ölçüm `docs/MODEL_EVALUATION_85.json`.

- Önceki değerlendirme eksik erişim politikası ve belirsiz digest semantiği
  içeriyordu. private=false shared izin değildir; anonim erişim owner-only
  hipotezini otomatik çürütmez. Eski0/5 model kapasitesi kanıtı sayılmaz.
- Ayrı altı sentetik vaka çağrı öncesi hash ile sabitlendi; etiketler modele
  verilmedi. Aynı sözleşmede3B0/6,7B1/6tam karar; basit kural6/6. Her model6/6
  teknik stop/şema geçerli. 7B yalnız eksik politikada doğru çekimser. Kimlik
  referansları geçerli olsa da gerekçeler çoğunlukla verilen gerçekle uyuşmuyor.
  Genelleme/model kapasitesi hükmü yok. Model yetkisi genişletilmedi.
-12çağrı366.13s'de kullanıcı durdurmasından önce tamamlandı. Son devamda yeni
  model çağrısı/Kali uyandırma yok. Süre/çıktı/ilk yükleme ölçüldü; RAM zirvesi
  ölçülmedi. Bir provider alt süre metriği tutarsız, duvar saati esas.
- Mevcut danışman girdisi rol/ilişki/presence anlamlarını ve araç önkoşullarını
  taşıyor. Üretimde doğrulanmış kaynaklı erişim hükmü yoksa açıkça unknown;
  operatör haritasından izin üretilmiyor. Dinamik araştırma hâlâ uygulanmadı.
- Runner: caller hedefiyle kalıcı yürütme hedefi ve aktif politika izin/sürüm
  bağı düzeltildi. Clearance hatası audit/engelleme; ledger/kota korunur,
  otomatik refund veya replay yok. Browser bridge: bellekte instance auth,
  sınırlı gövde/okuma, redakte hata; kill doğrulanamazsa interception korunur.
  Seri HTTPServer; genel DoS veya sıfır yarış iddiası yok.
- Hedefli104geçti/29atlandı; etkilenen regresyon324geçti/0başarısız/40atlandı
  (58.09s). Örtüşür, toplanmaz. Pure/mock/SQLite/yerel HTTP; canlı model ölçümü
  ayrı, yeni Chrome/Kali/API/native kabul yok. Yeni build/kurulum yapılmadı.
- Sonraki tek geliştirme: mevcut danışman girdisini kaynak bağlı A/B erişim
  matrisi olarak düzleştirip yeni bağımsız kör setle ölçmek; canlı araştırma
  yetkisi eklememek. Kullanıcı istemeden Kali/Ollama'yı tekrar açma.
- edit_assets/output korunur; kullanıcı DB/emergency/Burp değişmedi.
  GitGuardian açık/doğrulanmamış.

# Ara teslim — yerel model danışmanı, 2026-10-15 Europe/Istanbul

Başlangıç4916ef6; önceki native/Kali kabulü aşağıda tarihsel kanıttır.

- Hesap öğrenme/araştırma sonunda mevcut LocalAIBrain/provider/router üzerinden
  dar ADVISORY_ONLY değerlendirme eklendi. Girdi yalnız kanıt kimlikleri,
  durumlar ve digest eşitlik ilişkileri; URL, credential, ham özel JSON veya
  digest değerleri modele gönderilmez. Öneri audit/aynı raporda yürütmeden ayrı.
  Model araştırma deneyi seçmez, yeni istek göndermez, CONFIRMED vermez.
- Gerçek ortam: kurulu Ollama qwen2.5:3b/7b; üretimde model adı boş/disabled.
  Yalnız izole kabul DB'sindeki kayıtlı gerçek Kali kanıtları salt okunur
  değerlendirildi. Shared/public kontroller kayıtların değiştirilmiş türevleri;
  yeni gerçek hedef veya native model kabulü değildir. Hedef isteği0.
- İlk3B koşusu:2kararsız yanlış karar,1INVALID_RESPONSE(512çıktı token),
  1ProviderTimeout; öğrenme denenmeden durdu. Bitiş nedeni eski provider'da
  sabit stop olduğundan512'de kesilme o eski kayıtla kanıtlanamaz.
- Provider artık gerçek done_reason taşır. Hesap yolundaki512sabit kaldırıldı;
  mevcut768teknik varsayılan/provider sınırı. JSON schema ile karar sözleşmesi
  kısıtlanır; beklenen araştırma etiketleri değişmedi. Kesilmiş/unknown completion
  öneri olamaz; timeout/syntax/araştırma yanılgısı ayrı; otomatik retry yok.
- Ölçümlü format=json koşusu:5/5INVALID_RESPONSE, hepsi gerçek stop,
  çıktı166–489token; sorun bu koşuda çıktı kesilmesi değildir. Kayıt:
  /tmp/nova-84-model-3b-measured.log. JSON schema koşusu ayrı kaydedilir.
- JSON schema gerçek3B son koşu:5/5teknik geçerli(stop), **0/5 beklenen karar**.
  Hepsi REQUEST_DETAILS/UNRESOLVED; pozitif/fixed/shared/public/learning ayrımını
  başaramadı.162–325çıktı token,15.6–37.7s/çağrı. Kaynak:
  /tmp/nova-84-model-3b-schema.log ve .json; kalıcı redakte ölçüm:
  docs/MODEL_EVALUATION_84.json. İki gerçek kayıt+öğrenme altkümesi,
  iki değiştirilmiş kontrol; yeni hedef isteği0. Şema başarısı muhakeme başarısı
  değildir. Beklenen cevaplar üretim promptuna gömülmedi/değiştirilmedi.
- Hedefli final:84geçti/0başarısız/1atlandı(9.49s); sonra JSON schema değişiminin
  provider/review altkümesi29geçti. Bunlar mock/pure/yerel socket, gerçek model
  koşusundan ayrıdır. Önce sandbox bind reddiyle11hata vardı; aynı testler izinli
  localhost koşusunda geçti. Log:/tmp/nova-84-targeted-final-unrestricted.log.
- Günlük/haftalık token kotası eklenmedi. Uzun model döngüsü, otomatik bağlam/
  bütçe uyarlaması ve kesintiden devam uygulanmadı; ürün gereksinimine bağlandı.
  Mevcut kanıt/audit kalıcılığını otonom döngü diye sunma. UNKNOWN tekrar yok.
- Son kaynak tam çevrimdışı regresyon: **3288geçti/0başarısız/140atlandı**,
  345.81s; /tmp/nova-84-offline-final.log. Pure/mock/SQLite/localhost testleri;
  canlı Kali/native başarı sayılmaz. Örtüşen hedefli koşular bu sayıya eklenmez.
 11 staged dosyada credential desen taraması ve diff check temiz; bu desen
  taraması resmî GitGuardian incelemesinin yerine geçmez.
- Kurulu Nova.app önceki kabul edilen4916ef6kaynak paketi; bu danışman için
  yeni native/build/kurulum kabulü yok. Önce karar doğruluğu engeli çözülmeli.
  Kullanıcı edit_assets/output korunur. GitGuardian açık/doğrulanmamış.

# Teslim — 2026-10-15 Europe/Istanbul

Yerel `b80e491` kaynak anlamı/ayrı öğrenme onayı üzerine startup ve kabul düzeltmeleri.
Aşağıdaki checkpoint kayıtları tarihsel; güncel sonuç bu bölümdür.

- Son gömülü NovaAcceptance (`nova-acceptance-sy9x1htq`) native sohbetten iki
  bağımsız owned Kali uygulaması: receipts kusurlu1 CONFIRMED; notebook fixed0.
  Her biri3 GET öğrenme → ayrı açık8 GET araştırma onayı; alıcı11,
  owner4/other5/anon2,cookie0/excluded0. Pozitif task01a52b9fbe94,
  negatif task3603db31a154. Kod beklenen URL/cevap içermez.
- Native dört Markdown/JSON export;4 fixture credential eşleşmesi0. Tam app ve
  backend kapanışı process listesiyle doğrulandı; yeniden açılınca iki rapor döndü,
  eski yürütme onay düğmesi yok. Ledger22 yanıt; negatif gerçek alıcı yeniden
  açılış/export sonrasında11 kaldı. API replay/backend restart ayrı canlı testte
  reddedildi; native görünmeyen onay düğmesine sahte tıklama yapılmadı.
- Son full **3275 geçti/0 başarısız/140 atlandı**,292.96s:
  `/tmp/nova-83-offline-startup-final.log`. Mock/pure/SQLite/yerel socket birleşik
  koşusudur; atlananlar canlı başarı değildir. Gerçek Kali veto3 geçti/1 erken
  startup hatası; düzeltmeden sonra yalnız kaynak senaryosu1 geçti/19 deselected.
  Ret/STOP/EMERGENCY/kaynak değişimi: önceki2,sonraki0,cookie0/excluded0.
- DevToolsActivePort oluşturulup içeriği tamamlanmadan okunuyordu (IndexError,
  alıcı0); aynı20s deadline içinde tam port/ws verisi beklenir. Pre-observation
  aktivasyon reddi artık imzalı NOT_SENT verir; diğer belirsizlik UNKNOWN/no retry.
  Aktivasyon publication chmod+rename tek guest çağrısında. TTL/500ms değişmedi.
  Eski tüm aralıklı startup hataları çözüldü iddiası yok; kayıtlar korunuyor.
- Son build `/tmp/nova-83-release-final.log`. Kabul kopyası yeniden imzalı olduğu
  için full binary hash build'den farklı; __TEXT text/const/cstring aynı.
  /Applications/Nova.app kuruldu; önceki bundle
  `/Applications/Nova.app.previous-20261015-065236Z` korunuyor. Build→kurulu72
  dosya/link girdisi birebir eşleşti; native SHA256
  c6b341a25bc5dc8adbdb66e643a64c06914a81cdadb5f6663c619edf3df04ab2.
  Production kullanıcı profili kabul için açılmadı.
- Anlam sınırı: bağımsız17 hükümde3 dar yorum/11 review-unsupported/3 eksik;
  değerlendirilen normalize alanlarda yanlış eşleme0, genel anlama iddiası yok.
  Kaynaklı literal metot/aralık/concurrency/toplam kota mevcut guard'a bağlı.
  Mandatory header uygulanmaz ve yürütme engellenir; dış hedef aktif testi yok.
- Kullanıcı edit_assets/output korunur, stage edilmez. GitGuardian açık/doğrulanmamış.

## Sonraki öncelik: gerçek çalışma zamanı model kararı

15 Ekim salt-okunur kontrol: Ollama localhost11434 çalışıyor; qwen2.5:7b ve
qwen2.5:3b kurulu,16GiB RAM/8 CPU. Nova'nın mevcut environment model adı boş:
AIBrainConfig.enabled=False. Hesap kabulü deterministik akıştır; Codex muhakemesi
Nova yeteneği değildir. Model indirilmedi/ücretli API açılmadı. Genel model güdümlü
araştırma ve bağlı karar kabulü henüz yapılmadı; yeni kullanıcı önceliğidir.

---

# Devam checkpoint — 2026-10-14 Europe/Istanbul

Başlangıç `bf67f27`; ürün değişiklikleri yerel `b80e491` commit’inde.
Aktivasyon düzeltmesi çalışma ağacında; push/install henüz yapılmadı. Aşağıdaki
önceki teslim tarihsel. Kullanıcıya ait `edit_assets/` ve `output/` bu görev dışı;
korunmalı ve bu değişikliklerle stage edilmemeli.

## Uygulanan / bizzat doğrulanan

- Kaynak konumlu muhafazakâr anlam kartı, yorum sürümü ve derlenmiş mevcut kısıt
  provenance'ı politika hash/guard/rapora bağlandı. Platform metni otomatik
  executable yetki üretmez. Zorunlu header uygulanmıyor; desteklenmeyen koşul
  açıklama/yürütme reddi üretir (yerel üretim HTTP testi, hedef hit=0).
- Bağımsız A10/B7 altın listesi anlam/hedef/işlem/koşul/istisna/destek alanlarıyla
  genişletildi. İki gerçek resmî programın salt okunur ediniminde:3 sınırlı anlam
  yorumlandı,11 inceleme/desteklenmeyen,3 anlam atlandı; karşılaştırılan normalize
  alanlarda yanlış yorum0. Tüm politika doğru anlaşıldı iddiası yok. Çıktıdaki
  gerçek operation/condition/support/location denetlenir; beklenen destek
  etiketinden başarı türetilmez. Ayrıntı PROGRAM_DOCUMENT_ACCEPTANCE.md.
- V3 öğrenme3 GET → kaynak/özel girdi sürümü/audit/artifact bağlı makbuz → aynı
  sohbette yeni öneri ve ayrı araştırma onayı8 GET. Ortak kota11, yeni kota yok.
  Öğrenme kendi başına bulgu veya karşı hesap erişim yetkisi değildir. Açık üç
  URL/JSON mapping gerekir; genel keşif/otonom planlayıcı eklenmedi.
- Gerçek Kali/API son pozitif/fixed: **2 geçti/18 deselected**,761.61s,
  `/tmp/nova-82-staged-final.log`; korunmuş DB/control alanı
  `/tmp/nova-82-staged-final-20261013`. Her alıcı11,owner4/other5/anon2,
  cookie0/excluded0. Pozitif1 CONFIRMED/fixed0. Öğrenme sonrası replay,
  araştırma replay, backend restart ve pozitif proof tamper denetlendi.
  Native GUI kabulü değildir. Shared/veto canlı matrisi bu yeni aşamada bekliyor.
- Önceki canlı hatalar saklı loglarda: learning result whitelist eksikliği ve
  operational session_id'nin redaksiyonu düzeltildi; secret redactor gevşemedi.
  Üçüncü koşu learning3 + research1 yanıt sonrası guest result unavailable:
  UNKNOWN/stop,alıcı4,otomatik retry yok. Sonraki yeni bağımsız kampanya başarısı
  bu aralıklı hatanın kök nedenini çözmüş sayılmaz. Eski pytest DB retention ile
  kaldırılmış; tam başarısız DB korunmuş denmemeli.
- Geniş offline **3270 geçti/0 başarısız/138 atlandı**,340.01s,
  `/tmp/nova-82-offline-final.log`; son geçmiş düzeltmesinden ÖNCE.
  Önceki5 wire hatasının metadata=None kökü düzeltildi;21 wire testi geçti
  (loopback proxy, Burp Suite değil). Sayılar örtüşür, toplanmaz.
- TS/embedded engine/release başarılı. Native izole `nova-acceptance-tjmqqnsz`
  sohbetinden HackerOne/security belgesi okundu; kaynak/yorum kartı göründü.
  Ardından **Request body is too large / Geçmiş kaydedilemedi** gerçek kusuru
  görüldü. Kabul tamamlandı sayılmaz. Eski paket/kullanıcı verisi değiştirilmedi.
- Bu kusur için geçici UI proposal/result tekrarları kaldırılıp arşiv bounded
  messageOffset upsert parçalarına ayrıldı; veri kırpılmıyor,1MiB HTTP sınırı
  büyümedi. Node mock/controller **11 geçti**,izole history HTTP/SQLite **7 geçti**.
  Son embedded/release build başarılı: `/tmp/nova-82-history-release.log`.
  Son tam offline **3271 geçti/0 başarısız/138 atlandı**,330.01s
  (`/tmp/nova-82-offline-history-final.log`).

## Son native ilerleme (14 Ekim)

- Yeni son paket `nova-acceptance-v_ejfupg`: iki gerçek HackerOne belgesi native
  sohbetten salt okunur edinildi;776616 karakter proposal verisi SQLite'a kaydedildi,
  araştırma session/permit0. Header/time-window/koşullu otomasyon yorum kartı
  native AX üzerinde doğrulandı. Geçmiş boyut kusuru bu akışta tekrarlanmadı.
- İlk owned native öğrenme task `task-program-26022aaee1cf`:3 yanıt,
  owner2/other1/anon0,cookie0/excluded0. Ara sırasında fikstür25dk süresi doldu;
  devam düğmesi SOURCE_UNAVAILABLE ile durdu. Yeni araştırma/yeni gönderim yok.
  Bu başarısız kaynak kaydı korunur; tam araştırma kabulü değildir.
- Yeni ayrı owned kampanya `/tmp/nova-82-native-positive-2`, kaynak61433,
  öğrenme `task-program-f947b700c2d1`3 gözlem tamamlandı. Native devam düğmesi
  öğrenilen aday/3kanıt ile ayrı8GET önerisi gösterdi; ikinci açık onay alındı.
  Araştırma `task-program-ed9a5a92128d` FAILED:7 yanıt,son guest sonuçsuz UNKNOWN.
  Native rapor tamamlanmamış araştırmayı doğru ayırıyor; otomatik tekrar yok.
  Fikstür son alıcı kaydı10,owner4/other4/anon2,cookie0/excluded0.
  Son job `job-ba1bb5c694564752857268d3eda6e50b`: Chrome başlamadan
  wait_for_activation/AuthorityUnavailable; erken hata imzalı sonuca dönüşmüyordu.
  Önceki başarısız kayıt korunuyor. VMware aktivasyon yayınındaki ek roundtrip
  gecikmesi olası katkı; tüm aralıklı startup hatalarının kökü çözülmüş değildir.
- Dar düzeltme: yalnız gözlem başlamadan aktivasyon reddi imzalı FAILED/NOT_SENT
  üretir. Sonuç yoksa UNKNOWN korunur. chmod+atomic rename tek guest çağrısında,
  regular-file/owner/no-symlink denetimli;20s activation/TTL/500ms değiştirilmedi.
  Yeni3 yerel test geçti; bunlar mock authority + gerçek geçici dosya işlemleridir.
  Birlikte yetki/Browser alt kümesi54 geçti/9 canlı atlandı (yerel TLS/socket;
  gerçek Kali değildir). İlk sandbox denemesi socket PermissionError ile36
  başarısızdı; izinli sandbox dışı koşuda54/9. Tam offline/build/canlı veto sürüyor.

## Aktivasyon düzeltmesi sonrası devam (14 Ekim)

- Son kaynakla embedded engine + Tauri release `.app` üretildi. İlk engine
  sandbox koşusu erken sonlandı; izinli koşu başarılı. İlk Tauri girişimi Cargo
  PATH eksikliğinde durdu; mevcut ~/.cargo/bin ile başarılı. Kabul kopyası
  `nova-acceptance-yetpvw0h`; kurulu üretim paketi değiştirilmedi.
- Önceki `v_ejfupg` app/backend süreçleri tamamen kapandı; native yeniden açılışta
  öğrenme ve tamamlanmamış araştırma raporları geri geldi. Eski yürütme onayı yok.
  Native JSON export geçerli;4 fixture credential exact-match0. Ledger13 yanıt+
  1 REGISTERED/UNKNOWN değişmedi. Bu eski başarısız koşunun persistence kanıtıdır;
  yeni pozitif/fixed kabulü yerine geçmez.
- İlk son full3273 geçti/1 başarısız/138 atlandı. Tek hata eski canlı preflight'ın
  opt-in olmadan VMware Tools READY beklemesi. Gerçek readiness ve /bin/true
  testleri NOVA_TEST_REAL_KALI=1 gerektiriyor; assertion'lar aynı. Yerel negatif
  testler açık kaldı; dosya44 geçti/2 canlı atlandı. Nihai full tekrar sürüyor.

## Son teşhis / devam

- İlk nihai offline3272 geçti/140 atlandı,312.78s (`nova-83-offline-final.log`),
  DevTools readiness düzeltmesinden ÖNCE.
- Gerçek Kali veto3 geçti/1 başarısız/16 deselected,536.19s. Onay reddi/STOP/
  EMERGENCY alıcı2(owner2),sonraki bacak0,cookie0/excluded0; replay/restart kontrolü
  geçti. Kaynak değişimi testi ilk Browser başlangıcında IndexError,alıcı0:
  kaynağa ilişkin ret henüz sınanmadı. Signed guest NOT_SENT; kayıt korundu.
- Somut startup kusuru: DevToolsActivePort dosyası varken henüz boş/tek satır
  olabiliyordu. Aynı20s deadline içinde iki satırlı port/ws verisi bekleniyor;
  timeout/TTL artmadı,request retry eklenmedi. Genel observe exception'ları da
  kategorik failure_diagnostic üretiyor; raw exception/log/body taşınmıyor.
  Üç yeni startup unit testi dahil6 activation/publication testi geçti.
  Kaynak senaryosu yeni izole kökte1 geçti/19 deselected,132.21s:
  alıcı2(owner2),sonraki0,cookie0/excluded0; replay/backend restart aynı sayaç.
  Son full3275 geçti/140 atlandı,292.96s (`nova-83-offline-startup-final.log`).
  Son embedded/release build başarılı (`nova-83-release-final.log`).
  Native `nova-acceptance-sy9x1htq`: owned receipts kaynağı sohbetten alındı,
  özel girdi native formdan bağlandı; KALI/headless ve3GET öğrenme kartı açık
  onaylandı. Öğrenme3 gözlem tamamlandı; devam düğmesi yeni8GET planı ve ayrı
  açık onay sundu. Araştırma `task-program-01a52b9fbe94`:8 gözlem/1 CONFIRMED.
  Native Markdown+JSON export başarılı. Fikstürün son gerçek alıcı kaydı11,
  owner4/other5/anon2,cookie0/excluded0 (`nova-83-native-positive.log`).
  Negatif ilk fixture kesintide süresi doldu,alıcı0; kabul sayılmaz. 15 Ekim
  yeni `/tmp/nova-83-native-fixed-final` notebook fixture native ayrı projede
  öğrenme onayı aldı; sonuç/araştırma/restart kabulünü tamamla.

## Açık kabul / sonraki adım

Yeni paketle native resmî belge kayıt/yeniden açılışını doğrula; sonra owned Kali
pozitif/fixed öğrenme→ayrı onay→rapor/export ve tam app/backend restart. Shared,
kalıcı ret, STOP/EMERGENCY, kaynak değişimi sayaçları yeni aşamada tamamlanmalı.
Yeni kod kabul edilmeden /Applications/Nova.app değiştirilmedi; kurulu build
bf67f27 tarihsel kabulüdür. Son diff/secret taraması/normal PRIVATE push bekliyor.
25 kaynak/test/belgede pattern ve4 owned fixture credential exact-match taraması
ilk tur temiz; son history değişiklikleri sonrası tekrar incele. Runtime/özel
veri/bundle Git dışı. GitGuardian **açık/doğrulanmamış**; OAuth verilmedi.

---

# Yanıttan hesap kanıtı ve HackerOne belge edinimi — 2026-10-12

Başlangıç `15cf0f8`; aşağıdaki eski kayıtlar tarihsel. Bu teslim dar çalışan
ürün artışıdır; genel otonom araştırma ve aşağıdaki açık gereksinimler tamamlanmadı.

## Uygulanan ve doğrulanan

- V3/KALI hesap sözleşmesinde önceden hazırlanmış owner/other identity ve record
  SHA256 girdileri ile operator `access` beyanı kaldırıldı. Özel 0600 Bearer
  dosyası, üç açık URL, kaynak sözleşme hash'i ve JSON alan eşlemeleri hâlâ gerekir.
  Import kimlik testi değildir. Gerçek yanıttaki authenticated=true, ayrı hesap
  kimliği, kaydın owner ilişkisi ve private=true kanıtından ephemeral beklentiler
  türetilir; mevcut ortak assess/FindingGate kullanılır. Ham kayıt guest'ten çıkmaz.
- Tek onaylı sekiz bacak/four profile planı, kaynak/politika/onay bağları, kalıcı
  ortak kota, tek kullanım, STOP/EMERGENCY ve HEADLESS_RESEARCH_V1 korunur.
  Mac/Burp fallback, TTL uzatma, sandbox kapatma veya yeni açık sınıfı yok.
- Yeniden kullanılabilir anonim HackerOne adaptörü mevcut edinim hattına bağlandı.
  Sabit salt-okunur GraphQL sorgusu; program handle'ı değişken. URL/zaman/hash ve
  policy satırı/scope node konumu var. Hatalı/eksik/paginated/erişim reddi kapalı.
  Submission eligibility test izni değildir; platform metni executable policy'ye
  çevrilmez. Belge niyeti research approval istemez. Bağlı dış belgeler okunmadı
  olarak gösterilir; login/anti-bot aşılmadı.

## Kanıt sınıfları (örtüşen koşular toplanmaz)

- Gerçek Kali/API: ilk koşu 4 geçti (kusurlu receipts, fixed notebook, shared,
  approval); ikinci koşu 3 geçti (STOP, EMERGENCY, source). Normal her koşu8,
  owner2/other4/anonymous2, cookie0/excluded0. Veto koşularında önceki owner2
  korunur, sonraki bacak0. Replay/restart/tampered proof mevcut helper assertions
  üzerinden kontrol edildi. Bunlar native GUI testi değildir.
- Son native embedded NovaAcceptance: özel hesap dosyası formdan import → yeni
  KALI/görüntüsüz öneri → açık onay → gerçek Kali → aynı sohbet raporu/export.
  Pozitif task `task-program-998de86f1c8b`:8 gözlem/1 CONFIRMED. Fixed task
  `task-program-4ae68d1beb1c`:8 gözlem/0 bulgu/NO_FINDING. Her alıcı8,
  owner2/other4/anonymous2, cookie0/excluded0. Dört Markdown/JSON exportta
  içe aktarılan credentials yok. Kontrol yalnız izole `nova-acceptance-tiouqmpv`.
- Native tam app/backend kapanışı süreç yokluğuyla doğrulandı. Yeniden açılışta
  iki rapor geri geldi; result hash'leri,7 mesaj,2task,16observation,16permit aynı.
  Eski önerilerin çalıştırma düğmesi yok. Fixture süreli kapanmıştı; bu restart
  kontrolü canlı alıcıya replay denemesi değildir. Canlı replay kanıtı API sınıfındadır.
- Son geniş offline: **3245 geçti/0 başarısız/138 atlandı**,339.51s
  (`/tmp/nova-81-offline-confirmed.log`). Son üç malformed platform eki collection
  sonrasında geldi; bunları içeren platform alt kümesi ayrıca **23 geçti**.
  UI+platform düzeltme koşusu147; Node mock/controller10 geçti. Atlanan canlı
  testler başarı değildir. TS/embedded engine/Tauri app release başarılı.
- Gerçek dış belge edinimi (aktif hedef testi yok): hackerone.com/1win_com?type=team
  ve hackerone.com/security,12 Ekim07:31 UTC, her biri policy+scope. Bağımsız
  A10/B7 listesinin **17/17 maddesi alıntıda mevcut, edinim omission0**.
  Semantik koşul derlemesi/yanlış yorum ölçümü yapılmadı; doğru anladı iddiası yok.
  Executable aday0 tasarım gereği. Ayrıntı/sürümler PROGRAM_DOCUMENT_ACCEPTANCE.md.
- Kabul edilen build kuruldu: `/Applications/Nova.app`; önceki bundle
  `/Applications/Nova.app.previous-20261012-212352` korundu. Build/kurulum bütün
  dosya içerikleri eşleşiyor. Acceptance ile16 Mach-O section ve69 engine resource
  eşleşti; app imzası/bundle ID farklı olduğundan tam executable hash eşit değil.
  Production profil açılmadı. Build native SHA256:
  `1b49e3df2308320d13ac5cd86152ad0390a617c1c2098fc78754de62c1872ec5`;
  engine SHA256:`100e9f42fd7d573683e2c43d1a1e14ebaa62e358690a52ff3128a7f3f5e53eac`.

Diff kontrolü ve değişen20 kaynak/test/belge dosyasında secret-pattern ve
owned fixture credential taraması temiz; bu tam secret yokluğu garantisi değildir.
Runtime, kullanıcı verisi ve bundle Git dışında.

## Açık gereksinimler / sıradaki iş

1. Öğrenme → aday → ayrı ikinci onay aşaması ve kendi nesne listesi edinimi YOK.
   Mevcut onay bütün sekiz bacağı kapsar; field mapping/private boolean olmayan
   uygulamalar desteklenmez. Bunu genel uygulama onboarding'i saymayın.
2. H1 özel/oturum isteyen program için kullanıcı kontrollü session bağlantısı,
   dış bağlı belge edinimi ve kaynak hükümlerinin uygulanabilir politika derlemesi
   YOK. 100 scope üstü pagination desteklenmez; tüm linkleri okur denemez.
3. localStorage/sessionStorage/SW/logout/expiry tam gerçek matris ve ikinci motor
   YOK. Dar Bearer/JSON ve ayrı owned profile sınırı sürer. İlk aralıklı Chrome
   başlangıç hatası ve temiz ortam taşınabilirliği açık. Viewer geliştirilmedi.
4. Kullanıcı DB/control/emergency/backup ve Burp korunur. GitGuardian
   **açık/doğrulanmamış**; OAuth/olay kapatma yok. `edit_assets/` ve `output/`
   devam sırasında başka çalışmadan belirdi; dokunulmadı ve teslim dışında tutuldu.

Kullanım: belge için “https://hackerone.com/security programının kurallarını oku”.
Owned yerel araştırmada kendi program URL'si → özel v3 dosyasını formdan bağlama
→ yenilenmiş kapsam/8 GET/KALI/görüntüsüz planı inceleme → açık onay → rapor/export.
Geçici kabul URL'leri kalıcı demo değildir. Gerçek program aktif testi açılmadı.

---

# Hesap tanıtımı ve belge edinim teşhisi — ara kayıt / 2026-10-11

Başlangıç `d53c112`; bu bölüm **tam ürün teslimi değildir**. Mevcut özel
sözleşmesiz sahiplik öğrenme, yeni native Kali kabulü ve HackerOne adaptörü
bitmedi. Aşağıdaki d53c112 paket kanıtı tarihsel kalır; yeni koşu sayılmaz.

## Uygulanan dar bölüm

- `account_registration.py`: mevcut 0600 v2/KALI Bearer dosyasını, ham değeri
  UI/bridge'e taşımadan, kaynak doğrulaması sonrası özel control alanında projeye
  bağlı kopyalar. Kaynak/origin/iki ayrı oturum sözleşmesi korunur. Kalıcı audit
  kaydı silinen kaydın legacy dosyaya geri düşmesini önler; diğer projeye bu özel
  kayıt verilmez. Eski global dosya sadece kaydı olmayan projelerde uyumluluk için
  kalır. Yeni audit olayında path/credential yok. Import gerçek kimlik testi değildir:
  UI `PENDING_LIVE_IDENTITY` gösterir, credential geçerliliğini uydurmaz.
- Mevcut operator-scope Tauri/API hattında register_accounts işlemi. İlgili
  projenin pending önerileri supersede olur, kaynak yeniden okunur, yeni öneri ve
  ayrı onay gerekir. Import hedefe istek göndermez. Sohbet başka projeye taşınmışsa
  import reddedilir; wire guard kayıtlı projenin kaybını/değişimini reddeder.
- Sohbet formunda özel dosya yolu (içerik değil); geçmişe path yazılmaz. Keşif
  sonucundan aynı konuşmada yeni plana devam düğmesi eklendi; bu sadece yeniden
  yorumlama, otomatik yürütme değil. Native UI bu tur henüz doğrulanmadı.
- Mevcut `Actor.OPERATOR` enum'da yoktu; üç TaskService audit çağrısındaki sessiz
  hatayı gerçek `Actor.HUMAN` ile düzelttim. Gate/onay semantiği değiştirilmedi.
- Statik JS-only HTML için genel `DYNAMIC_CONTENT_REQUIRED`; program adı/URL'si
  hardcode edilmedi. Belge okuma hata/bağlı belge hata halinde de
  `program.rules_read`, requires_approval=false; araştırma yetkisi istemez.
  Bu bir teşhis düzeltmesidir, dinamik renderer/adaptör değildir.

## Yeniden ölçülen kanıt

- İlk etkilenen hesap/keşif alt kümesi **43 geçti/27 atlandı**,10.79s.
- İlk tam çevrimdışı **3211 geçti/1 başarısız/131 atlandı**,285.55s. Yeni UI'deki
  örnek dosya yolu mevcut statik UI kuralına takıldı; placeholder açıklayıcı metne
  çevrildi, assertion kaldırılmadı. Sonraki tam koşu **3212 geçti/0 başarısız/131
  atlandı**,279.08s (`/tmp/nova-80-offline-final.log`). Son savunmacı proje-bağı
  eki bu koşunun modül yüklemesinden sonra geldi; son etkilenen sınır koşusu
  **87 geçti/0 başarısız/12 atlandı**,43.56s (`/tmp/nova-80-boundary-corrected.log`).
- Proje taşıma testinin ilk ek koşusu 86 geçti/1 başarısız/12 atlandı: test arşiv
  API'sinin ilişki taşımayı kabul edeceğini varsaymıştı, oysa mevcut API zaten400
  veriyor. Assertion400 korunup disposable DB'de out-of-band değişim ayrıca test
  edildi. Hesap kayıt paketi son **11 geçti**,1.38s. Bunlar dosya/SQLite ve gerçek
  loopback HTTP API testleri; gerçek Chrome/Kali veya native GUI değildir.
- TypeScript başarılı; Node mock/controller **10 geçti/0 başarısız**; importun
  yeni öneri üretmesi, yürütme yapmaması ve path'in geçmişe girmemesi kontrol edildi.
  UI statik paketi **127 geçti**. Sayılar örtüşür, toplam olarak sunulmaz.
- İki gerçek dış belge GET'i: `https://hackerone.com/1win_com?type=team` ve
  `https://hackerone.com/security`,2026-10-11 18:06:54–55 UTC. İkisi JS kabuğu;
  Nova DYNAMIC_CONTENT_REQUIRED, rules_read, requires_approval=false, aday0.
  Resmî guidelines Codex in-app Browser'da girişsiz okunabildi; ilk programın
  scope tablosu6 satır ayrıca görüldü. Bunlar Nova dinamik edinim kabulü değil.
  Hiçbir program hedefinde aktif istek/login/anti-bot aşma yok.
- `PROGRAM_DOCUMENT_ACCEPTANCE.md`: üretim çıkarıcısından bağımsız, resmî görünür
  içerikten seçilmiş A10/B7 madde. İki statik çıktı bu maddeleri edinim eksikliği
  nedeniyle üretemedi; yanlış dahil aday0, yanlış yorum **değerlendirilemedi**.
  Başarılı semantik kabul veya bütün hükümlerin incelendiği iddiası yok.

## Açık iş / sonraki sıra

1. Uygulamadan kimlik ve sahiplik edinimini, önceden verilen kayıt/kimlik
   digest'lerini zorunlu olmaktan çıkararak mevcut ortak kanıt algoritmasına bağla.
   Alan eşlemesi gerçek yanıtla doğrulansın; kendi nesne listesi/nesne/sahiplik ve
   özel erişim kanıtı olmadan CONFIRMED yok. Şu an bu özel girdiler hâlâ gerekli.
2. Mevcut UI import/devam yolunu son embedded NovaAcceptance paketinde, yalnız
   izole DB/control ve owned Kali uygulamalarında pozitif/fixed/shared,
   export/restart/replay ile doğrula. Bu ara kayıtta yeni build/native kabul/
   `/Applications/Nova.app` güncellemesi yapılmadı; önceki kurulu paket korunuyor.
3. Yeniden kullanılabilir HackerOne/platform acquisition adaptörü, resmî bağlı
   belgeler ve kullanıcı kontrollü oturum bağlantısı. Yukarıdaki bağımsız beklenti
   listesini genişletip gerçek çıktıyla omission/false inclusion/misinterpretation
   ölç. Codex tarayıcısını Nova'nın çalışma zamanı bağımlılığı yapma.
4. `PRODUCT_REQUIREMENTS.md` kalıcı ürün sözleşmesi ve sıralı backlog. Hesap
   kalitesi: storage/cache/service worker/logout/expiry/200-error gerçek matris ve
   opsiyonel ikinci motor henüz yok. Yeni browser/profil yeni kota yaratmaz;
   hipotez gerektirmeden ek kontrol trafiği eklenmez. Mevcut JSON/Bearer cookie
   temizliği cookie-login desteği olarak sunulamaz.

Kullanıcı DB/control/emergency/backup, Burp ve kullanıcı süreçleri korunur.
Migration, model kurulumu, Viewer geliştirmesi veya yeni açık sınıfı yok.
GitGuardian **açık/doğrulanmamış**. Aralıklı startup ve temiz ortam taşınabilirliği
çözülmüş sayılmadı. Değişiklikler normal PRIVATE checkpoint commit/push içindir;
force push yok. Tamamlanmamış işleri teslim edilmiş olarak etiketleme.

---

# Keşif → ayrı hesap onayı ürün akışı — 2026-10-11 / başlangıç `189571a`

Bu bölüm tamamlanan turun güncel kaydıdır; aşağıdaki kota checkpoint'i tarihsel kalır. PRIVATE depo: https://github.com/MetehanGuven/nova.

- Program kaynak koşulları, daha dar operatör GET/bütçe/aralık/süre/aday tercihleri ayrı. Yeni proposal/policy kimliği önceki öneriyi supersede eder; yeniden açık onay gerekir. Belirsiz/unsupported kaynak koşulları operatör tercihiyle izin olmaz.
- Kali'de tek anonim giriş GET'i, bounded HTML/JSON açık bağlantı adayları; yalnız kaynakta açıkça listelenen URL'ler döner, bağlantılar takip edilmez. Aynı sohbet/kaynak revizyonundaki aday ve özel source-bound sahiplik sözleşmesiyle ayrı sekiz bacaklı hesap planı. Ortak kalıcı kota, güncel gönderim denetimi ve FindingGate yeniden kullanılır; yeni bulgu algoritması/yeni açık sınıfı yok.
- Dar sınır: mevcut v2/KALI özel hesap sözleşmesi önceden operatör tarafından sağlanmalıdır. Form bu sözleşmenin sahiplik teyidini alır; bilinmeyen bir adayın sahipliğini/etkisini kendisi çıkarmaz veya yalnız checkbox ile kanıt icat etmez. Arbitrary keşif/crawling/dış hedef yok.
- İki gerçek kusur kabulde yakalandı ve düzeltildi: ChatStore yeni discovery alanını düşürüyordu; DOM metin decode'u option value/ARIA attrs alanlarını siliyordu. Geçmiş adayları korur ama eski öneriye yürütme yetkisi vermez.
- Son çevrimdışı regresyon **3196 geçti /0 başarısız/131 atlandı**,284.78s (`/tmp/nova-79-offline-final.log`). Node mock/controller **9 geçti/0 başarısız**; eski bridge parametreleri ve Viewer metni beklentileri güncellendi, option/ARIA davranış testi eklendi. Önceki3195/131 ve10/2 alt kümeleriyle toplanmaz.
- Gerçek Kali/üretim HTTP **2 geçti/10 deselected**,595.40s (`/tmp/nova-79-kali-final.log`): bağımsız receipts kusurlu + notebook fixed. Her birinde keşif1+araştırma8=9; owner2/other4/anonymous3; cookie0/excluded0. Pozitif CONFIRMED, negatif NO_FINDING. Eksik sahiplik, superseded öneri ve restart/replay ek istek üretmedi. İlk discovery alanı KeyError koşusu korunur, başarı sayılmaz.
- Son embedded engine + release app build başarılı (`/tmp/nova-79-rebuild.log`). Native izolasyon kökü `nova-acceptance-a69th9u1`. İlk native form kusuru ve süre dolan ilk fixture kaydı korundu; ilk fixture total0. Clipboard timeout(-10005) sonrası native AX setValue çalıştı; bir ScreenCaptureKit -3811 hatasından sonra durum okunarak devam edildi.
- **Native pozitif doğrulandı:** kaynak/form → tek GET keşif →2 aday →sahiplik teyidi/yeni plan →ayrı onay →Kali8 gözlem/1 CONFIRMED, aynı sohbet. Task `task-program-ba3101b2cb25`; receiver toplam9=owner2/other4/anonymous3, cookie0/excluded0. Kesilmiş onay gerçekten yürümüş; tekrar gönderilmedi. Markdown/JSON export native düğmelerden kaydedildi; private credential eşleşmesi0.
- **Native negatif doğrulandı:** notebook fixed, keşif1+ayrı onaylı hesap8=9; owner2/other4/anonymous3, cookie0/excluded0; `task-program-109ed50d1722` COMPLETED/8 gözlem/0 bulgu/NO_FINDING. İki projenin toplam dört Markdown/JSON export dosyası native düğmelerden üretildi; mevcut private credential eşleşmesi0. Bu native akışlar API testinden ayrı, gerçek Tauri→embedded engine→Kali Chromium yürütmesidir.
- **Tam kapat/aç:** app/backend süreçlerinin yokluğu kontrol edildi, aynı paket/profil yeniden açıldı; pozitif ve negatif raporlar native sohbetten geri geldi. Dört kalıcı sonuç hash'i ve18 permit değişmedi; negatif receiver9 kaldı, eski proposal ID/actionability yok, audit zinciri geçerli. `restart-verification.json` ve alıcı ölçümleri yalnız izole kabul kökünde. Native UI'de eski onay düğmesi yok; crafted replay reddi ayrı gerçek Kali/API testindedir.
- **Kurulum:** normal build'in resource imzası doğrulama hatası, dağıtım kopyasının ad-hoc yeniden imzalanmasıyla giderildi; `codesign --verify --deep --strict` başarılı. `/Applications/Nova.app` güncellendi; önceki bundle `/Applications/Nova.app.previous-20261011-153607` korundu. Kurulu bütün dosyalar son imzalı build ile birebir eşit. İzole kabul farklı bundle kimliği/imzası nedeniyle native dosyanın tüm SHA'sı farklıdır; buna karşılık16 native kod bölümü ve69 motor dosyası eşleşir. İmza farkı byte-identik kabul diye sunulmaz.
- Kurulu native SHA256 `c12ed5b4275cb66adc969feec776234426bec65a9f5ab68a7bdad8b66db0bd60`; embedded engine SHA256 `64d4c34379add57542b991d5c063bb4ed5a545c030e55254874a42fa1fd5767d`. Binary'ler Git dışında, kaynak başlangıç189571a + bu teslim diff'i. Kullanıcı profili kurulum kabulü için açılmadı; yalnız NovaAcceptance kullanıldı.
- Diff kontrolü ve değişen26 kaynak/test/belge dosyasında secret-pattern taraması temiz. Normal PRIVATE main commit/push; force push/geçmiş yeniden yazma yok. Kaynak kodun yeniden tam tarama veya dış program yeteneği kazandığı iddiası yok.
- Kullanıcı DB/control/emergency/backup, Burp ve kullanıcı süreçlerine dokunulmadı. Migration yok. İlk aralıklı startup hatası, temiz ortam taşınabilirliği ve GitGuardian resmî olay eşleşmesi açık/doğrulanmamış kalır.


## Kullanım ve gerekli girdiler

1. Soldan proje açıp `http://127.0.0.1:<program-belgesi-portu>/program programını oku ve Kali Browser ile yerel hedefte araştırma yap` mesajını gönderin. Program belgesi Mac'ten okunur; onaylı hedef URL'leri Kali içindeki owned loopback uygulamasına aittir. 8080 Burp proxy'si hedef değildir.
2. Kaynak açık kapsam/yasaklar/read-only izin ve mevcut hesap sözleşmesi digest'ini içermeli. Hesap/nesne sahipliği, kimlik ve özel kayıt digest'leri, JSON pointer'lar ve iki test hesabının girdileri `docs/ACCOUNT_BOUNDARY.md` / `docs/KALI_BROWSER_DELIVERY.md` sözleşmesiyle önceden özel kontrol alanına sağlanmalı; sohbetten credential alınmaz.
3. Formda `Sınırlı keşif` + onaylı açık giriş + daha dar toplam kota/aralık/süre → `Sınırları uygula ve yeni planı incele` → ayrı `Başlat`. Kaynakta desteklenmeyen önemli koşul varsa durur.
4. Keşif raporu geldikten sonra aynı mesajı aynı sohbetten yeniden gönderin. Aday seçin, kaynakla bağlı sahiplik sözleşmesini doğrulayın, yeni planı oluşturup ayrıca onaylayın. Sözleşmesi eksik/farklı aday reddedilir; checkbox yeni sahiplik kanıtı icat etmez. Tek aday için sekiz read-only GET; ortak toplam keşif dahil en az9, kaynak sınırını aşamaz.
5. Raporun Markdown/JSON düğmeleri yalnız mevcut proje sonucunu dışa aktarır. Dış programlarda aktif araştırma, genel crawling, otomatik sahiplik/etki çıkarımı, SQLi/XSS ve yeni açık sınıfları desteklenmez.

---

# Devam eden ortak kota aşaması — 2026-10-09 / başlangıç `5ba62f3`

**Kısmi uygulama checkpoint'i; yeni bütünleşik ürün teslimi tamamlanmadı.**
Kullanıcının ekli talimatındaki operatör sınırları, keşif → aday → yeni onay,
native paket kabulü ve kurulu uygulamayı güncelleme işleri hâlâ bekliyor.
Önceki paketli kabul aşağıda tarihli eski kanıttır; bu turun GUI kabulü değildir.

- Sunucu kaynak origin'inden kota binding'i üretir; compiled policy hash'ine girer. Aynı kaynak veya onaylı hedef origin'leri kesişen kalıcı politikalar ihtiyatlı birleşir. Kaynak yolu/query, proje, hesap veya session değiştirmek aynı kotayı sıfırlamaz. Farklı origin aliasları ve genel platform program kimliği otomatik çözümlenmiş değildir.
- Mevcut `program_policies`, `research_sessions`, `network_send_permits` kullanılır; migration yok. Eski kaynaklı Kali politikaları da ortak kullanıma dahil edilir. Önceki en dar yöntem/bütçe/concurrency ve en uzun aralık korunur; otomatik kota yenileme/yükseltme yok. Bütün hesapları birlikte sınırlamak ayrı hesap kotasından daha ihtiyatlıdır; ayrı hesap kotası konfigürasyonu henüz yok.
- Sayım ve son karar mevcut GuestSendAuthority BEGIN IMMEDIATE transaction'ında; izin/bütçe/audit transaction'ı korunur. UNKNOWN concurrency slotunu tutar; tüketilmiş NOT_SENT de toplamdan düşülmez. Pacing ön kontrolü izin değildir, gönderim kararı tekrar denetlenir. TTL/500ms ve sandbox değişmedi. Bu hat mevcut Kali hesap bacağında bir experiment/bir permit sözleşmesine dayanır; gelecekte keşif de her gönderime ayrı kayıt kullanmalı.
- Plan açıklaması ve mevcut rapora ortak kotanın kapsamı, tüketilen karar sayısı ve sınırları eklendi. Bu sayılar alıcıya ulaşmış istek sayısı diye sunulmaz. Yeni keşif veya bulgu sınıfı yok.
- Yerel sayaç/transaction hedefli son koşu: **23 geçti /11 atlandı**,13.38sn (`/tmp/nova-78-targeted-final.log`). İki eşzamanlı kampanyada bütçe/aralık/UNKNOWN nedeniyle bir gönderim, diğerine ret. Aralık testinde bekleme sonrası ikinci alıcı zamanı >=1sn; yeni session/restart daha yüksek teklif kotayı yükseltmedi. Kaynak origin değişip onaylı hedef aynı kalınca kullanım korundu. Bunlar limit katmanı ve gerçek HTTP alıcısıdır; tam Gates/gerçek Kali kanıtı değildir.
- **Gerçek Kali/API:1 geçti**,297.56sn (`/tmp/nova-78-kali-quota.log`). Owned fixed notebook, izole DB/control: ilk kampanya8=owner2/other4/anonymous2, cookie0/excluded0, NO_FINDING. Backend restart + yeni politika/session kampanyası FAILED/0 gözlem, hedefe ek0; audit source_request_budget. Replay ek0. Test kaynak-origin ortaklamasıyla başladı; daha sonraki eski-policy ve aynı-hedef/yeni-source sertleştirmeleri ayrıca hedefli test edildi.
- İlk hedefli sandbox koşusu bind PermissionError nedeniyle9 fail/6 pass/11 skip; dış sandbox izniyle geçti. Yanlış rapor test dosyası adıyla bir komutta test çalışmadı; sonuç sayılmadı. Önceki15/11 ve22/11 koşuları son hedefli sayıyla toplanmaz.
- Son tam çevrimdışı **3186 geçti /0 başarısız/129 atlandı**,284.04sn (`/tmp/nova-78-offline-final.log`). Önceki3185/129 ile toplanmaz. Son küçük manual-source uyumluluk düzeltmesi bu koşunun importundan sonra geldi; ayrıca **6 geçti/1 atlandı**,4.86sn (`/tmp/nova-78-legacy-targeted.log`) ile doğrulandı. Bu koşular gerçek Kali/native değildir; kalan atlanan testler başarı sayılmaz. Test süreçleri tamamlandı.
- İlk aralıklı FAILED/0-gözlem kök nedeni açık. Bu Kali koşusu kategori hatası üretmedi; sonraki başarı çözüm sayılmaz. Native araç denenmedi; eski native sorununa yeni teşhis iddiası yok.
- Diff/secret pattern taraması8 kaynak/test/belge dosyasında temiz; normal PRIVATE main ara commit/push. Ham credential veya kullanıcı çalışma verisi stage edilmez.
- Henüz yeni .app build/native kabul/kurulum yapılmadı. `/Applications/Nova.app` değişmedi. Kullanıcı DB/control/emergency/backup, Burp ve kullanıcı süreçleri korunur; dış aktif hedef yok. GitGuardian açık/doğrulanmamış.

## Kaldığı yerden devam sırası

1. Son test süreçlerini/loglarını ve Git durumunu kontrol et; mevcut kota çalışmasını yeniden uygulama.
2. Program izni/önemli çözülemeyen koşul ile operatörün daha dar bütçe/süre/hedef tercihini ayrı sözleşme ve sohbet formuyla tamamla. Eksik sayı otomatik yasak veya sınırsız izin olmasın; değiştirilmiş plan yeni onay istesin.
3. Mevcut Kali gönderim hattıyla yalnız onaylı yerel giriş/API dokümanından bounded aday çıkarımı; keşif ve hesap planı ayrı hash/onay. Sahiplik tahmin edilmesin. Aday/araştırılmayan alanlar mevcut rapora bağlansın.
4. İki bağımsız uygulamada yeni native sohbet kabulü, redakte export/restart/replay; sonra son embedded paket build'i kabul edilen binary ile karşılaştırarak eski bundle'ı koruyup kur. Bu işler tamamlanmadan yeni bütünleşik sürümü kurulu/bitmiş gösterme.

---

# Kaynak kısıtları ve bağımsız uygulama kabulü — 2026-10-09 / başlangıç `167d14b`

**EVET:** son gömülü motorlu NovaAcceptance sohbetinden canlı Viewer olmadan
bağımsız owned Kali uygulamalarında pozitif ve negatif araştırma/rapor doğrulandı.
Bu, dış programda aktif araştırma veya genel bug bounty yeteneği kabulü değildir.
PRIVATE origin: https://github.com/MetehanGuven/nova. Migration yok.

## Kaynak ve ürün değişiklikleri

- GitHub resmî `https://bounty.github.com/` + `/scope`, `/targets`, `/rules` yalnız belge GET'leriyle edinildi; dış aktif hedef yok. Native sohbet 2026-10-08 14:45 UTC'de dört kaynağı URL/zaman/hash ile gösterdi. Bundle SHA256 `5c08c0529cc4a5c851484e1e119e10cb8b0566d5b015d2895a6965902fa02a97`.
- Desteklenen açık prose içinde 8 alt-alan ifadesi ve 24 istisna; hesap/traffic koşulları kaynak konumuyla belge gözlemi olarak tutulur. Bu sayı bütün ifadelerin derlenmiş izin olduğunu göstermez. Sayısal hız/concurrency/metot sözleşmesi yok; farklı-origin bağlı hükümler okunmuş/güvenilir sayılmaz. Sonuç CLARIFICATION_REQUIRED; link/operatör girişi dış hedef yetkisi değildir.
- İlk native inceleme nav/footer ve istisnaların yanlış kapsamda görünmesini ortaya çıkardı. Nav/footer atlama, EXPLICIT-only kapsam özeti ve açık prose istisnaları düzeltildi; doğru wildcard/dışlama kartı native doğrulandı. İlk hatalı inceleme silinmedi. Genel doğal dil politika derleyicisi iddiası yok.
- Dört açık kaynak alanı (`HTTP methods`, `Minimum request interval`, `Maximum concurrent requests`, `Total request budget`) compiler execution_constraints ve politika hash'ine bağlandı. Yalnız GET/HEAD, concurrency1, bounded budget; eksik/çelişen koşullar kapalı. Hesap planı GET ve en az8 ister. Yeni job öncesi pacing ve GuestSendAuthority transaction'ında güncel denetim; UNKNOWN concurrency slotunu tutar. TTL/500ms genişletilmedi, belirsiz işlem tekrar edilmez. Sınırlar kampanya/session bazındadır; dış programın global/hesap kotası çözülmedi.
- Nova lab üreticisinden bağımsız SQLite `receipts` ve WSGI `notebook`: rastgele yollar/kimlikler, sahiplik uygulama depolamasından operatör sözleşmesine aktarılır. Üretim bu test modülünü import etmez; ortak FindingGate/kanıt algoritması değişmedi. Sahiplik ve beklenen erişim laboratuvar sahibinin beyanıdır; dış programda otomatik etki çıkarımı değildir.
- İlk paketli guest gönderiminde ayrıntısı kaybolan hata için yalnız allowlisted stage/channel/category audit eklendi; ham hata/credential yazılmaz. Güvenlik, TLS, timeout veya retry gevşetilmedi.

## Son paketli native kabul — yalnız `nova-acceptance-hnkfioiv`

Kaynak/kapsam/GET-100ms-concurrency1-budget8/KALI-headless kartları görüldü;
açık onaylar native araçla tıklandı. Pozitif çalışma kesinti sırasında tamamlandı;
yeniden başlatılmadı, sonuç daha sonra native UI/SQLite/alıcıyla doğrulandı.

| Koşu | Gerçek Kali alıcısı | Aynı sohbette rapor |
|---|---|---|
| SQLite receipts kusurlu — `task-program-87b875e9fbde` | 8: owner2/other4/anonymous2; cookie0/excluded0; en küçük aralık20648.695ms | 8 gözlem, CONFIRMED1;209706ms |
| WSGI notebook düzeltilmiş — `task-program-29bf08460b5e` | 8: owner2/other4/anonymous2; cookie0/excluded0; en küçük aralık20350.749ms | 8 gözlem, NO_FINDING0;207082ms |

- Aralıklar alıcı monotonic zamanlarından ölçüldü; bu yavaş seri koşular tek başına saldırgan hız/bütçe sınır testleri değildir. Negatif limit testlerinin kapsamı aşağıdadır.
- İlk operator `/excluded` ekleme reddedildi ve hedef0 ölçüldü. Eski yanlış/başarısız kayıtlar korundu.
- İki rapor Markdown+JSON native düğmelerle export edildi. Her koşunun kendi özel test credential değerleriyle bellek içi karşılaştırmada export eşleşmesi0. Ham özel kayıt dışa aktarılmadı.
- 2026-10-09 yaklaşık07:32 UTC: app ve backend tamamen kapatıldı (süreç listesi boş), aynı izole paket açıldı. İki rapor ve ilk FAILED sonuç byte-identical; eski Başlat düğmesi yok. Canlı negatif alıcı8'de kaldı. Pozitif fikstür daha önce normal kapanmıştı; onun korunmuş alıcı kaydı8, restart sırasında canlı pozitif ölçüm iddiası yok.
- Açık API replay reddi ayrıca gerçek Kali/API matrisinde ölçüldü; native UI'da olmayan düğmeye tıklanmış gibi sunulmaz. İzole DB'de Viewer audit olayı0; sahte ready yok.
- Native araç bir kez ScreenCaptureKit -3811/-10005 hatası verdi; durum okuması başarılıydı. Bir typeText girdisi eksik iletildi ve desteklenmeyen mesaj olarak kaldı; tam metin setValue ile doğrulanıp gönderildi. Bunlar araştırma sonucu sayılmadı.

## Korunan başarısızlık / açık kök neden

`task-program-7e843164c2ae` (2026-10-08 14:49–14:50 UTC) FAILED/0 gözlem;
hedef0, permit REGISTERED/NOT_SENT, guest blocked_requests1 ve BrowserExecutionError.
Ham istisna kaybolduğu için kök neden kesin değil. Sonraki başarı çözüm sayılmaz.
Yeni kategorik tanı ile sonraki iki native koşu geçti, tanı hatası üretmedi.
Public TLS sertifikası strict verify geçti; TLS kök neden iddiası yok. İlk kayıt ve
rapor korunur. Önceki aralıklı ChromeStartupError da ayrı açık kalır.

## Test/build kanıtı — örtüşen koşular toplanmaz

- **Son tam çevrimdışı:3180 geçti /0 başarısız/128 atlandı**,287.84sn; `/tmp/nova-77-offline-delivery.log`. Son üretim tanı eki dahil. Live opt-in'ler kapalı; suite unit/mock ve yerel transport testleri içerir, gerçek Kali/native kanıtı değildir. Atlananlar başarı sayılmaz.
- Tanı/hedefli:37 geçti/26 atlandı,10.76sn (`/tmp/nova-77-diagnostic-targeted.log`). Önceki70/9 ve3179/128 koşularıyla toplanmaz.
- Gerçek yerel HTTP alıcı limit-validator testleri: yasak metot0; interval/budget/UNKNOWN önceki1 korunur, yeni0; izinli2. Bu helper testleri tüm Gates veya Kali negatif metot/bütçe kabulü değildir. Pacing/STOP/UNKNOWN hedefli koşu8 geçti/6 deselected (`/tmp/nova-77-source-pacing.log`).
- **Gerçek Kali/API bağımsız matris:6 geçti/7 deselected**,1386.22sn (`/tmp/nova-77-kali-independent.log`): receipts/notebook kusurlu-düzeltilmiş çiftleri CONFIRMED/NO_FINDING; notebook shared ve receipts ambiguous INCONCLUSIVE. Her biri8=owner2/other4/anon2, cookie0/excluded0. API restart/replay ek0; değiştirilmiş kanıt reddi. Koşu pacing/son HTML düzeltmesi öncesi başladı; son paket kabulü yukarıda ayrıdır.
- **Gerçek Kali/API kesme:4 geçti/15 deselected**,487.67sn (`/tmp/nova-77-kali-revocation.log`): STOP/EMERGENCY/source/approval sonrası önceki2owner korunur, yeni0; cookie/excluded0. Son kaynak/kısıt uygulamasıyla, tanı eki öncesinde. Native değildir.
- Bu tur gerçek Burp yürütmesi veya yeni host Chrome kabulü yapılmadı. Dış hedef aktif trafik yok.
- Son embedded engine + Tauri release app build başarılı (`/tmp/nova-77-engine-diagnostic.log`, `/tmp/nova-77-build-diagnostic.log`). Kabul paketi kaynak kimliği:167d14b + bu teslim diff'i; native SHA256 `1488241e0944ef04c1dccc7436a159d5da944c8ef58a2565fddc5aa836ef64aa`; engine SHA256 `9a040195e61458cc44325f8c5787b5f2a1f083b3b5bfe1ffab55427b91fa96d2`.

## Teslim sınırları

[RESEARCH_READINESS.md](RESEARCH_READINESS.md) kaynak/kurallar/plan/hesap/kanıt
uygulama ve açık şartlarını içerir. Eksik resmî hükümler ve global kotalar, gerçek
program sahiplik/etki kanıtı ve aralıklı başlangıç/gönderim kök nedeni çözülmeden
bu yerel kabul genel dış araştırma yeteneği diye sunulamaz. Viewer ve temiz ortam
taşınabilirliği ertelendi. GitGuardian **açık/doğrulanmamış**, OAuth/kapatma yok.
Kullanıcı DB/control/emergency/backup, Burp ve `/Applications/Nova.app` korunur.
Owned kabul app/backend ve negatif fikstür normal kapatıldı; kayıtlar silinmedi.
Diff ve değişen19 dosya secret pattern/özel test credential taraması temiz;
normal PRIVATE main commit/push için yalnız kaynak/test/belgeler seçilir.

---

# Görüntüsüz Kali araştırması teslimi — 2026-10-08 / başlangıç `3994d7a`

**EVET:** son gömülü motorlu NovaAcceptance paketinde canlı Viewer olmadan mevcut
owned Kali hesap araştırması ve aynı sohbette rapor doğrulandı. Bu, genel dış
bug bounty araştırması veya yeni açık sınıfı kabulü değildir. PRIVATE origin:
https://github.com/MetehanGuven/nova. Önceki çalışmalar ve başarısız kayıtlar korundu.

## Değişiklikler

- `HEADLESS_RESEARCH_V1`: sunucu önerisi/execute isteği, KALI ortamı, kalıcı insan attestation'ı ve derlenmiş politikanın `execution_constraints` hash'i birlikte bağlı. Eksik/eski/farklı mod reddedilir; her gönderim güncel bağı denetler. Viewer-ready/ack taklidi yok. Viewer kapanması bu modda yetki iptali değildir; IP/terminalin görünürlük sözleşmesi korundu. Kali kimliği, supervisor, Gates 0–6, kaynak/politika/onay, tek kullanım, bütçe, STOP/EMERGENCY ve redaksiyon değişmedi; Mac/Burp fallback yok.
- Mevcut rapor hattı ortam/mod, süre, kalıcı gönderim sonuçları, kaynak/kanıt/plan/engeller ve tamamlanma ayrımını içerir. Bilinmeyen alıcı toplamı/model maliyeti uydurulmaz. `POST /api/task/export` yalnız task+conversation+project bağındaki kayıtlı bitmiş sonucu okur; Markdown/JSON'u profilin exports dizinine 0600 yazar, yeni araştırma/kaynak edinimi yapmaz. Başlangıç hatası da kalıcı FAILED raporu üretir.
- Paketli ilk denemede **FileNotFoundError / 0 istek** bulundu: PyInstaller modülleri paketliyor, fakat supervisor'ın guest'e aktaracağı ham Python kaynaklarını içermiyordu. `build_engine.py` gerekli 12 kaynağı artık veri olarak paketler ve byte eşitliğini doğrular. Bu kusur düzeltildi; ilk FAILED/0-gözlem raporu silinmedi, JSON export'u da doğrulandı.
- Yeni Viewer ayrımının metadata'sız eski politikalarda izinli proxyyi engelleyen uyumluluk hatası regresyonda bulundu ve düzeltildi. Yetki verisi yoksa görünürlük şartı korunur. Typed export komutu allowlist'e yalnız adıyla eklendi; genel shell/path/URL komutu eklenmedi. Migration yok.

## Son paketli native kabul — izole `nova-acceptance-s8hxvixm`

Yalnız bu profilin DB/control dizinleri, üç ayrı sohbet projesi ve owned Kali
loopback fikstürleri kullanıldı. Kaynak/kapsam ve KALI görüntüsüz açıklaması
onay kartında görüldü. Pozitif/negatif onaylar native araçla tıklandı. Paylaşılan
koşu kesinti sırasında tamamlanmış bulundu; tekrar başlatılmadı, native sonuç,
export ve gerçek sayaç doğrulandı (kesinti içindeki tıklama bağımsız gözlenmedi).

| Koşu | Alıcı sayacı | Aynı sohbet raporu |
|---|---|---|
| Kusurlu ledger | 8: owner2/other4/anonymous2; cookie0/excluded0 | 8 gözlem, CONFIRMED1; bağımsız yeni profil tekrarı ve FindingGate |
| Düzeltilmiş documents | 8: owner2/other4/anonymous2; cookie0/excluded0 | 8 gözlem, NO_FINDING0 |
| Paylaşılan documents | 8: owner2/other4/anonymous2; cookie0/excluded0 | INCONCLUSIVE/shared_resource_not_private, CONFIRMED0 |

- Üç başarılı görevde toplam 24 RESPONSE_RECEIVED makbuzu, **0 Viewer audit olayı**. Ayrı alıcı sayaçları yukarıdadır; permit tüketimi tek başına teslim diye sunulmaz.
- Pozitif ve negatifte tam app/backend kapanışı süreç listesinde doğrulandı; yeniden açılışta raporlar SQLite'dan byte-identical döndü, eski Başlat düğmesi yok ve canlı alıcı toplamı 8'de kaldı. Paylaşılan rapor da yeniden açılışta aynı hash ile döndü; fixture kapanış kaydı 8. Eski tekliflerin açık API replay reddi aşağıdaki gerçek Kali/API testlerinde ayrıca ölçüldü; native UI'da olmayan düğmeye tıklama yapılmış gibi sunulmaz.
- Native düğmelerle pozitif Markdown+JSON, negatif/paylaşılan JSON ve ilk FAILED JSON export edildi. Gerçek geçici credential değerleriyle bellek içi karşılaştırmada export eşleşmesi yok. Kanıt/özel içerik digest sınırı korunur. Tamamlanma süreleri pozitif227687 ms, negatif219335 ms, paylaşılan205873 ms.
- Owned fixture CLI süreçleri normal sona erdi; son izole app/backend ve test/build süreçleri kapalı. Kullanıcı DB/control/emergency/backup, mevcut Burp ve `/Applications/Nova.app` değiştirilmedi. Dış aktif hedef yok; Chrome sandbox kapatılmadı.

## Test/build kanıtı (örtüşen koşular toplanmaz)

- Son tam çevrimdışı: **3169 geçti / 0 başarısız / 118 atlandı**, 284.99 sn (`/tmp/nova-headless-offline-final.log`). Bunun ardından yalnız paket kaynaklarını ekleyen build değişikliği ve manifest-kaynak testi yapıldı: **1 geçti / 6 deselected**; uygulama mantığı değişmedi. Bu ek sayıyı tam koşuya toplamayın.
- Rapor/hesap hedefli koşusu: **31 geçti**, 108.26 sn; gerçek host Chrome ve API/unit karışımı, Kali/GUI değil. Mod/hash/export: **5 geçti**, 4.32 sn; worker başlatma mock, hedef trafiği0. Son full suite başlangıç-hatası rapor testini de içerir.
- Wire/Viewer/typed UI/mod hedefli regresyon: **169 geçti / 11 atlandı**, 32.63 sn; yerel proxy/TLS ve unit, gerçek Burp değil. Önceki 7-failure full kayıt metadata/typed komut hatalarının kanıtı olarak korunur; son full yukarıda temizdir.
- Bu tur gerçek **Kali/API** paylaşılmış kayıt + STOP/EMERGENCY/kaynak değişimi/kalıcı ret: **5 geçti / 16 deselected**, 726.89 sn (`/tmp/nova-headless-kali-controls.log`). Shared8/INCONCLUSIVE0; dört kesme senaryosunda önceki2 korunur, yeni0, cookie/excluded0. API restart/replay ek0. Koşu mod hash bağının son sıkılaştırmasından önce başladı; son hash bağı hedefli test ve yukarıdaki son paketli yürütmelerle doğrulandı. Bu 5 senaryo GUI veya gerçek Burp testi değildir.
- Son `.app` + embedded engine build başarılı (`/tmp/nova-headless-build-resources.log`, `/tmp/nova-headless-engine-resources.log`). Kabul kopyası native SHA256 `d84ce517caffb8084274718b6d95b4e3bca2de772a3dbb4c031a758022079b30`; engine SHA256 `8cdb75a17caac5ec52ee3c75c4ee8cb35364d34b8153287f1025d8c867d7a9d9`. Kaynak: `3994d7a` + bu teslim değişiklikleri; paket kimliği dosya hash'leriyle belirlenir.

## Kalan sınırlar / sonraki adım

- [Gereksinim–uygulama–kanıt tablosu](RESEARCH_READINESS.md): genel resmî program kuralları/metot-hız uygulaması, dinamik planlama, çok rol/tenant ve genellenebilir etki doğrulaması henüz bu dar yerel kabulün ötesinde kanıtlanmadı.
- Viewer ilk kare kusuru ertelendi; ilk aralıklı ChromeStartupError ve repo erişimsiz temiz ortam tam GUI taşınabilirliği açık. Gönderim kararı–ilk bayt yarış aralığı sürer; UNKNOWN otomatik tekrarlanmaz.
- GitGuardian **açık/doğrulanmamış**. Resmî olay eşleşmesi/kapatma veya yeni OAuth yapılmadı. Çalışma ağacı/diff ve yerel secret taraması sonrası normal PRIVATE push; kullanıcı verisi/build çıktıları commit edilmez.

---

# Kali hesap gönderim güvenliği — 2026-10-07 / başlangıç `374709d`

**Güvenlik düzeltmeleri doğrulandı; paketli Kali hesap kabulü açık.** PRIVATE depo: https://github.com/MetehanGuven/nova. Önceki çalışma korundu; migration yok.

- İki hesaplı Kali taşıyıcısı, v2/KALI kaynak sözleşmesi, dört özel profil/sekiz ayrı job ve canlı izin, ortak digest/assessment/FindingGate, sohbet ortam bağı uygulandı. Mac/Burp fallback yok. Özel girdiler job alanında; guest'ten yalnız digest kanıtı çıkar. Kapsam yalnız önceden tanımlı owned loopback kayıtlarıdır.
- **Onay iptali kök nedeni ve düzeltme:** guard, `requires_approval=False` bacaklarda kalıcı onay tablosunu okumuyordu. Şimdi tam session/experiment için DENIED başlangıç gereksiniminden bağımsız reddedilir. Onay gerekmeyen işte eksik kayıt veya başka deneyin reddi engel değildir. `ApprovalGate.deny()` mevcut GRANTED/CONSUMED satırını günceller; satır yoksa aynı deterministik anahtarla veto oluşturur. Ayrı kalıcılık testleri var. Kampanya insan onayı policy metadata/source hash'ine bağlıdır; approvals tablosunda kampanya satırı icat edilmedi. Policy lifecycle iptali tüm bağlı bacakları kapatır.
- **Gerçek Kali iptal kabulü:** önceki 2 owner isteği korunur; kalıcı ret sonrası üçüncü bacak ek hit **0**, toplam **2**, other/anonymous/cookie/excluded **0**. Audit `approval_denied`, kalıcı DENIED/NOT_SENT kararı; sonuç FAILED/kısmi, 2 gözlem/0 bulgu. Rapor kesilme nedenini ve önceki gözlemleri korur. API yeniden başlatıldığında aynı rapor; eski öneri 400/409, ek hit 0. Bu paketli GUI değildir.
- **CDP kapanış kusuru:** önceki başarısız koşuda NOT_SENT ile alıcı sayacı çelişti; CDP'yi Chrome'dan önce kesmek paused isteği serbest bırakabiliyordu. Interception owned Chrome kapanana kadar tutulur; kapanış ve continue aynı kilitte, geç gelen karar gönderilmez. İmzalı worker aktivasyonu navigasyondan önce beklenir; izin gerçek Fetch isteğinde tüketilir. TTL/500ms değişmedi. Gerçek host Chrome gecikmiş/reddedilmiş yetki ve navigasyon timeout/kapanış testlerinde alıcı **0**. Dispatch öncesi NOT_SENT; CDP continuation öncesinden itibaren belirsizlik UNKNOWN; otomatik retry yok. Son denetim–ilk bayt yarışı sıfırlanmadı; gönderilmiş istek geri alınamaz.

## Bu tur teyit edilen testler (örtüşen koşular toplanmaz)

- Hedefli son koşu: **53 geçti / 0 başarısız / 7 deselected**, 85.18 sn (`/tmp/nova-revocation-targeted.log`). İki gerçek host Chrome kapanış testi; yerel TLS/proxy sayaçları ve enjekte worker kimliği; kalan unit/API sözleşmeleri. Gerçek Burp testi değildir.
- Son gerçek Kali kalıcı ret koşusu: **1 geçti / 0 başarısız / 20 deselected**, 165.48 sn (`/tmp/nova-kali-revocation-live.log`), yukarıdaki sayaçlar.
- Önceki gerçek Kali/API matrisi **6 geçti / 1 başarısız / 11 deselected**, 1483.47 sn: kusurlu ledger 8 hit/CONFIRMED1; farklı yapıdaki düzeltilmiş documents 8/NO_FINDING0; paylaşılan 8/INCONCLUSIVE0. STOP/EMERGENCY/kaynak değişimi: önceki 2, devamı0. Cookie/excluded0; geçen senaryolarda API restart/replay ek0; değiştirilmiş kanıt reddedilir. Başarısız onay-ret senaryosu yukarıdaki son ayrı koşuyla düzeltildi; eski başarısız kayıt silinmedi, matris tek koşuda 7/7 diye sunulmaz.
- Son tam çevrimdışı regresyon: **3163 geçti / 0 başarısız / 118 atlandı**, 311.91 sn (`/tmp/nova-kali-security-final.log`). Eski masaüstü canlı testi artık explicit `NOVA_TEST_REAL_GUEST_BROWSER=1` ve izole guest root gerektirir; güvenlik assertion'ları korunur. Önceki 3157/1/117 koşusunda VM dosyaları var diye opt-in'siz default guest artifact deploy'una giren test hatası bu nedenle düzeltildi. Atlananlar başarı değildir.

## Son paket ve native GUI kabulü — ENGELLİ

- Gömülü motor + Tauri release `.app` build başarılı (`/tmp/nova-kali-security-build.log`), kaynak `374709d` + bu teslimin değişiklikleri. Native SHA256 `81aa685b80f540644e10992c1819891c6c98e3058e670604004696a9b7276095`; engine SHA256 `cb317616cf8757864ec59f1ce6f3b77e66b9f47238a64354e4d8846ab0dc31b9`.
- Yalnız izole `nova-acceptance-6thmwyhn/NovaAcceptance.app` DB/control kullanıldı. Native sohbetten owned program URL'si → kaynak/kapsam kartı (KALI, 8 GET, kaynak izleri) → açık onay gerçekten çalıştırıldı (2026-10-07 yaklaşık 14:25 Europe/Istanbul). Clipboard araç hatası `Computer Use server error -10005: Timed out waiting for the application to read the clipboard` sonrası native AX alan girişi çalıştı; crafted state veya konsol callback kullanılmadı.
- Viewer bootstrap/auth/ack ulaştı; `viewer.live_frame_visible` oluşmadı. Sohbet hata kaydı: `VIEWER_LIVE_FRAME_TIMEOUT: no visible live frame; terminal was not started; Kali task was not started`. Ardından Viewer düğmesi `VIEWER_BACKEND_START_FAILED No active research session.` gösterdi. Kök neden kesinleşmedi; capture tanısının kesilen sonucu elde edilemedi, başarılı sayılmaz.
- Gerçek Kali alıcı sayacı **toplam0/cookie0/excluded0**. İş başlamadı; paketli pozitif/negatif rapor ve kapat/aç Kali rapor kabulü **tamamlanmadı**. Eski öneri UI'da yürütülemez. API/Kali başarıları GUI kabulünün yerine geçmez. Failed kayıt korunur. Owned fixture sona erdiği doğrulandı; izole app menüden normal kapatıldı, app/backend süreçleri yok. `/Applications/Nova.app` güncellenmedi.
- Sonraki somut adım: aynı izolasyonla Viewer ilk görünür kare engelini teşhis etmek; sonra son pakette pozitif/negatif Kali sohbet raporu ve restart/replay kabulünü tamamlamak. İlk aralıklı ChromeStartupError ve temiz ortam GUI taşınabilirliği hâlâ açık.
- 25 değişen/yeni kaynak-belge dosyası için yerel credential/private-key/provider-token kalıp taramasında eşleşme yok; bu tam bir secret yokluğu garantisi değildir. Runtime/DB/build ürünleri stage edilmez. Kullanıcı DB/control/emergency/backup ve Burp süreci korunur; dış hedef yok, Chrome sandbox kapatılmadı. GitGuardian **açık/doğrulanmamış**.

---

# Nova devir notu — 2026-10-04 / `39d7729` sonrası

## Paketli negatif kabul — TAMAMLANDI

- Başlangıç HEAD `39d772948300416e485c171ef079c9cdc7d3b562`, çalışma ağacı temizdi. Önceki kusurlu GUI kabulü tekrarlanmadı.
- Aynı izole `nova-acceptance-x_iojkts/NovaAcceptance.app` içinde native sohbet → yeni owned program URL'si → kaynak/kapsam → açık onay → **8 gözlem / 0 doğrulanmış bulgu / NO_FINDING** görüldü (11:32 Europe/Istanbul). Alıcı: **8 toplam = sahip 2 + anonim 2 + diğer 4; cookie 0, kapsam dışı 0**. İki diğer-hesap nesne gözlemi HTTP403; yalnız HTTP200 üzerinden karar yok.
- Uygulama/backend tamamen kapandı (process listesiyle doğrulandı); yeniden açılışta negatif rapor SQLite'dan döndü, eski Başlat düğmesi yok, scope değişimi kapalı; hedef sayacı hâlâ 8. İzole host fixture sonlandırıldı. Son uygulama kapatma GUI çağrısı kullanıcı tarafından kesildi; nihai app kapanışı doğrulanmadı, başka kullanıcı süreçlerine müdahale edilmedi.
- Bu native kabul **39d7729 paketinde** yapıldı. Son yeni derlemede aşağıdaki gömülü motor başlangıcı doğrulandı; yeni paketle sekiz istekli GUI yeniden koşulmadı.

## Chrome başlangıcı — İLK HATANIN KÖK NEDENİ AÇIK

- Aynı gömülü motorla üç kontrollü blank-page normal başlangıç: 3/3 `ready` (2.85/1.57/1.36 sn). Dış `sandbox-exec (allow default)` başlangıcı: `ChromeStartupError`, `page_enable`, `chrome_nested_sandbox_denied`. Bu dış sandbox çakışması tekrarlanabilir; ilk native aralıklı hatanın aynı neden olduğu kanıtlanmadı. İlk FAILED/0-gözlem kayıtları korundu. Timeout artırılmadı, otomatik retry eklenmedi, Chrome sandbox kapatılmadı.
- Bu tur negatif native akışta clipboard/noWindowsAvailable hatası yaşanmadı. Araç hatası ve Chrome motor başlangıç hatası ayrı tutulur. Repo erişimsiz/temiz makinede tam GUI taşınabilirliği hâlâ **doğrulanmadı**.

## Kali Browser — GERÇEK TEK GÖNDERİM KANITI; HESAP KAMPANYASI KAPALI

- `guest/browser_client.py` ve `tools/kali_browser_transport.py`: yalnız Kali owned loopback kökeninde tek anonim GET. Mevcut supervisor, kalıcı job-before-start, worker boot/PID/start-time aktivasyonu, TLS pin/HMAC, Gates sonrası clearance/onay/politika/bütçe/STOP ve tek kullanımlık gönderim kararı yeniden kullanılır. Burp'tan yalnız güvenli job/receipt yaşam döngüsü paylaşılır; **Burp proxy kullanılmadı, süreç/ayarları değişmedi**.
- Ortak standart-kütüphane CDP istemcisi davranışı korunarak `guest/cdp_client.py` içine taşındı; Mac bridge aynı sınıfı yeniden export eder. Guest Chromium sandbox etkin, fresh profil, script/cache kapalı; yalnız tam URL+GET ana belgeye bir izin. Redirect/alt kaynak/tekrar reddedilir; body/kimlik bilgisi taşınmaz. Bir HTTP durum makbuzu güvenlik bulgusu değildir.
- İlk gerçek Kali denemesi **başarısız**, izinli hedefe 0 istek; host audit `envelope_expired`. Gates ile consume arasında yaklaşık 51 sn seri VMware hazırlığı ölçüldü. Süreyi büyütmeden Browser bootstrap tek özel aktarım ve artifact'ların gerçek baytlarını host'ta hash'leyen tek snapshot ile düzeltildi. Burp'un mevcut aktarım yolu korundu. İlk başarısız izole DB silinmedi (`pytest-583`).
- Düzeltme sonrası gerçek **Kali Chromium → Kali loopback** sayaç kabulü geçti: izinli **1/RESPONSE_RECEIVED**; kapsam dışı **0/NOT_SENT**; STOP **0/NOT_SENT**; kanal kararı reddi **0/NOT_SENT**; redirect ilk **1**, devamı **0**, tamamlanma `UNKNOWN`; replay ilk **1**, tekrar **0**. Gerçek supervisor/Chromium/TLS/sayaç; politika ve kanal-red hata enjeksiyonu test kontrollüdür. Bu doğrudan Gates/transport kabulüdür, paketli Kali sohbet veya Burp kanıtı değildir. Yalnız owned guest fixture/job'ları iptal edildi.
- Son izin/CDP devri/ilk bayt arasındaki yarış devam eder; STOP gönderilmiş isteği geri almaz. İzin teslim kanıtı değildir; belirsiz iş otomatik tekrarlanmaz.
- **Eksik:** guest hesabı/credential teslimi, dört profil/sekiz bacaklı bağımsız kanıt, digest redaksiyonu ve FindingGate/adapter/registry/Viewer bağları. Bu ilk anonymous teslim primitive'i hesap araştırmasına bağlanmadı. Kali Browser sohbet isteği açıkça yürütülemez; Mac Chrome/Burp fallback yok. Mac hesap araştırması çalışmaya devam eder. Ayrıntı: `docs/KALI_BROWSER_DELIVERY.md`.

## Bu tur test/build kanıtı

- Yeni host Chrome/TLS sınırı: **11 geçti / 0 başarısız / 1 deselected** (6 gerçek Mac Chrome, 5 salt sözleşme testi). Ek 3 mock/dosya bütünlüğü-supervisor testi **3 geçti / 0 başarısız / 12 deselected**; altered guest bytes ve job-path uyuşmazlığı reddedildi.
- Gerçek Kali opt-in: ilk koşu **1 failed / 11 deselected** (yukarıdaki expiry); düzeltme sonrası **1 passed / 0 failed / 11 deselected**, 183.20 sn, altı sayaç senaryosu. Yasak POST yerel sözleşme testinde reddedildi; gerçek Kali POST gönderilmedi.
- Etkilenen supervisor/izin/Browser/yerel kaynak paketi **154 geçti / 0 başarısız / 29 atlandı**. Tam çevrimdışı regresyon **3146 geçti / 0 başarısız / 108 atlandı**, 323.22 sn. Son üç yalnız test ekinin ayrı koşusu bu toplama dahil değil; örtüşen koşular toplanmaz. Canlı opt-in'ler çevrimdışı koşuda atlanır.
- Son TypeScript/Tauri + gömülü motor release `.app` build başarılı; son embedded engine blank-page `ready`. Kaynak `39d7729` + bu commit değişiklikleri. Native SHA256 `9f1a0a15af4718a5ecf5f3eec9c462be0528184ff27a1e35e8b70fae09b4a668`; engine SHA256 `b52d899f9a0f44d9d804baf5795117171371ad7c99c8691738f5e5bf6cd43ca9`. `/Applications/Nova.app` değiştirilmedi.
- Kullanıcı DB/control/emergency/backup korunur; migration yok. Dış hedef trafiği yok. GitGuardian olayının resmî eşleşmesi/kapanışı **açık/doğrulanmamış**. Sonraki iş, tek gönderim primitive'inden ayrı olarak guest hesap kanıtı/oturum sözleşmesini tamamlamaktır; o zamana kadar Kali hesap kampanyası kapalı kalır.

---

# Nova devir notu — 2026-10-04

## Yerel erişim kontrolü / oturum izolasyonu — `07f7622` sonrası

- Önceki çalışma korundu. Yeni keşif, dış hedef veya payload eklenmedi. İki hesabın karşılaştırması yalnız operatörün önceden tanımladığı tek `127.0.0.1` kökeni, üç açık URL ve bir nesne içindir. `docs/ACCOUNT_BOUNDARY.md` sözleşmesi; özel 0600 dosya, kaynak hash'i, insan onayı, Gates 0–6, canlı kaynak/politika kontrolü ve deney başına kalıcı tek-gönderim bütçesi gerekir. Yeni migration yok; v17 korunur.
- Dört ayrı Chrome profili; sahip/diğer kimliği doğrulanmadan nesne gönderilmez. Gerçek test Chrome'un Fetch header değişiminden sonra cookie yeniden ekleyebildiğini gösterdi: her bacak öncesi owned cookie jar temizlenip doğrulanıyor; bu JSON yeteneğinde script/cache kapalı. Chrome sandbox **kapatılmadı**. Ham kimlik/özel kayıt içeriği ve yansıtılan oturum değerleri executor/persistence/rapora çıkmaz; yalnız seçili digest kanıtı saklanır. HTTP 200 tek başına bulgu değildir. Kaynaklı sahiplik, anonim ret, açık kontrol, iki ayrı kimlik, bağımsız yeni profil tekrarı ve bütünlük birlikte gerekir. Genel dış-program IDOR testi iddiası yok.

### Bu tur toplanan test kanıtı (örtüşen koşular toplanmaz)

- Tam çevrimdışı regresyon: **3140 geçti / 0 başarısız / 101 atlandı**, 379.10 sn. Bu koşu son gizlilik düzeltmesini içerir; daha sonra yalnız başlangıç-hatası audit kaydı ve onun testi eklendi. Ek mock başlangıç-hatası testi **1 geçti / 0 başarısız / 25 deselected**. Tam suite bu audit-only ekten sonra tekrar çalıştırılmadı.
- `test_account_boundary_73.py`: **25 geçti / 0 başarısız / 0 atlandı** (son gizlilik düzeltmesiyle); 16 gerçek Chrome+üretim HTTP/API senaryosu, 9 yerel API/dosya senaryosu. İki JSON yapısında kusurlu hedef CONFIRMED, iki düzeltilmiş hedef NO_FINDING; paylaşılan/değişken/anonim erişilebilir/geçersiz/karışmış kimlik INCONCLUSIVE. Başarılı tam karşılaştırma 8 hit, geçersiz diğer kimlikte 5 hit ve nesne gönderimi yok; cookie taşıyan hit ve kapsam dışı hit **0**. Yansıtılan oturumlar persist edilmedi; kanıt değiştirildiğinde proof reddedildi.
- Gerçek Chrome sınır alt kümesi: **11 geçti / 0 başarısız / 29 deselected**. Yeni hesap senaryolarında STOP/session-global EMERGENCY/kaynak değişimi/sözleşme iptalinde ilk 2 hit korunur, sonraki hit **0**; redirect senaryosunda 6 izinli hit, dışlanan hedef **0**. Replay HTTP409, ek hit **0**. Onay öncesi kaynak/sözleşme/kapsam değişiminde toplam hit **0**. Bunlar gerçek localhost/Chrome veya açıkça belirtilen API testidir; Burp testi değildir.

### Native paketli kabul — kısmen tamamlandı

- Gömülü motorlu release `.app` derlendi. Yalnız kalıcı izole marker taşıyan `nova-acceptance-x_iojkts/NovaAcceptance.app` kullanıldı. Native GUI üzerinden proje → gerçek sohbet URL'si → kaynak/kapsam kartı → açık onay → Browser → aynı sohbette **8 gözlem / 1 CONFIRMED** görüldü (2026-10-04, yaklaşık 11:13 Europe/Istanbul). Alıcı: **8 hit, 0 cookie, 0 excluded**; audit: dört profil. Uygulama ve backend'in tamamen kapandığı process listesinde doğrulandı; yeniden açıldığında başarılı rapor ve önceki ChromeStartupError raporu geri geldi, eski Başlat düğmesi yok; alıcı hâlâ 8.
- İlk paketli ChromeStartupError/0-gözlem kaydı **silinmedi**. Yeni audit'li denemede hata tekrarlanmadı; başarılı ikinci deneme ilk hatanın çözüldüğü anlamına gelmez. Nedeni o ilk kayıttan kesinleşmiyor. Sonraki başlangıç hatası artık sabit kategori/stage ile audit'e kaydedilir.
- Düzeltilmiş hedefte native mesaj girişi araç engeline takıldı: `Computer Use server error -10005: Timed out waiting for the application to read the clipboard`; ayrıca `Computer Use server error -10005: noWindowsAvailable`. 2026-10-04 yaklaşık 11:20–11:24 Europe/Istanbul; araç `mcp__cua_repl`, model GPT-6 ailesi (kesin sürüm araca açık değil), request ID verilmedi. Sınırlı denemeden sonra duruldu; **paketli negatif kabul tamamlanmadı**, hedef sayacı 0; gerçek Chrome/API negatif kontrolü bunun yerine sunulmaz. İki owned fixture normal sinyalle kapatıldı, kullanıcı süreçleri korunur.
- Kabul paket kimliği: kaynak `07f7622` + bu commit'in kaynak değişiklikleri; native binary SHA256 `544acaafbd38aa588c7d8a8b4966376f07c11b95e81dcaca0db80cf0fffd3737`, embedded engine SHA256 `5ff45278895c6def88664ed54e332403cee3ceb4469a5371f80798f127e36e38`. Paket hash'i commit hash'inin yerine geçmez; build ürünleri Git dışında.

### Taşınabilirlik, sandbox ve kalan engel

- Repo dışında çalışma **repo bağımsızlığı kanıtı değildir**. Önceki aynı kaynak paketinin blank-page tanısında normal bundled engine CDP-ready; dış `sandbox-exec (allow default)` ve ayrıca repo-okuması yasak profilde `page_enable / chrome_nested_sandbox_denied`. Chrome stderr'de sabit `sandbox initialization failed: Operation not permitted` tanısı ayrıştırıldı. Bu dış sandbox ile Chrome sandbox başlangıç çakışmasıdır; repo deny kuralına özgü değil. Tam GUI temiz/repo erişimsiz ortam kabulü **HAYIR**. Chrome güvenliği düşürülmedi; sandbox aşılmadı.
- Sonraki dar adım: native giriş aracı erişilebilirken düzeltilmiş hedefin paketli raporunu tamamlamak; aralıklı native Chrome başlangıç hatasını yeni audit ile yakalamak; repo olmayan temiz ortamda ayrıca kabul. Önceki başarısız kayıtlar korunmalı. Kullanıcı DB/control/emergency ve Burp'a dokunulmadı; IP/Viewer yolu değiştirilmedi. GitGuardian resmî olay eşleşmesi/kapanışı **açık/doğrulanmamış**, yeni OAuth yok.

---

# Nova devir notu — 2026-10-02

## Kaynakta açık yollarla sınırlı yerel Browser araştırması (bu tur)

- `b425605` temiz `main` üzerinden, kaynakta EXPLICIT kapsam içi olarak belirtilen **aynı loopback kökenindeki en çok üç URL** için salt okunur GET planı eklendi. Hedef sayfadan keşfedilen bağlantılar otomatik istek üretmiyor (`max_depth=0`). Her gözlem mevcut Browser wire guard, Gates 0–6, onay/politika sürümü, bütçe ve STOP/EMERGENCY denetiminden geçiyor. Özel kaynak yolu için ayrı yeni deney ve yetkiyle tekrar gözlem var.
- Fixture oracle/bağımsız kayıt kanıtı olmayan farklı yerel hedeflerde iki gözlem 200 olsa bile `CONFIRMED` bulgu üretilmiyor; rapor `BOUNDARY_OBSERVED` veya `INCONCLUSIVE` ve 0 doğrulanmış bulgu gösteriyor. Eski owned laboratuvarın kayıt oracle/receiver kanıtı varsa anonim özel veri açığının `CONFIRMED` yolu korunuyor.
- Gerçek Chrome opt-in: harici owned hedef ve auth-boundary testleri **17 passed**; Browser wire negatif alt kümesi **11 passed**. Harici hedeflerde root, açık kaynak yolu ve bağımsız tekrar görüldü; `/excluded` ve sayfadan çıkan `/unlisted` hedefe ulaşmadı. Bu ölçümler doğrudan gerçek Chrome/izole HTTP testidir, paketli GUI değildir. Önceki normal paketli GUI kopyasında sohbetten owned laboratuvar için 4 gözlem/1 doğrulanmış bulgu; farklı yapılı düzeltilmiş hedef için 4 gözlem/0 bulgu ve aynı sohbet raporu görüldü; kapat/aç sonrası raporlar izole SQLite'dan döndü. Bu GUI kanıtı son `max_depth=0` değişikliğinden **önceki** pakettedir.
- Son kaynakla gömülü motorlu `Nova.app` yeniden derlendi. Repo okumasını reddeden `sandbox-exec` altında **tam GUI sohbetten rapora kabul başarısız**: Browser CDP `Page.enable` aşamasında `ConnectionError`, 0 gözlem. Aynı hata repo kısıtı olmayan `sandbox-exec` tanı kopyasında da oluştu, sandbox dışında CDP hazırdı. Bu nedenle repo/.venv erişimi olmayan GUI kabulüne **HAYIR**; motor health sonucu bunun yerine geçmez. İlk `ChromeStartupError` ve bu başarısız izole kayıtlar silinmedi.
- Son değişikliklerden sonra tam çevrimdışı regresyon **3131 passed / 0 failed / 85 skipped** (329 saniye). Kullanıcı isteğiyle burada duruluyor; son paket üzerinde yeniden GUI kabul yapılmadı. Kullanıcı DB/control/emergency, Burp ve dış hedefler korunur. GitGuardian olayının resmî eşleşmesi/kapanışı hâlâ doğrulanmadı.

### Sonraki adım

`sandbox-exec` altında CDP `Page.enable` bağlantı kopmasının nedenini izole şekilde çöz; ardından **son** paket kopyasında repo erişimi reddedilerek iki sohbet senaryosu, hedef sayaçları ve kapat/aç geçmişi kabulünü tekrar çalıştır. Dış programa aktif trafik göndermeden gerçek hedeflerde özel veri/anonimlik/etki için güvenilir oracle ve kaynak edinimi sınırlarını genişlet.

## `c451cc0` sonrası paketli GUI ve gömülü motor kabulü

- Başlangıç `c451cc0`, temiz `main`. Native GUI otomasyonu ile **son derlenmiş** `NovaAcceptance.app` izole `/private/var/.../nova-acceptance-a5syxaki` profilinde açıldı. Sohbette sahip olunan `127.0.0.1` program bağlantısı, üç kaynak belgesi/kural satırları ve kapsam kartı göründü; operatör formuna kaynaktan zaten EXPLICIT olarak doğrulanmış hedef yazıldı, yeni politika hash'i ve açık onay düğmesi çıktı. Onaydan sonra gerçek Chrome/CDP hedefe bir `GET /` gönderdi; aynı sohbet raporu 1 HTTP 200 gözlem, 0 doğrulanmış bulgu gösterdi. Sayaç bu son kabulde 1→2 (önceki ayrı kabul denemesi de bir `GET /` yapmıştı); `/excluded` 0. Bu, henüz kaynakta yapısal olarak bulunmayan bir varlığın operatörce yetkilendirilmesi kanıtı değildir: böyle girişler taslak kalır.
- Aynı paketli GUI'de kaynakça kapsam dışı sayılan `/excluded` varlığını dahil etme girişimi öneriyi yürütülemez yaptı; hedef sayacı 2→2. Kaynak belgesi tekliften sonra v1→v2 değiştirildiğinde onay `Program source changed or is unavailable` ile reddedildi; sayaç 2→2. Uygulama tamamen kapatılıp aynı izole DB/control ile açıldı; proje, sohbet, 1 gözlemli rapor geri geldi, eski onay ve operatör formu devre dışıydı, sayaç 2→2. Eski önerinin ham ID'si kalıcı sohbet JSON'una yazılmıyor. Ek **gerçek HTTP/API** kontrolünde ayrı izole DB'de ilk backend sürecinin verdiği tam öneri ID'si ikinci backend sürecine tekrar gönderildi: HTTP 400, owned hedefe 0 istek. Bu son kontrol paketli GUI değil.
- İlk paketli deneme `ChromeStartupError/cdp_timeout` ve 0 hedef isteğiyle FAILED olarak izole DB'de korundu. Tanı kopyasında Chrome DevTools portunun açıldığı görüldü. CDP'nin `127.0.0.1` sağlık/list sorguları artık sistem proxy yorumunu devre dışı bırakan yerel opener kullanıyor; sonraki ve son paketli kabulde gerçek Chrome isteği/rapor başarılı. Aynı kaynak sürümünde ikinci öneride görülen politika hash çakışması, her host Browser önerisine ayrı politika sürümü verilerek giderildi. Operatör scope endpoint'i store/conversation/state/TTL bağını denetliyor; resmî dışlama iddiası öneriyi kapatıyor.
- `.app` içinde PyInstaller onedir Python motoru ve `bugbounty_ai` bulunuyor; Tauri yalnız `Contents/Resources/nova-engine/nova-engine` başlatıyor, repo/.venv fallback yok. Repo dışındaki **aynı son kabul kopyasının motoru**, repo okuması macOS sandbox ile reddedilmiş ortamda health 200 ve yeni izole DB oluşturdu. Native GUI akışı repo dışındaki kopyada çalıştı; ancak **GUI sürecinin kendisi repo-okuması reddedilmiş sandbox içinde** sürülmedi. Temiz makinede tüm GUI akışı bu nedenle henüz kanıtlanmadı; `.dmg` tek başına kanıt sayılmıyor.
- Son paketli kabul: gerçek macOS Chrome/owned loopback; Kali/Burp, mock veya dış bug bounty hedefi kullanılmadı. İlgili opt-in Browser/kapsam/program testleri 31 passed (karma gerçek Chrome + yerel fikstür). Çevrimdışı suite 3130 passed / 83 skipped / 1 failed: tek hata, repo Python modülünü zorunlu tutan bayat `test_desktop_shell_mvp_6` statik beklentisiydi; test gömülü motor invariant'ına uyarlandı ve ilgili dosya 21/21 geçti. Tam suite bu yalnız test düzeltmesinden sonra yeniden koşulmadı. Kullanıcı DB/control/emergency, Burp ve kullanıcı pencereleri korunur. GitGuardian olayının resmî dosya/satır eşleşmesi ve kapanışı hâlâ doğrulanmadı.

### Sıradaki gerçek engel

Repo erişimi açıkça reddedilmiş ayrı ortamda **paketli GUI'nin tamamını** açıp aynı sohbet akışını sürmek; ayrıca gerçekten eksik/çelişkili scope için güvenli operatör tamamlama sözleşmesini belirlemek. Kaynakta açıkça bulunmayan varlık onaylanmamalı.

## `d17d178` sonrası — operatör-scope sohbet akışı UI'a bağlandı (2026-10-01)

### Bizzat ne çalıştı (doğrulandı)
- **Dikey akış tamam (Rust→TS→UI):** `POST /api/task/operator-scope` artık uçtan uca bağlı: yeni Rust komutu `task::task_operator_scope` (default-deny allowlist'e eklendi) → `tauri_bridge.taskOperatorScope` → `engine.operatorScope` → `ui/views.scopeCompletion` formu → `app.onOperatorScope`. TypeScript `tsc` ve `cargo check` temiz; release `Nova.app` + `Nova_0.1.0_aarch64.dmg` **derlendi**.
- **Kaynaklı kapsam kartı (görsel doğrulandı):** Derlenmiş UI'ı gerçek tarayıcıda (http) crafted state ile render ettim; kart dört kovayı ayırıyor: **Kaynakla doğrulanan (kapsam içinde)** / **Operatör taslağı — yetki değil** / **Belirsiz — yürütülemez** / **Kapsam dışı**, her satırda kaynak_id + locator, ayrıca kaynak URL/edinme tarihi/SHA256 (sourceReview) ve **politika sürümü (hash)**. Operatör formu (varlık girişi + dahil/hariç + "Kapsama ekle ve yeniden incele") tıklanınca `onOperatorScope(proposal_id, [{value,in_scope}])` callback'i **tetiklendi** (konsolda doğrulandı). Not metni: "Yazdığınız varlık tek başına yetki değildir; yalnız resmî kaynağın yapısal kapsamıyla doğrulanırsa kapsam olur. Güncelleme sonrası önceki onay geçersizdir." `app.onOperatorScope` kart güncellenince `proposalActionable=false` yapıyor (eski onay geçersiz, yeniden onay şart).
- **Güvenlik:** operatör girdisi yalnız kaynağın YAPISAL in-scope okumasıyla eşleşirse EXPLICIT olur (geçen tur düzeltildi; salt-metin eşleşmesi terfi ettirmez); kaynak dışladıysa reddedilir; belirsiz/bulunamayan OPERATOR_DRAFT/AMBIGUOUS kalır → compiler yalnız EXPLICIT in-scope'u map eder. Endpoint ağ yapmaz, hedefe 0 istek gönderir. Amendment policy_hash'i değiştirir (STALE).

### Bizzat YAPILMAYAN (dürüst)
- **Paketli NovaAcceptance.app GUI kabulü GERÇEKLEŞTİRİLMEDİ.** Native Tauri penceresini bu oturumdan sürücüleyemiyorum (tarayıcı araçları web sayfası sürer, native pencereyi değil). UI kodu gerçek tarayıcıda çalıştı ve backend endpoint e2e test edildi; ancak bağlantı→kart→tamamlama→onay→Browser gözlemi→rapor→kapat/aç tam GUI akışını paketli uygulamada BİZZAT çalıştırmadım. "Tamamlandı" demiyorum.

### Taşınabilir paket gerçekten hazır mı? — HAYIR
- `Nova.app` + `.dmg` derleniyor; önceki DMG hatası geçici bir **stale "Nova" volume / Finder AppleScript** flake'iymiş (bu sefer temiz volume ile sorunsuz derlendi) — kod sorunu değil.
- Ancak **taşınabilir değil:** `backend.rs` motoru derlendiği REPO'dan başlatıyor (`repo_root()`) ve Python'u `<repo>/.venv/bin/python3`'ten (sistem Python 3.13 symlink) çözüyor. Temiz makinede repo/.venv yoksa uygulama "a packaged Python runtime is not included yet" hatası verir. Bu turda gömülü relocatable Python denemedim (çok adımlı, temiz ortamda doğrulanamaz); taşınabilir olduğunu iddia etmiyorum. Gereken: relocatable Python (python-build-standalone/py2app) + `bugbounty_ai` paketini bundle Resources'a koyup `backend.rs`'i oraya yöneltmek, sonra temiz makinede başlatmayı doğrulamak.

### Doğrulama ve güvenlik
- Desktop statik invariant testleri (Rust komut seti, TS token/storage taramaları, UI sözleşmeleri) 217 passed; operatör-scope birim 8/8 + endpoint e2e 2/2. Tam çevrimdışı suite: 3131 passed, 83 skipped, 0 failed. Aralıklı STOP düzeltmesi (`254c600`) korunuyor (0 başarısız). Dış hedefe aktif trafik yok; kullanıcı DB/control/emergency, Burp süreci, pencereler korundu. GitGuardian olayı hâlâ açık/doğrulanmamış; diff secret-tarandı.

### Tek sonraki ürün adımı
Paketli `NovaAcceptance.app` izole profilinde bağlantı→kapsam tamamlama→kaynaklı kart→onay→gerçek Browser gözlemi→rapor→kapat/aç akışını GUI otomasyonuyla bizzat çalıştırıp hedef istek sayaçlarını (kapsam dışı/kaynak değişimi → 0) ölçmek; ardından gömülü Python runtime ile taşınabilir paketi temiz ortamda doğrulamak.


## `0a03022` sonrası — operatör-taslak güvenlik düzeltmesi + sohbet API bağlama (2026-10-01)

### Öncelik 1 — operatör-taslak gerçekten kullanılabilir (güvenli)
- **Güvenlik düzeltmesi (kritik):** Önceki `reconcile_with_source` bir operatör girdisini kaynak metninde SALT substring eşleşmesiyle `EXPLICIT`'e terfi ettiriyordu — bir alan adının belgede geçmesi in-scope kanıtı değildir. Artık korroborasyon kaynağın YAPISAL okumasına karşı yapılıyor: operatör girdisi yalnız deterministik extractor'ın resmî belgeden BAĞIMSIZ olarak türettiği, AYNI normalized_value + AYNI üyelikteki EXPLICIT varlıkla eşleşirse `EXPLICIT`'e terfi eder (yani kaynağın kendi in/out-of-scope grameri/tablosu altında geçtiyse). Kaynak onu OUT-of-scope listeliyorsa operatörün in-scope iddiası reddedilir (dışlama kazanır); kaynak belirsiz/çelişkili ya da hiç listelemiyorsa `OPERATOR_DRAFT`/`AMBIGUOUS` kalır — hiçbiri aktif kapsam olmaz (compiler yalnız EXPLICIT in-scope'u map eder). Yeni API: `source_asset_index` + `reconcile_against_index` (kaynağın önceden ayrıştırılmış varlıklarına karşı, yeniden fetch yok).
- **Sohbet API bağlama (yeni, test edildi):** `POST /api/task/operator-scope` (+ `TaskService.operator_scope`). Aynı konuşmada operatör eksik kapsamı tamamlar; endpoint girdileri proposal'ın MEVCUT `candidate_policy.candidate_assets`'ine (kaynak-türevli) karşı reconcile eder, birleştirir, ConflictAnalyzer'dan geçirir, registry'deki candidate'ı günceller (sonraki execute onu kullanır) ve farklılaştırılmış kart döndürür: `auto_verified / operator_draft / ambiguous / excluded` + `policy_hash` + `conflicts`/`ambiguities`. **Ağ yok, hedefe 0 istek.** Amendment `parser_version`'a `+operator` ekler → `policy_hash` değişir → önceki onay geçersiz (STALE).
- **Durum ayrımı:** taslak (operatör iddiası) / kaynak-doğrulaması (EXPLICIT, kaynak provenance'ı) / insan onayı (compile) ayrı; `OPERATOR_DRAFT` asla "resmî kaynaktan doğrulandı" diye sunulmaz (`source_id="operator:<id>"`, confidence=0.0). Gates 0–6, yöntem/hız/bütçe/STOP/EMERGENCY değişmedi.
- **Yeni genel parser YAZILMADI.** Gerçek SPA/platform sayfası güvenilir okunamadığında eksik resmî kapsam kullanıcıdan operatör-taslak yoluyla istenir; belirsizlik "çözülmüş" sayılmaz.

### Öncelik 2 — paketli NovaAcceptance tam akış
- **Yapılmadı (dürüst):** uçtan uca paketli GUI kabulü (bağlantı→kart→operatör tamamlama→onay→Browser/Kali/Burp→rapor→kapat/aç geçmiş) bu turda GERÇEKLEŞTİRİLMEDİ; frontend (TS/UI) kart render'ı ve GUI sürücüsü bağlanmadı. Endpoint yapısal `scope_card` döndürüyor; UI render'ı + paketli görsel kabul bir sonraki adım. Yarım işi "tamam" diye sunmuyorum.

### Öncelik 3 — teslim edilebilirlik (paketleme) — somut engel
- `.app` motoru derlendiği REPO'dan başlatıyor: `backend.rs` Python'u `NOVA_PYTHON` → `<repo>/.venv/bin/python3` → sistem `python3` sırasıyla çözüyor; `root = repo_root()` bulunamazsa uygulama "a packaged Python runtime is not included yet" hatası veriyor. `.venv/bin/python3` sistem Python 3.13'e symlink (taşınabilir değil). Dolayısıyla başka makinede çalışmaz: **taşınabilir Python runtime paketlenmemiş**. DMG hedefi tanımlı ama bu hostta `bundle_dmg.sh` (Finder/AppleScript) geçici olarak başarısız oldu — ayrı bir ortam sorunu. Taşınabilir paket/DMG bu turda ÜRETİLMEDİ ve temiz ortamda doğrulanMADI; paketlenmiş gibi sunmuyorum. Gereken: gömülü relocatable Python (python-build-standalone/py2app) + `bugbounty_ai` paketini bundle resource olarak taşımak.

### Doğrulama ve güvenlik
- Hedefli: operatör-taslak birim 8/8 (salt-text terfi artık YOK, kaynak-dışlama reddi, yalnız yapısal in-scope terfi); operatör-scope endpoint e2e 2/2 (kart ayrımı + hedefe 0 istek + bilinmeyen proposal reddi). Task/program regresyonu 116 passed, 5 skipped. Tam çevrimdışı suite: 3131 passed, 83 skipped, 0 failed. Aralıklı STOP düzeltmesi (`254c600`) korunuyor (bu suite'te 0 başarısız).
- Dış hedefe aktif trafik yok. Kullanıcı DB/control/emergency, Burp süreci, pencereler korundu. GitGuardian olayı hâlâ açık/doğrulanmamış; diff secret-tarandı, yeni gizli değer yok.

### Tek sonraki ürün adımı
Frontend'de `scope_card`'ı (auto_verified/operator_draft/ambiguous/excluded + kaynak linkleri/hash/tarih) render edip operatör tamamlama formunu `/api/task/operator-scope`'a bağlamak; ardından izole `NovaAcceptance.app`'te bağlantı→kart→tamamlama→onay→rapor akışını görsel doğrulamak.


## `776758d` sonrası — STOP yarışı kök neden + operatör-taslak kapsam akışı (2026-10-01)

### STOP yarışı (çözüldü, kanıtlı)
- **Kök neden (tahmin değil, yakalandı):** `stop` (veya PAUSE/EMERGENCY) araştırma döngüsünün `_halted()` sınır kontrolleri ARASINDA, bir iterasyon sürerken operasyonel state'i RUNNING'den çıkarınca, döngünün bir sonraki `ResearchSession.advance()` çağrısı `OperationalStateError` fırlatıyordu; `_run` bunu çökme sayıp `machine.fail()` ile session'ı **FAILED** yapıyordu (gözlenen: substate HYPOTHESIZING, executed=0), `stop()` ile yarışarak. Enstrümante edilmiş koşuda birebir görüldü: `stop` 200 döndü ama snapshot FAILED.
- **Üretim düzeltmesi:** `ResearchLoop._advance` artık eşzamanlı operasyonel durdurmayı graceful halt sayıyor — `OperationalStateError`'ı yutup bir sonraki `_halted()` kontrolünün döngüyü doğru stop sebebiyle temiz bitirmesine izin veriyor. Yürütme etkilenmez: runner'ın emergency/operational kapısı session RUNNING değilken her dispatch'i bağımsız bloklar. Sabit sleep BÜYÜTÜLMEDİ; assertion gevşetilmedi.
- **Test senkronizasyonu:** tek-worker launcher'da önceki testin döngüsü slot'u tutabildiği için `start` meşru 409 WORKER_BUSY dönebiliyor; test artık (koşul-temelli) slot boşalıp session RUNNING'e ulaşana kadar bekliyor, sonra STOPPED/STOPPING için yokluyor.
- **Tekrar sonucu:** modül 25/25 temiz (önce ~%6 flaky); doğrudan start→anında-stop stresi 40/40 STOPPED, 0 FAILED; loop/worker regresyonu (24/25/26/54/mvp_4/27/15) 165 passed. Commit `254c600`.

### Operatör-destekli kapsam taslağı (yeni, backend)
- **Gerçek kaynak durumu (salt-okunur, aktif hedef trafiği YOK):** erişilebilen gerçek programların hiçbiri doğrulanabilir YAPILANDIRILMIŞ resmî kapsam kaynağı sunmuyor — github/hackerone JS-SPA (0 varlık), gitlab prose (0), mozilla prose (0); bounty.github.com nav metnini OTHER/UNSUPPORTED olarak aşırı-yakaladı (yetki vermez). Dolayısıyla görevin 4. adımı gereği YENİ spekülatif parser EKLENMEDİ; bunun yerine operatör-taslak akışı eklendi.
- `rules_model.CandidateStatus.OPERATOR_DRAFT` + `scope/operator_draft.py`: operatörün girdiği varlıklar `OPERATOR_DRAFT` + `source_id="operator:<id>"` ile etiketlenir (asla "resmî API'den doğrulandı" diye sunulmaz), tek başına HİÇBİR şeye yetki vermez (compiler yalnız EXPLICIT in-scope varlıkları aktif ScopeRule'a map eder). `reconcile_with_source` her taslağı edinilmiş kaynak metniyle satır-satır karşılaştırır: kaynak belgesinde gerçekten geçen varlık, o belgenin provenance'ıyla (URL + line locator + bounded alıntı) EXPLICIT'e terfi eder; geçmeyen taslak OPERATOR_DRAFT kalır ve dışlanır. Böylece operatör varlığı ancak HEM kaynakla doğrulanıp HEM insan onayından (policy_hash'e bağlı) geçerse aktif kapsam olur. `classify_for_card` kartı auto_verified / operator_draft / ambiguous / excluded olarak ayırır. Terfi policy_hash'i değiştirir → önceki onay taşınamaz (STALE).
- **Testler:** `test_operator_scope_draft_74.py` (6): draft etiketi/operatör source_id, draft tek başına ALLOWED vermez, yalnız korroborasyonlu terfi, terfi+onay sonrası ALLOWED ama korroborasyonsuz kardeş değil, kart ayrımı, terfi→hash değişimi→eski onay reddedilir. `test_program_rules_33` 54/54 (yeni enum güvenli).
- **Sınır / yapılmayan:** operatör-taslak akışı bu turda BACKEND (model + reconcile + card projeksiyonu); canlı sohbet/NovaAcceptance UI kartına henüz bağlanmadı → bu yüzden görsel kabul gerekmedi. Bağlama sonraki adım.

### Doğrulama ve güvenlik
- Tam çevrimdışı suite: 3127 passed, 83 skipped, 0 failed (önceki turdaki aralıklı başarısızlık artık yok — deterministik). Gates 0–6, tek-kullanım send authority, STOP/EMERGENCY, bütçe, Browser/Kali/Burp, IP/Viewer korundu. Dış hedefe aktif trafik yok; yalnız kamuya açık politika sayfaları GET edildi. Kullanıcı DB/control/emergency, Burp süreci, pencereler korundu. GitGuardian olayı hâlâ açık/doğrulanmamış; commit öncesi diff secret-tarandı, yeni gizli değer yok.


## `9ef9320` sonrası — yapılandırılmış HTML tablo kapsamı onboarding (2026-10-01)

- Seçilen gerçek biçim: **server-rendered HTML `<table>` kapsam tablosu** (self-hosted/statik program sayfalarında in/out-of-scope varlıkların en yaygın yapılandırılmış sunumu). Gerekçe: deterministik ayrıştırılabilir, mevcut SSRF/bundle/provenance/ScopeGuard/lifecycle makinesine takılıyor, LLM gerektirmiyor. `rules_extractor.py`'ye izole, additive `_ScopeTableParser` eklendi; `extract()` yalnız `<table>` varsa çalıştırır; satır-grameri yolu değişmedi. PARSER_VERSION 1.0.0→1.1.0.
- **Nasıl çalışıyor (deterministik, fail-closed):** tablo yalnız (a) tanınabilir ASSET sütunu VE (b) net in/out sinyali varsa çıkarılır — sinyal: başlık/caption `In scope`/`Out of scope` grameri, VEYA hücre değerleri (`In scope`/`Out of scope`/`yes`/`no`/`eligible`/`excluded`/`✓`/`✗`) ile belirlenen üyelik sütunu. Satırlar MEVCUT `ScopeNormalizer`'dan geçer → wildcard/CIDR/URL-prefix/apex ayrımı ve punycode/port korunur. Provenance `source_location=table:T:row:R`, kaynak hash + fetch zamanı. Aynı varlık hem in hem out → ConflictAnalyzer CONFLICTED, dışlama kazanır (compile reddedilir). Tanımlanamayan/etiketsiz tablo → hiçbir şey çıkarmaz, `ambiguities`'e yazar, lifecycle VALIDATED'e düşmez (DRAFT) → onay kartında aktif araştırma seçeneği açılmaz.
- **Dedup güvenliği:** tablo+satır birleşiminde dedup anahtarı `(normalized_value, in_scope)` — aynı değerin in VE out kaydı korunur ki dışlama-önceliği çakışması kaybolmasın (bir regresyonu bu sırada yakalayıp düzelttim).
- **Cross-origin / redirect / erişilemez / değişen / STALE:** değiştirilmedi; `acquire_bundle` yalnız AYNI origin (root + doğrudan bağlı kural sayfaları), farklı origin / başka origine redirect / erişilemez → fail-closed; onay sonrası kaynak/kapsam değişimi → `STALE`, sonraki gönderim reddedilir. (test_linked_program_sources_48 + test_program_rules_33 bunları zaten kanıtlıyor; bu turda tablo biçimiyle uçtan uca tekrar doğrulandı.)
- **Testler (bizzat koşuldu):** `test_program_scope_extraction_limits_72.py` yeniden yazıldı (6 test: membership-column / heading-hint tablo çıkarımı, in-out CONFLICTED+exclusion-wins, etiketsiz tablo→ambiguous, yapılandırılmamış prose→0 varlık fail-closed, safe-harbor benign). Yeni `test_structured_scope_onboarding_73.py` (2 test): tablo biçimi gerçek üretim pipeline'ında (acquire→bundle→extract→proposal/card) provenance ile onboard oluyor VE kaynak incelemesi hedefe **0 aktif istek** gönderiyor; etiketsiz tablo CLARIFICATION_REQUIRED, 0 hedef isteği. Hedefli rules regresyonu (33+48+3a+41) 86 passed, 4 skipped. Tam çevrimdışı suite: 3120 passed, 83 skipped + 1 ön-mevcut aralıklı timing flaky (`test_desktop_integration_mvp_8::test_stop_moves_a_session_out_of_running`, session yaşam döngüsü; bu diff ona dokunmuyor, izole 5/6 geçti).
- **Gerçek kamuya açık belge edinimi (salt-okunur, aktif hedef trafiği YOK, 2026-10-01):** 4 program/politika sayfası GET edildi. `bounty.github.com` SUCCESS ama JS-SPA kabuğu (tablo yok) → 27 "varlık" nav metninden, hepsi OTHER/**UNSUPPORTED** (gerçek domain değil, yetki vermez; satır-gramerinin bilinen aşırı-yakalaması, tablo koduyla ilgisiz). `about.gitlab.com/security` SUCCESS 0 varlık. `hackerone.com/security` SUCCESS JS-SPA 0 varlık. mozilla client-bounty 404 SOURCE_UNAVAILABLE. **Dürüst sonuç:** tablo-onboarding yolu gerçek ve tablo biçiminde doğrulandı, ama erişilebilen gerçek programların hiçbiri kapsamı statik server-rendered tablo olarak sunmuyor (SPA/prose) → canlı gerçek kapsam hâlâ güvenilir çıkarılamıyor, ve bu fail-closed (0 EXPLICIT varlık → ScopeGuard yetki vermez). Yarım/çıkarılamayan kapsam tam yetki gibi sunulmadı.
- **Korunanlar:** Gates 0–6, tek-kullanım send authority, STOP/EMERGENCY, bütçe, Browser/Kali/Burp, IP/Viewer. UI/sohbet akışı değişmedi (yalnız backend extractor) → paketli görsel kabul tekrarı gerekmedi. Kullanıcı DB/control/emergency, Burp süreci, kullanıcı pencerelerine dokunulmadı. GitGuardian olayı hâlâ açık/doğrulanmamış.
- **İlk sınırlı dış hedef testine geçmeden hâlâ gereken:** (a) SPA/dinamik platform scope'u için güvenli yapılandırılmış edinim (platform API veya onaylı manuel scope girişi) + resmî-ilişki kanıtı; (b) satır-grameri aşırı-yakalamasını daraltma (nav metni "scope" başlığını tetiklememeli); (c) auth/rol/oturum ve etki semantiği modeli (şu an auth koşulu yalnız UNSUPPORTED); (d) rate/metot kurallarını uygulanabilir kısıt olarak bağlama; (e) operatörün onay kartında kapsamı+kaynağı doğrulayıp açıkça onaylaması (insan onayı policy_hash'e bağlı, zaten zorunlu) ve taşınabilir runtime/DMG.


## `89ed582` sonrası — program kuralı onboarding'in gerçek destek denetimi (2026-10-01)

- Bu tur kod yeniden yazılmadı; mevcut `rules_acquisition`/`rules_extractor`/`rules_model`/`rules_compiler`/`rules_bundle`/`program`/`guard` yolları dosya-fonksiyon düzeyinde denetlendi ve hedefli testler bizzat koşuldu (iddia tekrarı değil). Tek eklenen: `tests/test_program_scope_extraction_limits_72.py` (3 test) — gerçek sayfa davranışını çevrimdışı sabitler.
- **Bugün güvenilir olan (deterministik, fail-closed, LLM'siz):** SSRF guard (şema/kimlik/özel-IP/metadata/port/DNS-rebind connect-time); otomatik-redirect yok, her hop doğrulanır; boyut/süre/redirect sınırları; içerik hash'i + fetch zamanı; 401/403→AUTHENTICATION_REQUIRED, 404/5xx→SOURCE_UNAVAILABLE. Varlık türleri: DOMAIN/WILDCARD_DOMAIN(`subdomains_only` + belirsiz varyant)/URL_PREFIX/IP/CIDR; punycode/port normalizasyonu; apex≠wildcard; segment-sınırı bypass koruması; IPv6 bracket. Bölüm başlıklarıyla in/out-of-scope; prohibited kategoriler EXPLICIT: data_modification/DoS/automated_scanning/social_engineering/physical. Safe-harbor tespiti. Alan-düzeyi provenance (source_id, source_location=line:N, bounded≤256 alıntı, content_hash). ConflictAnalyzer: dışlama daima dahil etmeyi ezer (CONFLICTED), çelişkili kural ve belirsiz varlık işaretlenir; lifecycle DRAFT/VALIDATED/CONFLICTED. İnsan onayı `policy_hash`'e bağlanır; `compile_active_policy` yalnız VALIDATED/AWAITING onaylı adayı ACTIVE yapar, scope-narrowing alt küme zorunlu, genişletme reddedilir; kaynak değişimi hash'i değiştirir→eski onay geçersiz (STALE, Gate-2 bloklar). Çok-belge bundle yalnız AYNI origin (root + doğrudan bağlı kural sayfaları), farklı origin / başka origine redirect / erişilemez / okunamaz → fail-closed; revision hash ile değişiklik tespiti.
- **Bilinçli fail-closed sınırlar (izinli'ye DÖNMEZ):** rate/hız limiti → UNSUPPORTED (Gate-4 bütçesi ayrı, temporal limit reddedilir); HTTP metot kuralları → UNSUPPORTED; tanınmayan koşul/prose ("only/except/unless/must/may/forbidden") → uninterpreted_condition UNSUPPORTED; mobile/OTHER varlık → UNSUPPORTED.
- **Gerçek gaps (gerçek programa geçişin önündeki somut engeller):**
  1. **Yapılandırılmış scope okunamıyor.** Canlı salt-okunur denetim (2026-10-01): `https://www.mozilla.org/en-US/security/bug-bounty/` → fetch SUCCESS (41KB, hash kaydedildi, safe_harbor=True, 13 engagement kuralı) ama **0 scope varlığı** — scope tablo/prose içinde, satır-grameri tanımıyor → hiçbir hedef in-scope olmadı (fail-closed, hallüsinasyon yok). `https://bughunters.google.com/about/rules/` → 404 SOURCE_UNAVAILABLE (ayrıca JS SPA), dürüstçe eksik raporlandı, etrafından dolaşılmadı. Bu `test_program_scope_extraction_limits_72.py` ile çevrimdışı sabitlendi (tablo/prose → 0 in-scope → ScopeGuard ALLOWED vermez; açık gramer → çıkarılır, pozitif kontrol).
  2. **Farklı-origin resmî platform scope linkleri desteklenmiyor** — `acquire_bundle` cross-origin'i fail-close ediyor (manuel doğrulama). Gerçek platformlarda (program sayfası ↔ vendor scope dokümanı farklı origin) bu sık; güvenilir resmî-ilişki doğrulaması olmadan açılmamalı.
  3. **Kimlik doğrulama koşulu için ayrı model yok** — "authentication required" yalnız koşul-kelimesi içeriyorsa UNSUPPORTED'a düşer; aksi halde sessizce atlanabilir (yine de yetki vermez). Onay kartında açık bir "authenticated testing gerekli" sinyali yok.
  4. **Dinamik/JS-render scope listeleri** (HackerOne/Bugcrowd yapılandırılmış scope tabloları) statik HTML fetch ile gelmiyor.
- **Değişmeyenler korundu:** Gates 0–6, tek-kullanım send authority, STOP/EMERGENCY, bütçe, Browser/Kali/Burp, IP/Viewer. Bu turda dış hedefe aktif istek YOK; yalnız iki resmî POLİTİKA sayfası salt-okunur GET edildi (hedef trafiği değil). Kullanıcı DB/control/emergency ve Burp sürecine dokunulmadı. UI/yürütme yolu değişmedi → paketli görsel kabul tekrarına gerek yok.
- **Ölçülen testler (bizzat koşuldu):** test_program_rules_33 + test_linked_program_sources_48 = 56 passed, 3 skipped (canlı kali/burp wire). Hedefli scope/program regresyonu (33+48+3a+41+72) = 89 passed, 4 skipped. Yeni 72 = 3 passed. Tam çevrimdışı suite: 3116 passed, 83 skipped, 0 failed (çevrimdışı; önceki turdaki 53 canlı-altyapı başarısızlığı 63921af+89ed582 ile opt-in env gate'lerine alınmış). Gerçek resmî belge edinimi: 1 SUCCESS (Mozilla, 0 scope varlığı), 1 SOURCE_UNAVAILABLE (Google 404). Owned fixture / gerçek Chrome / mock / paketli sohbet bu turda yeniden üretilmedi (kaynak-denetim turu).
- **İlk sınırlı dış aktif kabul için hâlâ eksik somut şartlar:** (a) gerçek programın scope'unu güvenilir yapıya çeviren edinim (yapılandırılmış tablo/platform API veya onaylı manuel giriş) + resmî-ilişki doğrulaması; (b) cross-origin kural dokümanı için güvenli kaynak-doğrulama; (c) auth/rol/oturum ve etki semantiğinin modeli; (d) rate/metot kurallarını yalnız UNSUPPORTED değil uygulanabilir kısıt olarak bağlama; (e) taşınabilir Python runtime + DMG paketleme (ayrı açık engeller). GitGuardian olayı hâlâ açık/doğrulanmamış.


## `63921af` sonrası — paketli ilk deneme ve eski Chrome sınır testi (2026-10-01)

- Başlangıç `63921af`, temiz `main...origin/main`. Önceki izole `nova-acceptance-3vos4t55/nova.db` **salt okunur** incelendi: düzeltilmiş hedefin ilk task'ı hâlâ `FAILED`, ikinci ayrı task `COMPLETED`. İlki `session.start` sonrası 10,416 saniyede `session.failed(loop_error)` oldu; experiment/observation/network decision yok. Eski worker yalnız `RuntimeError` sınıfını sakladığı için özgül exception metni/log mevcut değil. Süre, eski Chrome CDP hazır olma sınırı olan 10 saniyeyle güçlü biçimde eşleşiyor; gerçek Chrome çıkışı, port yarışı veya yük kaynaklı gecikme eski kayıttan kesin ayrıştırılamıyor. Bu nedenle eski olayın **tam tetikleyicisi açık**; başarısız kayıt silinmedi veya ikinci başarının arkasına saklanmadı.
- Browser bridge artık portu önceden ayırıp bırakmıyor; Chrome `--remote-debugging-port=0` ile kendisi seçip owned profilde `DevToolsActivePort` yayımlıyor. Canlı süreç/endpoint 20 saniyelik bounded başlangıçta doğrulanıyor; erken çıkış ve CDP timeout ayrı, gizli veri içermeyen `ChromeStartupError` nedeni olarak audit'e yazılıyor. Ağ isteği başlamadan hata fail-closed kalır. İzole gerçek Chrome üretim/rapor matrisi **12 passed**; erken Chrome çıkışı unit testi geçti. Yeni derlenmiş `NovaAcceptance.app` izole `nova-acceptance-sdh_zq_4` profilinde düzeltilmiş owned hedefin **ilk** onaylı sohbet görevi `COMPLETED`: SQLite'da 1 task, 4 observation, 8 network send decision, iki `/protected` HTTP 403 ve 0 confirmed bulgu. Bu tek kabul, aralıklı hatanın her koşulda yok olduğunu kanıtlamaz. Kabul uygulaması kapatıldı; kullanıcı DB/control/emergency/Burp ve pencereleri değiştirilmedi.
- Eski gerçek Chrome opt-in dosyası, gerçek SQLite session/proje politikası, `Actor.HUMAN` onayı, `ExperimentRunner` Gates 0–6 tüketilmiş clearance'ı ve `NetworkRequestGuard` ile uyarlandı. 302 testinde owned sayfa hit=1, kapsam dışı hedef hit=0; karar kaydı izinli kök ve kapsam ret gösterir. Diğer CDP vektörleri gerçek Chrome/localhost hedef sayaçlarıyla test edildi; bir popup kapanışı ana gezinmeyi kesebildiği için test HTTP 200 zorunluluğu yerine **gerçek popup paused/close requested/confirmed ve yasak hit=0** invariantını koruyor. Üç koşuda 22 ayrı test geçti (17 + 1 + 4; tek birleşik koşu sayısı değildir). Çevrimdışı tam Python regresyonu izole `NOVA_DB_PATH`/`NOVA_CONTROL_DIR` ile **3113 passed / 83 skipped**. Skip'ler canlı entegrasyon; mock başarıları gerçek Chrome sayılmadı.
- Tauri release Rust/TypeScript ve `.app` üretimi başarılı, DMG bundler adımında hata (kabul `.app` ile yapıldı). Built macOS binary SHA256 `b101c5d9cca2e7879c935600ed2e4f357387cb58e54e945b417f12fa1c570cd0`; acceptance ad hoc imzası binary hash'ini değiştirir. Python runtime depo kaynağına bağlı olduğundan bu taşınabilir, kendine yeterli dağıtım kanıtı değildir. Yeni migration yok. Eski Kali IP/Viewer ve Burp yolları bu tur yeniden çalıştırılmadı. GitGuardian olayı **açık/doğrulanmamış**; OAuth verilmedi. Sonraki en küçük adım: Chrome startup kategorisi tekrar oluşursa yeni audit nedeni ile gözlemleyip gerçek tetikleyiciyi ayırmak; taşınabilir paket runtime ve DMG sorununu ayrıca çözmek.

## `6a5f13b` sonrası — bayat testler, çevrimdışı regresyon ve paketli kabul

- Başlangıç HEAD `6a5f13b`, `origin/main` ile eşitti; çalışma ağacında **9** commit edilmemiş test dosyası vardı, handoff temizdi. Dosyalar korunup diff incelendi. v17/32 tablo ve açık coordinated Kali registry beklentileri doğrulandı; AST `.execute()` istisnaları yalnız gerçek SQL receiver/dosya çiftlerine daraltıldı. Dokuz dosyanın hedefli koşusu **182 passed**.
- Kalan 66/619b/2/14/8/36 testlerinde güncel ürün yoluna göre beklentiler düzeltildi: `system.network_summary` F3 guest mapper'a eklenmez; chat archive SQLite facade yöntemleri vardır; frontend yalnız eski localStorage anahtarını *siler*; Tauri komutları `lib/task/viewer` modüllerine dağılmıştır; Step 33 fixture'ı production backend gibi worker'ını server'a bağlar. İlk alt küme koşusu **205 passed / 3 failed / 1 skipped**; üç hata ayrıca düzeltildi ve hedefli geçti. Güvenlik deny assertion'ları korunur.
- İlk tam koşu canlı Kali supervisor testlerine opt-in olmadan girip kesildi: **1699 passed / 1 failed / 24 skipped**, tek STOP testi izole tekil koşuda geçti (sıra/yük yarışı, kök neden açık). Sonraki tam koşu **3101 passed / 37 failed / 55 skipped**: eski gerçek Chrome dosyası canlı authority olmadan `Forbidden`, eski local proxy testleri artık zorunlu authority'yi sağlamıyor, eski gerçek Kali/Burp sınıfları listener/VM durumuna bağlı. Browser/Kali/Burp canlı sınıflarına ayrı açık opt-in eklendi; local proxy testleri authority yokken fixture/proxy sayacının **0** kaldığını doğruluyor. Güncel fail-closed Burp alt kümesi **94 passed / 28 skipped**; nihai normal çevrimdışı regresyon **3110 passed / 83 skipped / 0 failed** (tek koşu, izole DB/control). Atlananlar canlı entegrasyon ve önceden koşullu testlerdir; başarı sayılmadı.
- Ayrı gerçek Chrome koşusu: üretim `NetworkRequestGuard` kullanan `test_network_wire_44.py::test_real_chrome_requests_counted_before_wire[allowed]` **1 passed**; önceki Claude 15/15 matrisi bu tur tekrar edilmedi. Eski `test_real_browser_network_boundary.py` opt-in ile tekil 302 denemesinde izinli başlangıç isteği hedefe ulaşmadı (**failed**, 0 hit): dosya yeni canlı authority bağlamına uyarlanmamış; bu test gerçek Browser sınırı için güncel kabul kanıtı değildir. Kalan bakım işi budur. Eski Burp assertion'larının özgül güvenlik niyeti güncel TLS send-authority matrisinde ayrıca sınandı: yanlış policy hash ve bulunmayan clearance için **2 passed**, proxy/hedef hit=0, permit `DENIED/NOT_SENT`; bunlar yerel proxy/fixture testidir, gerçek Kali Burp değil.
- Tauri release `.app` başarıyla derlendi; kabul binary SHA256 `b101c5d9cca2e7879c935600ed2e4f357387cb58e54e945b417f12fa1c570cd0`, kaynak build tabanı `6a5f13b` (bu tur production kodu değişmedi). İki ayrı geçici `NovaAcceptance.app` profili v17 izole DB/control ile paketli sohbet→yerel kaynak/kapsam→onay→gerçek Mac Browser→aynı sohbet rapor akışını gösterdi: kusurlu fixture 4 HTTP 200 gözlem/1 yalnız sentetik hedefe bağlı `CONFIRMED`; düzeltilmiş fixture 2 HTTP 200 + 2 HTTP 403/0 confirmed (`NO_FINDING`). İki rapor da uygulama kapanıp açılınca SQLite'dan geldi, eski onay düğmesi yoktu. Düzeltilmiş profilin ilk denemesi eşzamanlı regresyon sırasında 0 gözlemle `FAILED/RuntimeError` kaldı; otomatik tekrar yapılmadı, yeni görev ayrı onayla başarılı oldu. Kök neden ve paralel yükle Browser kararlılığı açık. Paketli artifact sayısı bağımsız hedef sunucusu sayacı değildir; hedef sayaçları yalnız önceki ayrı Chrome testlerinin kanıtıdır.
- Bu tur canlı Kali IP/Viewer veya gerçek Burp tekrar çalıştırılmadı; paketli kabul Mac Browser'a aittir. Kullanıcı `~/.nova` DB/control/emergency kayıtları, Burp ve pencereleri değiştirilmedi. Gerçek dış programda otomatik `CONFIRMED` yok: güvenilir sahiplik/özel veri oracle'ı, dinamik resmî kural edinimi ve etkilenmiş rol/kimlik kanıtı hâlâ engel. GitGuardian olayı **açık/doğrulanmamış**; resmî kapatma yapılmadı.


## `bec9101` sonrası — bulgu doğrulamasında fixture bağımlılığı ve yanlış sonuçlar

- Eski doğrulama `/protected`, `/public` ve `NOVA_PRIVATE_FIXTURE_...` biçimine bağlıydı. Şimdi özel/açık kaynak yolları kaynak kuralı ve projeye bağlı owned-fixture oracle'ından alınır; yanıt HTML/JSON olabilir. Gerçek program belgesi tek başına gizli veri oracle'ı veya otomatik bulgu yetkisi üretmez. Eski v1 fixture proof kayıtları silinmez, fakat v2 kanıtı olmadan raporda yeniden `CONFIRMED` sayılmaz. Şema değişmedi (v17).
- `CONFIRMED` için ayrı kaynaklı özel kaynak beklentisi ve açık kontrol, doğrudan (redirect olmayan) iki ayrı tamamlanmış anonim GET, hedef tarafı credential içermeyen alıcı makbuzu, kontrol sayfasında bulunmayan owner oracle kaydı, iki bağlı evidence ve geçerli hash zinciri gerekir. Yeniden okunan kaynak/politika ACTIVE kalmalıdır. Etki sınırı yalnız sentetik yerel kayıttır. Farklı yanıt, açık kontrolde aynı kayıt ve redirect `INCONCLUSIVE`; iki doğrudan 403 `NO_FINDING`. STOP/EMERGENCY ve Browser wire guard değiştirilmedi.
- Gerçek Chrome/localhost API: üç Nova fixture sayfa yapısının kusurlu/düzeltilmiş eşleri 3/3 doğru; Nova fixture sınıfı dışında kurulan iki bağımsız sahip olunan yerel uygulamanın rastgele yolları ve HTML/JSON yanıtları 2/2 kusurlu `MACHINE_REPRODUCED`, 2/2 düzeltilmiş `NO_FINDING`; her tam koşuda özel hedef GET=2, açık kontrol=1, kapsam dışı=0, credentialed=0. Açık kontrolde özel kayıt, bağımsız yanıtta değişim ve redirect 3/3 `INCONCLUSIVE`, 0 confirmed; STOP/EMERGENCY ikinci özel GET=0. Bu küçük matris için ölçülen yanlış pozitif=0/5 ve yanlış negatif=0/5; gerçek program genellemesi değildir. Son etkilenen Browser/program paketi 22 passed. v17'ye aykırı kalan `test_evidence_driven_adaptation_27` tablo sayısı testi güncellendi ve dahil edildi; etkilenen birim/mock regresyonu 103 passed, 10 canlı Kali testi seçilmedi. TypeScript kontrolü ve Tauri `.app` build başarılı.
- Son kodla iki ayrı geçici `NovaAcceptance.app` sohbet kabulü: kaynak/plan/onay→gerçek Mac Chrome→aynı sohbette rapor. Kusurlu profilde 4 tamamlanmış deney, 4 HTTP 200 artifact, 1 `CONFIRMED`; düzeltilmişte 2 HTTP 200 + 2 HTTP 403, 0 confirmed; ikisinde kapsam dışı artifact=0. Üçüncü izole denemede ilk Browser deneyi `BrowserExecutionError` yüzünden yanıt üretmedi: `FAILED / INCONCLUSIVE / 0 bulgu`, otomatik tekrar yok. Sonraki iki profil başarılı oldu; tekil hata kök nedeni henüz belirlenmedi. Paketli artifact sayıları hedef sunucu sayacı değildir; doğrudan hedef sayaçları gerçek Chrome API testlerinden gelir. Mock/Burp/Kali bu turun bulgu kanıtı değildir.
- Sınır: Kaynak kuralı ayrıştırıcısı yalnız açık biçimli owned-lab beklentisini tanır; genel bug bounty özel veri niteliği, rol/oturum karşılaştırması ve gerçek kullanıcı etkisi otomatik doğrulanmaz. Genel kullanıcı hedefi için güvenilir owner oracle'ı kurmadan otomatik `CONFIRMED` açılmamalı. Eski IP/Viewer, Kali/Burp, kullanıcı DB/control/emergency ve Burp süreci korunur. Kurulu normal `/Applications/Nova.app` bu turda değiştirilmedi; paket repo Python runtime'ına bağlıdır. GitGuardian olayı açık/doğrulanmamış; OAuth verilmedi. Sonraki engel: BrowserExecutionError'ın güvenli tanısı ve gerçek yerel hedefte kaynak/özel veri beklentisini bağımsız doğrulayan, fixture dışı kanıt sözleşmesi.

- Bağımsız doğrulama (ayrı oturum, kod tabanı otorite): Staged değişiklikler `bec9101` temel alınarak ayrı bir `git worktree` ile karşılaştırıldı. Etkilenen hedefli paket **196 passed / 19 skipped** (skip = `NOVA_TEST_OWNED_BROWSER` opt-in). Kalan paket **2899 passed / 53 failed / 26 skipped**; 53 başarısızlığın tamamı `bec9101` temelinde de birebir aynı test kimlikleriyle başarısız (küme farkı boş: yeni kırılma 0, tesadüfi düzelme 0). Yani bu değişiklik regresyon üretmiyor. `test_evidence_driven_adaptation_27::test_17` temelde başarısızdı, şimdi geçiyor — gerçek düzeltme, susturma değil; v17/32 tablo iddiası canlı şemaya karşı doğrulandı. TypeScript `tsc` ve `cargo check` temiz.
- Önceki notun eksik bıraktığı nokta: v15/eski şema varsayımı **tek** test değil. Aynı ailede hâlâ bayat olan ve bu turda düzeltilmeyen testler: `test_research_loop_24::test_13`, `test_multi_step_cycle_25::test_13`, `test_multi_action_strategy_26::test_17` (chat_*/network_* tablolarını beklemiyor). Ayrıca mimari substring taraması yapan bayat testler: `test_lab_executor_52`, `test_executor_integration_53`, `test_loop_boundary_integration_54`, `test_kali_executor_62`, `test_kali_channel_64`, `test_vmware_kali_channel_65`, `test_guest_actions_66`, `test_guest_identity_619b`, `test_app_service_mvp_2`, `test_artifact_ui_14`, `test_desktop_integration_mvp_8`, `test_natural_language_terminal_task_36::test_step33...`. Bunlar prose/docstring eşleşmesi veya sonraki adımlarda meşrulaşan kod yolları yüzünden kırık; ürün hatası kanıtı değil ama regresyon sinyalini körleştiriyor. Kalan 38 başarısızlık gerçek Chrome/Burp/Kali altyapısı çalışmadığı için düşen canlı entegrasyon testleri.
- Açık risk: 53 kırık test yüzünden "tam yeşil suite" yok; yeni bir regresyonu fark etmek için her seferinde `bec9101` (veya güncel HEAD) ile küme farkı almak gerekiyor. Sonraki mantıklı kilometre taşı: bu bayat şema/mimari taramalarını güncel v17 ve güncel mimari sözleşmesine göre toplu düzeltmek, sonra BrowserExecutionError kök nedeni.

## İlk kanıtlı bulgu döngüsü — sahip olunan yerel Browser fikstürü

- Görsel GUI sürücüsü geliştirmesi bu tur ertelendi. Mevcut IP/Viewer ve Kali/Burp kod yolu değiştirilmedi. Ayrı, sentetik `auth_boundary` kusurlu/düzeltilmiş Mac loopback hedefi ve kaynak belgesi eklendi; dış program trafiği yok. Kaynak satır 3 `/protected` özel kayıt/anonim 403 beklentisini, satır 5/7 kapsamı ve satır 9 salt okunur `observe.response` iznini gösterir. Kaynak hash'i/onayı projeye bağlıdır.
- Paketli NovaAcceptance sohbetinde iki ayrı izole profil: kullanıcıya gösterilen plan → onay → kontrollü Chrome/CDP → `/` 1, `/public` 1, `/protected` 2 gerçek GET/gözlem. Favicon alt isteği her profilde 4 kez gönderim kapısında reddedildi; `/excluded` 0. Kusurlu varyantta anonim iki ayrı 200 yanıtı sentetik özel işareti içerdi, açık kontrol içermedi; 4 deney/4 clearance, `UNAUTHORIZED_DATA_EXPOSURE` bulgusu `CONFIRMED`, kaynak ve kanıt ID'leri/yeniden üretim/etki sınırı aynı sohbet raporunda. Düzeltilmiş varyantta iki 403, 0 bulgu. Fikstür sayaçları hedefe ulaşan `/protected` isteklerini 2/2 gösterir; paketli DB ağ kararları 4 izin/4 favicon ret ve dört response artifact gösterir. Bu gerçek yerel Browser, Burp/Kali testi değil.
- Bağımsız ikinci istek yeni hypothesis/experiment/tool binding/ExecutionBoundary/ExperimentRunner Gates 0–6 ve Browser wire guard yolundan geçer. `FindingGate.independent_reproduction` insan bayrağına dokunulmaz; yalnız bu owned fixture için iki ayrı tamamlanmış deney, aynı sentetik özel kayıt, açık kontrol, kaynaklı özel sınır kuralı, geçerli evidence/final URL ve tutarlı politika yeniden doğrulanırsa ayrı makine kanıtı `CONFIRMED` açar. Sahte proof `set_gate` ile yazılamaz; tahrif edilmiş artifact doğrulamada düşer. Gerçek programlara bu otomatik statü uygulanmaz.
- STOP ilk üç gözlemden sonra verildiğinde ikinci `/protected` hedefe 0; global EMERGENCY izole kontrol dizinine konduğunda ikinci hedefe 0, `network.send_decision=emergency` ret. Önce gönderilen ilk istek geri alınmış sayılmaz. Eksik tekrar artık `COMPLETED` değil `FAILED` raporlanır. Test: yeni gerçek Browser 4 passed; mevcut program akışıyla 9 passed; etkilenen FindingGate/Browser/görev regresyonu 158 passed, 1 eski sabit v15 tablo sayısı testi güncel v17 şemasına aykırı olduğu için deselected; son parser/finding regresyonu ayrıca 113 passed. TypeScript check ve Tauri release `.app` build başarılı. Son kaynak satırı değişikliğinden sonra iki izole paketli sohbet varyantı kaynaklı raporla tekrar çalıştı; dar final URL/deney tamamlama proof sıkılaştırması daha sonra gerçek Browser testinde geçti. Kullanıcı DB/control/emergency, Burp ve kullanıcı süreçleri korunur.
- Kurulu `/Applications/Nova.app` yeni build ile güncellendi, önceki sürüm `/Applications/Nova.app.previous-20260930-142251` olarak korundu. Kurulu ve imzalanmış build binary SHA256 eşleşir; strict codesign doğrulandı. Production kullanıcı profili kabul için açılmadı.
- Açık sınır: Bu sınıf yalnız sentetik özel işaretli owned fixture üzerinde doğrulandı. Gerçek programın özel veri sınıflaması, roller, kimlik doğrulama, etki, hız/metot kuralları ve bağımsız tekrar güvenle çıkarılamıyor; dış hedeflere aktif test yetkisi yok. Derlenen paket repo Python runtime'ına bağlı. GitGuardian olayı hâlâ açık/doğrulanmamış.

## Canlı masaüstü eylemleri — bu tur

- Kullanıcı gereksinimi bütün araçlara uzanıyor: gerçekten açılan/kapatılan pencere, odak, fare, tıklama, klavye ve değişiklikler canlı görülebilmeli. Arka plan API/ağ eylemine sahte GUI hareketi eklenmeyecek. Mevcut Browser/CDP ve Kali/Burp HTTP yolları henüz insan gibi GUI sürücüsü değildir; Wireshark için çalışan capability yoktur. Bunlar görsel eylem kabulü olarak raporlanmamalı.
- Viewer'ın ilk gerçek kare şartı Kali IP ve Kali/Burp kampanyası için ortak Tauri hazırlık yoluna bağlandı. Viewer kapanması/PAUSE ve kısa bağlantı kaybı yeni terminal dispatch veya ağ gönderimi öncesi durdurur. İlk paketli denemelerde terminalin durmasının nedeni Viewer `POST` heartbeat'inin sunucuda yanlışlıkla `GET` altında işlenmesiydi; route düzeltildi. İzole paketli Nova'da gerçek Viewer→qterminal→IP çıktısı→aynı sohbet sonucu görüldü.
- IP terminali artık görev başlıklı **kendi qterminal** penceresini ve `/proc` PID/komut satırı kimliğini doğrular; Burp'un yalnız görünür penceresini küçültür, sürecini/listener'ını kapatmaz; gerçek X11 fare hareketi/tıklaması ve klavye tuşlarıyla yalnız sabit `/bin/ip -brief address` metnini yazıp Enter'a basar. Okunan metin sabit sözleşmeyle eşleşmezse komut yürütülmez. Eski Burp PID sabiti sonlandırma kontrolünden çıkarıldı; diğer terminaller görev kimliğiyle eşleşmiyorsa sinyallenmez. İzole paketli Viewer'da bu terminal başlığı, yazılan komut, çıktı ve Burp penceresinin küçüldüğü görsel olarak doğrulandı. Bu kanıt yalnız IP terminaline aittir.
- Görev/oturum kimlikleri guest shell launcher kurulmadan doğrulanır ve launcher argümanları shell için kaçırılır; uygunsuz kimlikler VM çağrısından önce reddedilir (2 hedefli test geçti).
- Görev aşamaları gerçek Tauri/audit olaylarıyla aynı sohbet altında gösterilir; Burp backend gönderimi tıklama diye gösterilmez. Guest GUI eylemlerinin ayrı kimlikli, canlı receipt akışı ve Browser/Burp/diğer uygulamalar için doğrulanmış masaüstü sürücüleri açık engeldir. Ekran kareleri arasında gerçekleşen her hızlı tıklamanın görüntüde yakalandığı iddia edilmez. GitGuardian olayı hâlâ açık/doğrulanmamış; yeni OAuth verilmedi. Kullanıcı DB/control/emergency ve Burp süreci korunur.
- İzole paketli Kali/Burp kabulünde ilk uzun guest işi Viewer'ın örtüşen kare istekleriyle takıldı ve `viewer_unavailable` yüzünden hedefe **0** istek ulaştı (güvenli ret). Kare istekleri tekilleştirildi; bayat kare için görünür uyarı ve fail-closed heartbeat eklendi. İkinci denemede gerçek istek hedefe **1** kez ulaştı fakat owned fikstür kaynak belgesi son revision kontrolünden önce kapatıldığı için rapor dürüstçe başarısız oldu. Fikstür yaşam döngüsü rapor sonrası kapanacak biçimde düzeltildi. Üçüncü paketli deneme: gerçek Kali→Burp→owned loopback hedef **1** istek, `RESPONSE_RECEIVED`, rapor `COMPLETED`, 1 gözlem/0 doğrulanmış bulgu; owned fikstür job `TERMINATED`. İki başarısız denemenin raporları da izole SQLite geçmişinde korunuyor.
- Sonra eklenen `test_owned_burp_source_remains_available_through_final_report` sıralamayı izole DB'de denetler. Hedefli terminal/Viewer 47 passed/1 skipped; daha geniş etkilenen regresyon ayrı TMPDIR ile 150 passed/13 live-opt-in skipped; son değişiklikler sonrası hedefli 60 passed/2 skipped ve sıralama testi 1 passed. İlk geniş koşu ortak TMPDIR'deki önceden kalmış `nova_cap_*.png` yüzünden fixture temizliği testinde durdu; dosya silinmedi. TypeScript ve Rust check başarılı; son release `.app` derlemesi başarılı. Kurulu `/Applications/Nova.app` son binary hash'iyle eşleşiyor, ad hoc `codesign --verify --deep --strict` başarılı; eski paket `/Applications/Nova.app.previous-20260930-110455` korunuyor. Son izole paket açılışında başarılı Burp raporu SQLite geçmişinden geri geldi ve Settings yalnız terminal GUI sürücüsünü destekli gösterdi. Dağıtım hâlâ repo Python runtime'ına bağlı, taşınabilir değildir.

## Güncel tur — `a6fc9dd` sonrası bağlantılı kural belgeleri

- Programın kök sayfası ve aynı origin üzerindeki doğrudan **scope/rules** bağlantıları (en çok 4 belge) bounded, salt okunur edinilir. İstek/redirect başına mevcut SSRF denetimi sürer; başka origin, erişilemeyen belge, çelişki, desteklenmeyen metod/zaman/koşul ve eksik izin sohbette açıklama ister, hedef yürütmesi başlamaz. Bağlantı resmî yetkinin bağımsız kanıtı değildir: operatör proje/yerel hedef sahipliğini ayrıca onaylar. Dinamik veya farklı origin platform kapsamı otomatik yorumlanmaz.
- URL/final URL, edinme zamanı, içerik hash'i ve satır alıntısı öneride/raporda görünür. Belge kümesinin revision hash'i aday politika/tekil policy version'a bağlanır. Onaydan önce tüm küme yeniden okunur. Browser wire guard ve gerçek Kali guest Burp tek kullanımlık izin tüketiminden **önce** host kaynakları tekrar okur; değişim/erişilememe politikayı kalıcı `STALE`, izni `DENIED/NOT_SENT` yapar. Rapor kapanışında tekrar kontrol edilir; stale gözlem başarı sayılmaz. Fetch ile ilk byte arasındaki yarış hâlâ vardır; gönderilmiş istek geri alınmaz veya otomatik tekrarlanmaz. Yeni migration yok; v17 korunur.
- İzole localhost/API testleri: bağlantılı iki belge+aynı origin redirect, çelişki, onay öncesi daralma, belge yokluğu, farklı origin redirect, yasak metod, desteklenmeyen hız/koşul: yasak hedef istekleri 0. Gerçek Kali→mevcut Burp→owned Kali loopback fixture: izinli=1, araştırma sırasında kaynak daralması=0 (`STALE`, permit `DENIED/NOT_SENT`), kapsam dışı URL=0; 3 passed. Son deny kaydı değişikliği sonrası daralma ayrıca 1 passed. Burp süreç/ayarları yönetilmedi. Guest authority 33 passed; kural/parser 56 passed; izole Browser/program 21 passed/6 live opt-in skipped; etkilenen wire/IP ilk koşu 77 passed/1 skipped ardından bulunan çelişki birleştirme kusuru düzeltildi ve ilgili 10 test geçti. TypeScript kontrolü ve release app build başarılı.
- **Paketli izole NovaAcceptance.app** gerçek sohbet/proje→3 kaynak kartı→onay→gerçek Kali/Burp HTTP 200→aynı mesajda 1 gözlem/0 doğrulanmış bulgu ve kaynaklı rapor; bağımsız owned receiver sayacı=1. Kapanıp yeniden açıldığında rapor geri geldi, eski onay düğmesi yok. İzole SQLite'da task `COMPLETED`, bir permit `CONSUMED/RESPONSE_RECEIVED`, job `COMPLETED`; kabul fixture'ı ve uygulama kapatıldı. Bu, dış program kabulü veya Viewer'da terminal görsel testi değildir. Kabul DB/control geçici `nova-acceptance-*`; kullanıcı DB/control/emergency/backup değişmedi.
- `/Applications/Nova.app` normal paket güncellendi, strict imza ve build/kurulu binary SHA256 eşleşti. Önceki paket `/Applications/Nova.app.previous-20260929-221808` korunuyor. Kaynak kodu hâlâ repo Python runtime'ına bağlı; portable dağıtım tamam değil. Sonraki engel: resmî platformun farklı origin/dinamik kurallarını bağımsız doğrulayan adaptör ve metot/hız sözleşmesi; dış hedef aktif trafik bu turda yok. GitGuardian olayı **açık/doğrulanmamış**, yeni OAuth verilmedi.

## Güncel tur — `bce21e0` sonrası, normal yerel Kali/Burp sohbet kampanyası

İlk entegrasyon commit: `c87eea0`; son denetimde her normal öneri için onay öncesinde ayrı politika sürümü mint edildi. Aynı kaynaklı sonraki kampanya eski policy/job namespace veya revoked sürümün üzerine yazamaz. Depo https://github.com/MetehanGuven/nova — PRIVATE origin/main; normal push.

- Üretim yolunda marker/`KaliBurpLab`/fixture/receiver sayacı gerekmez. Açık Kali ortamı + kaynakta tek HTTP `127.0.0.1:port` (>=1024, 8080 hariç) + proje + kaynak/sahiplik onayı gerekir. Query/fragment/userinfo, HTTPS, host alias, private LAN/dış hedef desteklenmez. Açık Kali Browser veya Mac Burp isteği yakın başka araca düşmez; kayıtlı Mac fixture Kali'de yürütülmez.
- Kaynak belgesi host'ta, hedef Kali loopback'inde okunur; yerel kaynak için yalnız seçilen URL/peer ve aynı URL redirect sınırı uygulanır. Kaynak onay sırasında hash ile tekrar edinilir; politika yalnız ilgili projeye bağlanır. Onay kartı kaynağın/yerel hedefin kullanıcıya ait olduğunu açıkça atteste eder. Nova kullanıcı hedefini başlatmaz/kapatmaz.
- Politikada kalıcı nonsecret `/tmp/nova-campaign-UUID` job namespace; worker ve STOP/EMERGENCY reconstruction aynı scoped supervisor'ı kullanır. Gates 0–6, guest kimliği, signed tek kullanımlık güncel host kararı, kalıcı tüketim/bütçe/audit korunur. Cold artifact deployment envelope yaratılmadan önce biter: ilk canlı denemede envelope süresi dolmuştu; TTL uzatma/yenileme/retry eklenmedi. Kurulum sırasında STOP sonrası Gates yeni gönderimi reddeder.
- **Gerçek Kali→mevcut Burp→uygulamadan bağımsız owned receiver**, marker olmayan disposable production API testi: izinli GET=1, aynı chat önerisinin replay'i toplam=1; scope=0 (`network.guest_send_denied/control=scope`); STOP=0 (`operational_state`). İlk test harness timeout sınırını aştığı için hedef başlamadan reddedildi; 600s sınırına düzeltildi. Son koşu 3 passed/10 deselected; denial/STOP kontrollü enjeksiyon, guest/Burp/target gerçek. Önceki per-job replay/iki bacak testleri v45 kaydında; bu turun replay'i chat proposal replay'dir.
- **Paketli normal chat yolu:** Settings kabul action'ı veya `/api/lab/local` çağrılmadı. UI'da proje→kaynaklı sohbet→kapsam/onay→Tauri→API→gerçek Kali/Burp HTTP 200→aynı mesajda 1 gözlem/0 bulgu/SATISFIED. Bağımsız owned receiver GET /=1. Onay öncesi app DB'de experiment/job/permit=0; sonra job COMPLETED, tek CONSUMED/RESPONSE_RECEIVED permit ve clearance, audit geçerli. Fixture ayrı test harness DB'sinde TERMINATED; app onu yönetmedi. Normal rapor yalnız signed HTTP response kanıtı verir, olmayan receiver sayacı uydurmaz. Görseller ve ledger/receiver JSON Git dışında `nova-acceptance-3ltjww7a` içinde.
- Testler: target limit 9 passed; marker olmayan source/profile 1 passed (son ortam ayrımı dahil), farklı öneri sürümleri/aynı kaynak hash’i ayrıca 1 passed; son sürüm binding değişikliğinden sonra gerçek Kali/Burp izinli+chat replay ayrıca 1 passed (receiver toplam=1); explicit tool/namespace 2 passed (namespace credential boundary mock). IP/task contracts/owned Chrome source flow 79 passed/1 canlı IP skipped. Authority+controlled executor+eski Burp paketi 70 passed ardından legacy helper authority eksikliği assertion'ında durdu; mock helper'a explicit stub ve authority yokken 0 request testi eklendi. İlk mock URI test 1 passed; kalan helper/capability 5 passed. Bunlar Burp Suite kanıtı değildir. TypeScript/release build başarılı; Python compile/diff check temiz. Canlı IP/Viewer tekrarı yok.
- Normal `/Applications/Nova.app` kapalıyken güncellendi; önceki bundle `/Applications/Nova.app.previous-20260929-190549`. Built/installed binary SHA256 eşleşir, ad-hoc imza strict doğrulandı, acceptance marker yok. Yeni build'deki FinderInfo imza engeli yalnız build ürününde temizlendi. Production kullanıcı profili kabul için açılmadı; testler yalnız geçici DB/control kullandı. Kullanıcı DB/control/emergency/backup ve Burp süreç/ayarları değiştirilmedi. Yeni migration yok, SQLite v17 korunur.
- Sınırlar: yalnız tek read-only HTTP gözlemi; dış hedef/HTTPS CONNECT/scan/redirect/retry yok; sahiplik teknik attestasyonla ispatlanmaz, operatör beyanıdır. GO→ilk byte→Burp forwarding yarışı sürer; UNKNOWN otomatik tekrarlanmaz. Global listener hazır olması job yetkisi sayılmaz. Genel LLM planner ve taşınabilir Python runtime tamamlanmadı. GitGuardian **açık/doğrulanmamış**, OAuth verilmedi. Sonraki adım bu sınırlı normal akışı kullanıcıya ait gerçek yerel program belgesi/hedefle kullanmak; yeni hedef türünü açmadan önce kapsam/kanıt sözleşmesini geliştirmek.

### Önceki izole Burp kabulü (tarihsel durum)

## Güncel tur — `bfdfa33` sonrası, gerçek Burp ve paketli sohbet kabulü

- Salt okunur Kali kontrolü (2026-09-29 11:24 UTC): 127.0.0.1:8080 TCP başarılı; Java/Burp Suite PID 2640983, start_ticks 30347787, gerçek listener sahibi. stdout/stderr kullanıcı terminaline bağlı; erişilebilir düzenli Burp logu/journal hata kaydı bulunmadı. Önceki bağlantı reddinin tarihsel nedeni kanıtlanamadı. Burp yeniden başlatılmadı/yapılandırılmadı. 12:15 UTC son kontrolde aynı boot/PID/start ve hazır listener korundu; journal bind/crash kategorileri 0, bulunan düzenli dosya yalnız bu turun kendi diagnostic kaydıydı.
- Canlı kabul iki somut hata buldu: guest activation görünür dosyaya aktarılırken erken okuma riski ve VMware TLS kurulumu için 2s timeout. Activation artık private geçici dosya→chmod→rename ile yayımlanır; TLS kurulumu bounded 5s, consume/read 2s; 500ms gönderim tazeliği ve Gates aynen korunur. Güvenli aşama/hata türü kaydı eklendi; secret/payload yazılmaz.
- **Gerçek Kali→mevcut Burp→owned Kali loopback fixture:** sekiz senaryo 8 passed/1 deselected. Tek GET=1; replay toplam=1; yasak scope/metot=0; tüketilmiş karar yanıtı kaybı=0/no retry; iki bacak STOP=1/0; redirect kök=1; kayıp guest sonucu=1/UNKNOWN/no retry. Redirect ayrı ikinci gerçek Kali receiver ile yeniden ölçüldü: kök=1/dış=0 (1 passed). Ret/STOP/sonuç kaybı kontrollü enjeksiyon; trafik/proxy/guest kimliği gerçek. Yerel proxy sayıları Burp kanıtı sayılmadı.
- Yeni `KaliBurpLab` yalnız marker doğrulanmış geçici acceptance DB/control içinde açılır; host program dokümanı, Kali hedefi ve Burp proxy ayrıdır. Server-bound kaynak/araç→proje/onay→ExperimentRunner/Gates→canlı guest yetkisi→rapor/aynı sohbet. API testi 2 passed (biri profile guard; biri gerçek Kali/Burp receiver=1). Genel kullanıcı profiline Burp kampanyası açılmadı; global provider genel üretim routing'ini halen unavailable/not verified gösterir.
- **Paketli son NovaAcceptance:** gerçek UI kaynak/onay kartı→asenkron Tauri→üretim HTTP→Kali/Burp→HTTP 200, receiver=1, gözlem=1, doğrulanmış bulgu=0, SATISFIED; aynı proje/mesaj. İzole DB: worker COMPLETED, fixture TERMINATED, tek CONSUMED/RESPONSE_RECEIVED permit, tek tüketilmiş clearance, geçerli audit zinciri. App/backend tamamen kapat/aç: aynı rapor geri geldi, actionable eski onay/yeni permit yok. Görseller Git dışında `nova-acceptance-aub71g2v/burp-final-report.png` ve `burp-restored-chat.png`.
- İlk kabul kopyasında 3s desktop shutdown grace fixture iptalini yarıda bıraktı; owned boot/PID/start doğrulanarak yalnız o fixture TERMINATED yapıldı. Artık fixture tamamlandı yayımlanmadan kapatılır, stop idempotent; son kopyada terminal kayıtlar doğrulandı. Kullanıcı süreçlerine/Burp'a/supervisor'a sinyal gönderilmedi.
- Hedefli yerel TLS authority 9 passed; activation valid/partial/wrong identity/signature 4 passed (Mac kimliği enjekte, gerçek socket); Browser/source flow 7 passed; capability probe 1 passed; IP task 42 passed/1 live skipped; Rust 6 passed; TypeScript ve final release app build başarılı. Paketler örtüşür, toplam diye toplanmaz. Canlı IP/Viewer gerekçesiz tekrar edilmedi; zinciri değiştirilmedi.
- Yeni migration yok (v17 korunuyor); kullanıcı DB/control/emergency/backup dokunulmadı. `/Applications/Nova.app` değiştirilmedi; bundle repo Python runtime'ına bağlı. GitGuardian **açık/doğrulanmamış**, OAuth verilmedi. Kalan sınır: kabul modu dışındaki genel production routing, HTTPS CONNECT/scan/redirect/retry desteklenmiyor; GO→ilk byte→Burp forwarding yarışı sürüyor, atomiklik iddiası yok. Yeni dış hedef trafiği yok.

### Önceki canlı yetki kaydı (tarihsel durum)

## Güncel tur — `06b3569` sonrası, canlı guest gönderim yetkisi

- `docs/GUEST_SEND_AUTHORITY.md`: uygulanan protokol, tasarım eşdeğerleri, güven sınırı ve sayaç tablosu. Scoped VMware transport artık her HTTP yazısından hemen önce pinned TLS/job HMAC üzerinden host kararı ister. Worker boot/PID/start doğrulanır; STARTING job launch öncesi kalıcıdır. Güncel Gates/policy/approval/scope/method/STOP/emergency, bütçe+tek kullanım+audit aynı transaction; epoch/replay/restart reddi, signed sonuç, UNKNOWN/no retry ve iptal hatasının dürüst kaydı var. Envelope hash yetki değil. Mevcut envelope korunur; circular group hash yerine ledger/sidecar bağları kullanılır. Scan/HTTPS CONNECT/redirect/retry kapalı.
- Yerel gerçek TLS+proxy+hedef testleri: izinli/replay/concurrent replay 1; yasak scope/metot/approval/policy/state/emergency/bütçe/kimlik/doğrulama/kanal hataları 0; redirect kök 1/dış 0; iki bacak arası STOP ilk 1/ikinci 0; UNKNOWN 1/no retry. Mac worker kimliği bu testlerde enjekte edilir; gerçek Burp değildir. **STOP GO sonrası gelirse 1 hit** testi kalan yarışı gösterir; consume audit STOP'tan önce. Atomiklik veya önceden gönderimi geri alma iddiası yok.
- **Gerçek Kali:** izole supervisor/foreground loopback fixture testi 1 passed; gerçek Linux worker kimliği, hedef hit=0, owned cancellation/TERMINATED doğrulandı. **Mevcut Kali 127.0.0.1:8080 TCP listener bağlantıyı reddediyor.** Burp sürecine müdahale edilmedi; operatörün mevcut listener'ı hazır etmesi bekleniyor. Sekiz gerçek Kali→Burp sayaç senaryosu opt-in dosyada hazır ama bu yol ölçülmedi. HMAC/TLS remote send kabulü bu engel nedeniyle açık; yerel sayıları gerçek Burp sayısı sayma.
- SQLite v17: iki ek ledger/epoch tablosu; toplam 32 (31 uygulama). İlk pre-v17 backup korunur; additive transaction, tekrar migration, hata rollback ve offline v16 geri dönüş izole test edildi. `docs/SQLITE_V17.md`. Kullanıcı DB/control/emergency/backup değiştirilmedi.
- Testler (örtüşür, toplam diye toplanmaz): authority+supervisor son koşu 54 passed/10 deselected; authority+audit+budget son değişiklikler 51 passed; Browser/IP task 150 passed/1 live IP skipped; diğer etkilenen Burp/Kali/adapter/program/coordinated regresyon 157 passed/8 deselected. Daha önce wire/gerçek Chrome ve local HTTP flow 163 test geçti; eski tablo sayısı assertion'ı düzeltildi. Yeni süreçler arası 60 audit append zinciri geçerli. Hata/politika enjeksiyonları kontrollü; canlı Kali fixture ayrı yukarıda.
- Release Nova.app build başarılı. Yeni kalıcı marker ile yalnız izole NovaAcceptance açıldı: backend Connected, DB v17, remote jobs=0/permits=0. Settings'te gerçek Burp listener/data-plane **Not Verified / Unavailable** görsel doğrulandı. Kanıt geçici `nova-acceptance-npno1bg1/packaged-burp-unverified.png` içinde, Git dışında. Normal kapanışta app/backend süreçleri yok. `/Applications/Nova.app` değiştirilmedi; paket hâlâ repo Python runtime'ına bağlı. Paketli sohbet Burp'a yönlendirilmedi; kampanya Browser yolunda.
- IP/önce Viewer zincirine dokunulmadı, sebepsiz canlı IP tekrarı yok. Yeni geniş dış araştırma yok. GitGuardian olayı **açık/doğrulanmamış**, OAuth verilmedi. Sonraki en küçük adım: mevcut Burp listener hazır olduğunda opt-in sekiz Kali fixture receipt senaryosunu çalıştırmak; sonra paketli Burp routing/kabulünü doğrulamak. O zamana kadar Burp Ready değil.

### Önceki aşama 1 kaydı (tarihsel durum)

## Güncel tur — `7457d99` sonrası, yalnız aşama 1

- Gates 0–6 korunuyor. Yeni `NetworkRequestGuard`, Browser CDP Fetch ve yerel Burp proxy/guest-client socket gönderiminden önce ayrı bağlantıdan RUNNING, tam emergency dosya adları, tüketilmiş gate clearance, approval, güncel session/proje politika bağları/hash/lifecycle/izin, gerçek HTTP metodu, URL kapsamı ve kalıcı PROGRAM/SESSION/wire CALL bütçelerini kontrol eder. Bütçe I/O sonrası state/policy/project/approval tekrar okunur. Mevcut web sözleşmeleri yalnız GET/HEAD; bilinmeyen metot reddedilir. Query/fragment/userinfo audit'e yazılmaz. Gönderim izni teslim kanıtı değildir; başarısız send girişimlerinin bütçesi iade edilmez.
- CDP ana belge/redirect/alt istek aynı denetime girer. Interception/worker setup hatası owned Chrome'u durdurur. Burp approval/session doğrulama exception'ı yutulmaz; ilk bacak gönderildiyse ikinci engellendiğinde ilk cevap ve `comparison_aborted` korunur. Proxy NO_PROXY bypass yapmaz, redirect takip etmez, outbound header allowlist kullanır.
- **Sınır:** uzak Kali guest'te canlı host yetki kanalı yok. VMware/supervisor Burp gönderimi, opaque scan REST ve HTTPS CONNECT açık hata ile kapatıldı; hazır listener yürütme yetkisi sayılmaz. Gerçek Kali Burp Suite veri yolu paketli sohbetten çalıştırılmadı; chat kampanyası halen yalnız yerel Browser'a bağlı. Guest artefact deploy edilmedi. STOP daha önce gönderilmiş paketleri geri alamaz; son kontrol ile CDP/socket devri arasında OS zamanlama aralığı vardır, atomik cross-process cancellation iddiası yok.
- İzole gerçek sayaç kanıtı: Chrome izinli kök=1/gecikmeli GET=1; kapsam dışı redirect kök=1/dış=0; POST kök=1/POST=0; STOP/session-global emergency/revoked/stale/project/budget kök=1/gecikmeli=0; doğrulama hatası kök=0. Yerel gerçek forwarding proxy ve yerelde çalışan guest client: izinli/redirect proxy=1/hedef=1/dış=0; STOP/emergency/revoked/project/budget/doğrulama hatası proxy=0/hedef=0. Bütçe sırasında proje değişimi de 0/0. İki bacakta STOP ilk=1/ikinci=0. Bunlar Burp Suite değil, gerçek localhost socket testleridir.
- Test: yeni wire dosyası başlangıç tam koşu 30 passed; son ekler/değişiklikler hedefli 1, 21 ve 5 passed (örtüşür; toplam diye toplanmaz). Birlikte 38 farklı senaryo test edildi. Etkilenen executor/task/local-flow regresyonu 179 passed/1 canlı Kali skipped; Burp envelope/onay/bütçe alt kümesi 17 passed. Son üretim HTTP→gerçek Chrome→SQLite rapor/history testi ayrıca 1 passed. CDP setup/capability hataları mock; diğer hit-count testleri gerçek Chrome/socket, hata/politika değişimi kontrollü enjeksiyon.
- Paketli izole NovaAcceptance: gerçek chat onayı→Browser→200/200/403, 3 gözlem/0 bulgu; audit 6 send kararı (3 izin/3 ret), 3 tüketilmiş clearance. Kapanış/açılışta rapor geri geldi. İlk açılışta geçici backend timeout, normal yeniden açılış başarılı; nedeni kesinleşmedi. Son TypeScript/Tauri app build başarılı; yeni izole pakette Burp `Unavailable/live authority channel unavailable` açıklaması görsel doğrulandı. Görseller iki geçici `nova-acceptance-*` profilde, Git dışında. Backend/process kapanışı doğrulandı. `/Applications/Nova.app` bu tur değiştirilmedi; built app repo Python runtime'ına bağlı.
- Yeni migration yok; kullanıcı DB/control/emergency/backup ve Burp/kullanıcı süreçleri değiştirilmedi. IP→önce Viewer→terminal zinciri koduna dokunulmadı; sebepsiz canlı IP tekrarı yapılmadı. GitGuardian olayı **açık/doğrulanmamış**, OAuth verilmedi. Sonraki somut engel: gerçek Kali Burp için guest socket anında canlı yetki protokolü ve paketli yol kabulü; aşama 2/3 uygulanmadı.

### Önceki ürün kabulü (aşağıdaki kayıt korunmuştur)

Depo: https://github.com/MetehanGuven/nova — PRIVATE origin/main; normal push, geçmiş yeniden yazılmadı. `9136e70` üzerine bu tur uygulandı. `20a4e5a`: kabul izolasyonu/checkpoint yarış düzeltmesi. Runtime veri, bundle ve görseller Git dışında.

## Doğrulanan ürün

- Tek ana sohbet; solda proje/konuşmalar; sabit composer, okunabilir onay/kaynak/rapor, katlanmış teknik ayrıntılar. Karanlık tema, boş/disabled/busy/error/odak durumları düzeltildi. Gerçek paketli NovaAcceptance.app üzerinde görsel inceleme ve Enter/Shift+Enter kabulü yapıldı; ayrıca screen reader kabulü yapılmadı.
- IP: onay → native Tauri prepare-only production API (henüz experiment/job/executor yok) → authenticated Viewer → gerçek görüntü decode/paint/görünürlük → terminal API → aynı session/proje/mesaja değerlendirilen IP kanıtı. Viewer hazır değilse komut başlamaz; sahte yazma animasyonu yok. TTL/replay/global emergency/scope/onay/clearance/job/ExperimentRunner/Gates korunur.
- Paketli gerçek Kali testi: `s-kali-062def9f09`, `/bin/ip -brief address`, canlı görüntü/0 job ve sonra yeni görev banner'lı qterminal/çıktı görüldü. Native ready/request epoch-ms `1790587621676`: aynı milisaniyede sıralı çağrılar. Kabul profilinde 24 görüntü ve `visual/ip-sequence.json`; timestamp screenshot isteğinin başlangıcıdır. `ip-sequence-1790587621629.png` canlı/0 job, `ip-sequence-1790587634307.png` yeni task/çıktı. Önceki API başarısı görsel kabul sayılmadı; yeni yürütme sıra değişikliği içindi.
- Viewer Close Console kusuru düzeltildi: event içinde senkron destroy/unlisten kaldırıldı; native/JS çift kapatma ayrıldı. Son pakette kapanıştan sonra başka projeye geçiş başarılı.
- Kaynak edinme salt okunur/bounded/SSRF kontrollü; URL/zaman/hash/alıntı/satır provenance. URL veya sayfa içeriği yetki değildir. Eksik/çelişkili kapsam/izin soru ve yürütme engeli verir. Gerçek Mozilla web bug bounty sayfası 200 edinildi; ayrı kapsam kaynağı gerektiğinden CLARIFICATION_REQUIRED. Dinamik program kapsamlarının eksiksiz çıkarıldığı iddiası yok.
- Paketli owned fixture: ayrı Mac program/hedef → proje onayı/politika → controlled Chrome/CDP/Gates → 3 gerçek HTTP gözlemi (200/200/403), 0 doğrulanmış bulgu, kanıtlı yerel rapor. Gözlem/bulgu/kayıtlı hipotez ayrı. Burp 8080/Kali loopback hedef değil. Kaynak-only okuma ve aynı projenin SQLite raporunu okuma da paketli doğrulandı; yeni kampanya üretmez. Görsel: `visual/final-chat-report.png`.

## Amaç, persistence ve güvenli kabul

`docs/TASK_CONTRACTS.md`: amaç/hedef/ortam/capability/kapsam/beklenen kanıt sunucuda bağlı. Yakın komut fallback yok; exit 0 tek başına başarı değil. Uzak hedef IP isteği Kali ortamından ayrı tutulur; hedef/kapsam/capability ve ham IP adresi/arayüz/aile kanıtı değerlendirilir; kesilmiş worker tamamlandı sayılmaz. Belirsiz ağ cihazları/ortam/kapsam soru; açık Kali keşfi, Mac IP, arbitrary shell/public IP/aktif web testi desteklenmiyor. Birleşik amaçlar netleştirilir. Ortam-only cevap aynı konuşmanın eksik alanını doldurur; fresh proposal/onay gerekir. “Evet” yetki değildir. Genel LLM planner bağlı değil; konservatif deterministic fallback, model indirilmedi. Son packaged uzak hedef IP isteği UNSUPPORTED/no execution; yeniden açılışta aynı mesaj geri geldi. Durum satırı yalnız en son isteği anlatır, eski başarılı task sonucunu yeni reddedilmiş isteğe taşımaz. Uzun amaç/hedef kartı metin sarımı gerçek pakette düzeltildi (`visual/final-remote-target.png`).

Authoritative SQLite v16 korunuyor, localStorage tam geçmiş kaynağı değil. Yeni migration yok. İzole v15→v16 üç tekrar açılışında eski kayıt/ilk backup korundu; offline geri dönüş `docs/SQLITE_V16.md`. Tam app/backend kapanışından sonra izole 2 proje/5 konuşma/27 mesaj/3 task satırları birebir aynı; eski öneri yürütülemez. History initialization tek Promise.

Önceki default DB v16/üç boş sohbet nedeni: GUI aracının kapalı production app'i environment olmadan açması. Artık ayrı bundle ID + kalıcı marker/sentinel + sabit geçici DB/control; invalid/missing marker veya symlink fail-closed (`tools/prepare_acceptance.py`). Backend DB/control eşleşmeleri true; kullanıcı/kabul session kesişimi 0. Kullanıcı backup/control değişmedi; backup'taki 23 tablo satırı korunuyor, ilave önceki kayıtlar silinmedi. Immutable ana dosya/WAL farkından tüm kullanıcı DB byte-identik denmez. Ayrıntı: `docs/ACCEPTANCE_ISOLATION.md`.

Son doğrulanan bundle `/Applications/Nova.app` olarak kuruldu; önceki paketler korundu; son backup `/Applications/Nova.app.previous-20260928-135114`. Kurulan ve build edilen binary hash eşleşmesi doğrulandı; production kullanıcı profili kabul için açılmadı.

## Testler / kalan sınırlar

Regresyon 300 passed/2 live-opt-in skipped; ek checkpoint/controlled executor/Viewer paketi 139 passed. Son plan/UI/Viewer alt kümesi 212 passed/1 skipped; context dahil task contracts 25 passed; son IP/program alt kümesi 48 passed/2 skipped. Devam turunda uzak hedef ayrımı: task contracts/IP 72 passed/1 skipped; hedef/kapsam sonuç ölçütü ve UI 128 passed. Paketler örtüşür, sayılar toplanmaz. Node/controller 8 passed (mock bridge), Rust 6 passed; TypeScript/release Nova.app build başarılı. Gerçek packaged Kali/Chrome kabulü mock değil. Checkpoint eşzamanlı 60 kaydı atomik INSERT SELECT ile doğrulandı.

GitGuardian: `4bbece9` fixture düzeltmesi gönderilmişti; gerçek olay dosya/satırı OAuth olmadan eşleşmedi. Olay KAPATILMIŞ DEĞİL; yeni OAuth verilmedi. Genel model planner, dinamik resmî kapsam edinimi, Burp data plane/dış kampanya ve taşınabilir Python runtime açık sınırlar.

Tek insan senaryosu: izole kopya → cihaz keşfinde soru/no execution → IP/onay/önce canlı Viewer/sonra terminal/aynı mesaj → owned program onayı/gözlem/rapor → kaynak-only/kayıtlı rapor → öneriyi onaylamadan kapat/aç → geçmiş/sonuç korunur, eski öneri yürütülemez. Sonraki iş: mevcut modelle sözleşme bağlı planner ve doğrulanabilir resmî kapsam edinimini genişletmek.

## OpenAI Evidence 12 live-01 — çevrimdışı AI incelemesi (2026-11-06)

- Ayrı kayıt: `docs/OPENAI_EVIDENCE_12/review-live-01/AI_REVIEW.json` ve `REPORT_TR.md`. İnceleme kör değildir; gold/sonuç görüldü. İnsan uzman incelemesi **PENDING**.
- Paket kimliği `7cb7ef57ebbcd9811cdf6b48f9667c8c05dd7803f12a89960377dc531440a8fe`; freeze/manifest ve journal zinciri doğrulandı (87 olay, `finished`). 12 metadata + 12 üretim isteği/yanıtı; dondurulmuş istekler/payload’lar ve saklanan parse edilmiş yanıt hash’leri doğrulandı. Ham HTTP yanıt byte’ları saklanmadığından ham yanıt hash’leri bağımsız yeniden hesaplanmadı.
- Teknik JSON 12/12; karar+hipotez 12/12; tam anlam başarısı **8/12**; desteksiz ihlal iddiası 0. Önceden dondurulan `>=11/12` tam başarı + sıfır desteksiz ihlal eşiği karşılanmadı. Q01/Q02’de ev09; Q07’de ilk okuma/bağ (ev04/ev08, kimlik ev01); Q11’de okuma/bağ (ev05/ev09) atıf eksikleri var. Etiketler/gerekçenin ana yönü doğru, ancak ilgili cevaplar tam başarı değil.
- Kullanım 33,434 girdi + 1,417 çıktı = 34,851 token; 433 reasoning tokenı çıktı toplamına dahil, tekrar eklenmedi. Dondurulmuş oranlarla üretim tahmini $0.097737; metadata sayım ücreti bilinmiyor ve tahmine dahil değil. Fatura doğrulanmadı.
- Refusal/provider/timeout/truncation kaydı yok; Daybreak atfı yapılmadı. İnceleme sentetik sabit sete özgüdür, genel araştırma yeterliliği değildir. Sonraki tek iş: mevcut Nova araştırma hattı için yalnız kontrollü yerel lab OpenAI bağlantısının hazırlanmasını ayrı incelemek; bu incelemede entegrasyon/canlı koşu yapılmadı.

## Teslim kaydı — 2026-11-12 (run-choice ve App1 review kabulü)

Bu turda kod değişikliği, test tekrarı, API çağrısı, commit veya push yapılmadı. Yerel çalışma ağacındaki `bugbounty_ai/app/openai_lab_cli.py` ve `bugbounty_ai/tests/test_openai_lab_review.py` değişiklikleri korunuyor. `FREEZE.v2` tarihsel 11 Kasım koşusuna aittir; değiştirilmedi.

### 1. Ana Nova hattı — `run-choice` gerçek model koşusu

- **Gösterilen:** `run-20261111-181704-cd88dd5b` (`s-a8cce2473c62`) mevcut `TaskService → ResearchWorker → ResearchLoop → ProposalValidator → scheduler → ExperimentRunner` hattında tamamlandı; 2 gerçek model çağrısı, 2 loopback hedef GET, kabul edilip kendi deneyi ve `execution_lineage` kaydıyla yürütülen 1 öneri, 0 bulgu. Oturum durduruldu. Tahmini maliyet $0,017135; bu istemci rezervi/tahminidir, fatura değildir.
- **Doğrulanmayan:** Önceki incelemede `EXPECTATIONS.json` ile madde bazında karşılaştırma yapıldığı ve Faz 1: 2/2, Faz 2: 3/3, Faz 3: 4/4 olduğu bildirildi. İkinci istek gövdesi saklanmadığı için geri bildirim ölçütü dolaylı doğrulandı. Karşılaştırma bu teslim turunda tekrarlanmadı; insan uzman incelemesi bekliyor. Koşu, review alt komutu eklenmeden önceki CLI ile yapıldı; `FREEZE.v2` bu nedenle bugünkü `openai_lab_cli.py` ile 9/10 eşleşiyor (10/10 değil). Model davranışının genellenebilirliği ve sağlayıcı faturası doğrulanmadı.

### 2. App1 — ayrı, çevrimdışı rapor inceleme kabulü

- **Gösterilen:** Salt okunur `review` alt komutu kayıtlı App1 raporunu terminale basıp dört inceleme bölümü ekliyor ve ayrı `REVIEW.md` yazıyor; kaynak arşive SQLite sidecar yazmıyor (DB geçici kopyadan, `RESULT_HASHES.json` ile doğrulanarak okunuyor). Bildirilen son kabul 2/2 test geçti: özel değer terminal ve `REVIEW.md`'de maskeleniyor, kanıt atfı (`http:1`) korunuyor, kaynak dizin değişmiyor; dolu kaynak WAL'da komut rapor basmadan açık hatayla reddediyor.
- **Doğrulanmayan:** Bu turda testler tekrar çalıştırılmadı; sonuç bildirilen kabuldür. App1 sonucu Nova ana hattının sonucu değildir; ayrı köprü ve ayrı oturum veritabanı kullanır. Bağımsız doğrulama ve insan uzman incelemesi yok. Review değişikliği için v3 freeze oluşturulmadı; açık karar sürüyor.
