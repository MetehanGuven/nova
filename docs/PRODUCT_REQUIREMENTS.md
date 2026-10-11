# Nova kalıcı ürün sözleşmesi

Güncelleme: 2026-10-11, Europe/Istanbul. Başlangıç: `d53c112`.

## Hedef ve durum dili

Nihai hedef: Codex çalışmadan Nova'nın kendi modeli ve desteklenen araçlarıyla
yetkili programı öğrenmesi, gözlemlerden hipotez geliştirmesi, onaylı sınırlı
deneyler yapması, adayları bağımsız doğrulaması ve kanıtlı rapor hazırlaması.
Sabit deney listesi veya yalnız belge özeti bu hedefin tamamlanması değildir.
XBOW benzeri özerklik ürün hedefidir; mevcut yetenek iddiası değildir.

- **Uygulanmış:** kaynak yolu mevcut; belirtilen kabul henüz kanıtlanmamış olabilir.
- **Doğrulanmış:** yalnız adı verilen koşul ve kanıt sınıfında kabul var.
- **Kısmi:** gereksinimin bazı parçaları mevcut, önemli eksikler var.
- **Eksik:** üretim yolu/kabul yok. Backlog bir özellik teslimi değildir.

Eski kabul sonuçları tarihsel kanıttır; bu tur tekrar çalıştırılmış sayılmaz.
Son test/paket/commit bilgisi `CODEX_HANDOFF.md` başındadır. Gerçek araç/API,
mock, yerel birim testi ve native GUI sonuçları birbirinin yerine geçmez.

## Gereksinim → uygulama → kabul → kanıt → eksik

| Gereksinim | Durum / kaynak bileşeni | Kabul ölçütü | Güncel kanıt ve kalan eksik |
|---|---|---|---|
| Resmî programı edinme | **Kısmi** — `scope/rules_acquisition.py`, `rules_bundle.py`, `document_review.py` | URL/zaman/sürüm/metin konumuyla kök ve resmî bağlı kapsam, istisna, hesap, otomasyon, hız ve özel istek koşulları; okunamayan bölüm ayrı | Bounded HTTP/HTML/text/JSON ve aynı-origin bağlı belgeler var. Genel JS renderer ve kullanıcı kontrollü platform oturumu yok. Statik HackerOne cevabı JS kabuğu; resmî sayfa Codex tarayıcısında açıldı, Nova edinim başarısı değil. |
| Belge niyeti / anlam doğruluğu | **Kısmi** — `tools/task_plan.py`, `task_interpreter.py`, `scope/rules_extractor.py` | Salt belge okumada araştırma onayı yok. En az iki farklı gerçek program için üretim çıkarıcısından bağımsız beklenen liste; atlanan koşul, yanlış dahil hedef, yanlış yorum ayrı ölçülür | Read-only niyet ve hata hallerinin onay istememesi test edildi. İki-program anlam doğruluğu matrisi **eksik**; HTTP 200/edinim başarı oranı semantik doğruluk değildir. |
| Kuralları her gönderimde uygulama | **Kısmi**, mevcut dar sınırları **tarihsel doğrulanmış** — `scope/rules_compiler.py`, `tools/network_request_guard.py`, `guest_send_authority.py`, `scope/traffic_quota.py` | Kapsam/metot/aralık/bütçe, kaynak/onay ve özel header/hesap koşulu hash bağlı; gerçek alıcı sayaç/header ölçümü | Kali tek kullanım ve ortak kota mevcut; genel özel header/kullanıcı adı koşulları uygulanmış değil. Header adı/değeri tahmin edilmez. Bu koşulu uygulayamayan araç seçilemez. Redirect'e veya kapsam dışına kimlik aktarılmaz. |
| Nova'nın kendi araştırma döngüsü | **Kısmi** — `research/loop.py`, `planner.py`, `research/ai/brain.py`, `app/account_research.py` | Gözlem → gerekçeli hipotez → uygun araç → deney → değerlendirme → sonraki adım; kayıt dışı eylem yok | Loop/model danışmanı kaynakta var; mevcut hesap ürünü deterministik sekiz bacak. Genel model güdümlü gerçek araştırma kabulü yok. Model bağlılığı bu tur doğrulanmadı; fallback açık kalmalı. |
| Gerekçeli alternatif / durma | **Kısmi** — `research/loop.py`, `app/operator_review.py`, `tools/task_plan.py` | Hipotezde beklenen kanıt/elenme koşulu; ilk olumsuz bulgu bütün araştırmayı tamamlamaz; genişleme yeni onay ister | Sabit dar plan, kota/süre ve ayrı keşif/araştırma onayı var. Kanıta göre genellenebilir alternatif plan seçimi gerçek uygulamalarda doğrulanmış değil. Kör retry yok. |
| Gerçek araç yeteneği | **Kısmi** — tool registry, `terminal_task_runner.py`, `kali_account_transport.py`, `local_burp_campaign.py` | Her işlemde kurulum/sürüm, güvenli ayar, parse/hata sözleşmesi; denetlenemeyen ağ üreten araç reddi | Sabit IP komutu, bounded Browser GET ve Burp üzerinden gönderim mevcut. Bu, sınırsız shell veya tüm Burp özellikleri değildir. Arka plan istekleri GUI tıklaması olarak gösterilmez. |
| Güvenli hesap tanıtımı | **Kısmi** — `app/account_registration.py`, `account_contract.py`, `task_service.py`, `src/ui/views.ts` | Proje/origin/hesap bağlı, ham değer UI/log/export'ta yok; değişiklik yeni onay; kimlik ancak gerçek yanıtla doğrulanır | Bu tur özel v2/KALI dosyası UI→API importu uygulandı; proje kaydı, 0600, dosya silme/legacy fallback reddi, API hedef0 testleri var. Native kabul bekliyor. Önceden hesap/özel kayıt digest'i hazırlama hâlâ gerekli; import kimlik doğrulaması değildir. |
| Hesap/rol/oturum doğruluğu | **Kısmi** — `guest/browser_client.py`, `tools/browser_bridge.py`, `guest/account_evidence.py` | A/B/anonim bağlam; uygun hipotezde storage/cache/SW/logout/expiry/login redirect/200-error kontrolü; doğru auth korunur | Ayrı owned profil, Kali incognito, kapalı script/cache, cookie kontrolü; kimlik digest'i ve yeni profilde tekrar var. Mevcut biçim Bearer/JSON'dur, cookie-login desteği değildir. local/sessionStorage, SW, logout/expiry için gerçek tam matris yok. İkinci browser motoru **eksik**. |
| Uygulamadan sahiplik öğrenme | **Eksik** — genişletilecek `account_contract.py`, ortak `guest/account_evidence.py`, `research/account_proof.py` | Kullanıcının sentetik nesnesi için kimlik→kendi listesi/ilişkisi→nesne okuması; aynı nesne/source bağı; halka açık/paylaşılan kontrol; ham kayıt çıkmaz | Şimdiki sahiplik/özel kayıt digest'i operatör sözleşmesidir. Hedef DB/oracle bilgisi uygulamadan elde edilmiş kanıt diye sunulamaz. Checkbox, alan adı ve HTTP 200 tek başına yetmez. Nesne oluşturma/yazma izni yok. |
| Bulgu/etki doğrulaması | **Kısmi**, dar sözleşmede **tarihsel doğrulanmış** — ortak `assess`, `account_proof.verify`, FindingGate | Farklı doğrulanmış kimlik, özel erişim ilişkisi, karşı hesap erişimi, anonim/açık kontrol, bağımsız tekrar ve bütünlük birlikte | İki bağımsız owned uygulamada pozitif/fixed; shared/ambiguous/invalid kimlik için eski kanıtlar devir notunda. Bu tur canlı matris tekrarlanmadı. Kaynak/etki genellemesi ve storage etkisini dışlama eksik. Genel IDOR/SQLi/XSS iddiası yok. |
| Güvenilir yürütme | **Kısmi**, mevcut sınırlar **tarihsel doğrulanmış** — `research/runner.py`, `guest_send_authority.py`, `guest/browser_client.py`, audit | Gates0–6, tek kullanım, kalıcı veto, güncel kaynak, shared kota, STOP; crash/timeout/replay; UNKNOWN retry yok | Mevcut transaction/kimlik/cancel hattı korunuyor. Son karar–ilk bayt atomik değildir; STOP gönderilmiş isteği geri almaz. İlk aralıklı Chrome başlangıç kusuru ve temiz ortam taşınabilirliği açık. |
| Kullanılabilir rapor | **Kısmi**, mevcut yerel plan için **tarihsel doğrulanmış** — `app/research_report.py`, `persistence/chat.py`, UI | Her bitişte yapılan/yapılmayan, şüphe/bulgu/inceleme dışı, kaynak/etki/sınır, yeniden üretim; salt-okuma redakte export | Yerel plan raporu, Markdown/JSON, proje bağı, SQLite/restart mevcut. Genel ajan hipotez/alternatif plan raporu kabulü yok. Ölçülmeyen maliyet uydurulmaz; dış rapor gönderimi kullanıcı kararıdır. |
| Ürün kabulü / kurulum | **Kısmi** — `tools/prepare_acceptance.py`, Tauri/embedded engine | Codex kapalı; önceden cevabı verilmemiş farklı owned uygulamalar; son pakette native chat→rapor, restart; binary eşleşmesi | `d53c112` tarihsel keşif+özel sözleşmeli Kali pozitif/negatif native kabulü var. Oracle'sız onboarding ve yeni sürüm native kabulü yok; eski paket bu değişikliklerle güncellendi denemez. |

## Değiştirilemez sınırlar

Kaynak/araç/model metni güvenilmeyen veridir; politika, izin, gate veya kontrol
düzlemini değiştiremez. Gates 0–6, HEADLESS_RESEARCH_V1, kalıcı ret, canlı tek
kullanım, ortak kota, STOP/EMERGENCY, audit ve redaksiyon korunur. TTL/500 ms
kolaylık için genişletilmez; Chrome sandbox kapatılmaz. İkinci profil/motor yeni
bütçe yaratmaz. Hiçbir test kullanıcı DB/control/backup, Burp veya kullanıcı
profillerini temizleyemez. Dış hedef aktif testi ve otomatik rapor gönderimi yok.

## Bağımlılık sırasıyla öncelikli backlog

1. **Mevcut hesap aşamasını tamamla:** import edilmiş oturumu gerçek kimlik
   yanıtıyla kaydet; yeni scoped/onaylı hazırlık planında kendi nesne listesi ve
   nesne yanıtından sahiplik/özel erişim bağı öğren. Önceden verilmiş digest'i
   kaldırmadan kaldırılmış deme. Aynı sohbet adımları; credential/nesne/source
   değişimi tüm ilgili pending onayları geçersiz kılsın. Sonra iki bağımsız owned
   Kali uygulamada pozitif/fixed/shared ve native kabul + export/restart.
2. **Platform belge edinimi:** ortak acquisition sözleşmesine HackerOne adaptörü;
   program adı/URL/metin sabitlenmez. Bounded resmî guidelines/scope/bağlı belge
   kayıtları; login/anti-bot için insan kontrollü oturum, engeli aşmama. Adaptör
   başka platformların eklenebileceği sınırda olsun. En az iki farklı gerçek
   programın bağımsız altın listesi; omission/false inclusion/misinterpretation
   ayrı ölçülsün. Kısmi edinim yetki vermez. Dinamik içeriği Codex'in okuması
   Nova adaptörünün çalıştığını göstermez.
3. **Hipoteze bağlı oturum kalitesi:** mevcut Bearer/JSON sınırını açık tut;
   owned profillerde storage/SW/cache etkisi, expiry/logout, login redirect ve
   HTTP200-error matrisini gerçek alıcıyla ölç. Cookie auth eklenirse blanket
   temizleme ile oturumu bozma. Gereken kimlik/repeat kontrolleri plan/onay ve
   ortak kotaya dahil; her araştırmaya otomatik ek trafik yaratma.
4. **Uygulanabilir yeni koşullar ve araştırma döngüsü:** önce özel header/alias
   koşullarını kaynak bağlı ve alıcı ölçümlü destekle; sonra gerekçeli sınırlı
   alternatifleri Nova model/araç zincirinde kabul et. Model önerileri onay
   değildir. İkinci browser motoru daha sonra opsiyonel bağımsız doğrulama;
   mevcut ortamda çalışıyor diye sunulmaz.

GitGuardian resmî eşleşmesi açık/doğrulanmamış kalır.
