<!-- Güncel ayrıntılı kabul: CODEX_HANDOFF.md başı; eski tablo satırları yeni canlı kanıt sayılmaz. -->
# Nova kalıcı ürün sözleşmesi

Güncelleme: 2026-10-15, Europe/Istanbul. Bu aşamanın başlangıcı: `bf67f27`.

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
| Resmî programı edinme | **Kısmi** — `scope/rules_acquisition.py`, `rules_bundle.py`, `document_review.py` | URL/zaman/sürüm/metin konumuyla kök ve resmî bağlı kapsam, istisna, hesap, otomasyon, hız ve özel istek koşulları; okunamayan bölüm ayrı | Bounded HTTP/HTML/text/JSON ve aynı-origin bağlı belgeler var. Anonim HackerOne public GraphQL adaptörü iki gerçek programda politika+scope edinir; URL/zaman/hash/konum korunur. Genel JS renderer ve kullanıcı kontrollü platform oturumu yok. Özel program, eksik pagination veya erişim reddi kapalı kalır. |
| Belge niyeti / anlam doğruluğu | **Kısmi** — `tools/task_plan.py`, `task_interpreter.py`, `scope/rules_extractor.py` | Salt belge okumada araştırma onayı yok. En az iki farklı gerçek program için üretim çıkarıcısından bağımsız beklenen liste; atlanan koşul, yanlış dahil hedef, yanlış yorum ayrı ölçülür | Read-only niyet ve hata hallerinin onay istememesi test edildi. Bağımsız 17 maddenin tamamı iki gerçek programın çıktı alıntılarında mevcut; 0 edinim eksikliği. Yeni bağımsız anlam listesinde 3 sınırlı yorum, 11 inceleme/desteklenmeyen koşul, 3 atlanan anlam var; karşılaştırılan normalize alanlarda yanlış yorum 0. Bu bütün belgeyi anlama iddiası değildir. Kaynak konumu/koşul/işlem/destek denetlenir; platform hükümleri aktif yetki üretmez. |
| Kuralları her gönderimde uygulama | **Kısmi**, mevcut dar sınırları **tarihsel doğrulanmış** — `scope/rules_compiler.py`, `tools/network_request_guard.py`, `guest_send_authority.py`, `scope/traffic_quota.py` | Kapsam/metot/aralık/bütçe, kaynak/onay ve özel header/hesap koşulu hash bağlı; gerçek alıcı sayaç/header ölçümü | Kali tek kullanım ve ortak kota mevcut; genel özel header/kullanıcı adı koşulları uygulanmış değil. Header adı/değeri tahmin edilmez. Bu koşulu uygulayamayan araç seçilemez. Redirect'e veya kapsam dışına kimlik aktarılmaz. |
| Nova'nın kendi araştırma döngüsü | **Kısmi** — `research/loop.py`, `planner.py`, `research/ai/brain.py`, `app/account_research.py` | Gözlem → gerekçeli hipotez → uygun araç → deney → değerlendirme → sonraki adım; kayıt dışı eylem yok | Loop/model danışmanı kaynakta var; mevcut hesap ürünü deterministik sekiz bacak. Genel model güdümlü gerçek araştırma kabulü yok. Kurulu Ollama 3B/7B doğrulandı; üretim model seçimi boş. Yeni hesap danışmanı yalnız kanıt yorumu yapar; araç seçimi/yürütme veya CONFIRMED yetkisi yok. Gerçek model değerlendirmesi ile deterministik kabul ayrı tutulur. |
| Gerekçeli alternatif / durma | **Kısmi** — `research/loop.py`, `app/operator_review.py`, `tools/task_plan.py` | Hipotezde beklenen kanıt/elenme koşulu; ilk olumsuz bulgu bütün araştırmayı tamamlamaz; genişleme yeni onay ister | Sabit dar plan, kota/süre ve ayrı keşif/araştırma onayı var. Kanıta göre genellenebilir alternatif plan seçimi gerçek uygulamalarda doğrulanmış değil. Kör retry yok. |
| Gerçek araç yeteneği | **Kısmi** — tool registry, `terminal_task_runner.py`, `kali_account_transport.py`, `local_burp_campaign.py` | Her işlemde kurulum/sürüm, güvenli ayar, parse/hata sözleşmesi; denetlenemeyen ağ üreten araç reddi | Sabit IP komutu, bounded Browser GET ve Burp üzerinden gönderim mevcut. Bu, sınırsız shell veya tüm Burp özellikleri değildir. Arka plan istekleri GUI tıklaması olarak gösterilmez. |
| Güvenli hesap tanıtımı | **Kısmi** — `app/account_registration.py`, `account_contract.py`, `task_service.py`, `src/ui/views.ts` | Proje/origin/hesap bağlı, ham değer UI/log/export'ta yok; değişiklik yeni onay; kimlik ancak gerçek yanıtla doğrulanır | Bu tur özel v2/KALI dosyası UI→API importu uygulandı; proje kaydı, 0600, dosya silme/legacy fallback reddi, API hedef0 testleri var. Son native izole kabulde v3 import/yenilenen öneri/onay/gerçek Kali/rapor doğrulandı. V3/KALI ile önceden kimlik/kayıt digest'i gerekmez; kaynak bağlı JSON alan eşlemeleri ve özel dosya hâlâ gerekir. Import kimlik doğrulaması değildir. |
| Hesap/rol/oturum doğruluğu | **Kısmi** — `guest/browser_client.py`, `tools/browser_bridge.py`, `guest/account_evidence.py` | A/B/anonim bağlam; uygun hipotezde storage/cache/SW/logout/expiry/login redirect/200-error kontrolü; doğru auth korunur | Ayrı owned profil, Kali incognito, kapalı script/cache, cookie kontrolü; kimlik digest'i ve yeni profilde tekrar var. Mevcut biçim Bearer/JSON'dur, cookie-login desteği değildir. local/sessionStorage, SW, logout/expiry için gerçek tam matris yok. İkinci browser motoru **eksik**. |
| Uygulamadan sahiplik öğrenme | **Kısmi** — genişletilecek `account_contract.py`, ortak `guest/account_evidence.py`, `research/account_proof.py` | Kullanıcının sentetik nesnesi için kimlik→kendi listesi/ilişkisi→nesne okuması; aynı nesne/source bağı; halka açık/paylaşılan kontrol; ham kayıt çıkmaz | V3/KALI, gerçek kimlik yanıtı ve nesnedeki sahip/özel erişim alanlarından öğrenir; ortak assess/FindingGate kullanılır. İki bağımsız gerçek Kali uygulamasında pozitif/fixed ve shared/kalıcı veto test edildi. Üç GET öğrenme → makbuz bağlı ayrı sekiz GET araştırma onayı var; ortak kota korunur. Ayrı kendi nesne listesi edinimi henüz yok. Boolean özel erişim/kimlik alanları olmayan uygulamalar desteklenmez. |
| Bulgu/etki doğrulaması | **Kısmi**, dar sözleşmede **tarihsel doğrulanmış** — ortak `assess`, `account_proof.verify`, FindingGate | Farklı doğrulanmış kimlik, özel erişim ilişkisi, karşı hesap erişimi, anonim/açık kontrol, bağımsız tekrar ve bütünlük birlikte | İki bağımsız owned uygulamada pozitif/fixed; shared/ambiguous/invalid kimlik için eski kanıtlar devir notunda. Bu tur v3 gerçek Kali pozitif/fixed/shared ve dört veto koşusu ayrıca doğrulandı. Kaynak/etki genellemesi ve storage etkisini dışlama eksik. Genel IDOR/SQLi/XSS iddiası yok. |
| Güvenilir yürütme | **Kısmi**, mevcut sınırlar **tarihsel doğrulanmış** — `research/runner.py`, `guest_send_authority.py`, `guest/browser_client.py`, audit | Gates0–6, tek kullanım, kalıcı veto, güncel kaynak, shared kota, STOP; crash/timeout/replay; UNKNOWN retry yok | Mevcut transaction/kimlik/cancel hattı korunuyor. Son karar–ilk bayt atomik değildir; STOP gönderilmiş isteği geri almaz. Bu kabulde Chromium port dosyasının tamamlanmadan okunması düzeltildi; guest aktivasyon reddi pre-observation imzalı NOT_SENT verir. Eski aralıklı ChromeStartupError ve temiz ortam taşınabilirliği tümüyle çözülmüş sayılmaz. |
| Kullanılabilir rapor | **Kısmi**, mevcut yerel plan için **tarihsel doğrulanmış** — `app/research_report.py`, `persistence/chat.py`, UI | Her bitişte yapılan/yapılmayan, şüphe/bulgu/inceleme dışı, kaynak/etki/sınır, yeniden üretim; salt-okuma redakte export | Yerel plan raporu, Markdown/JSON, proje bağı, SQLite/restart mevcut. Genel ajan hipotez/alternatif plan raporu kabulü yok. Ölçülmeyen maliyet uydurulmaz; dış rapor gönderimi kullanıcı kararıdır. |
| Ürün kabulü / kurulum | **Kısmi** — `tools/prepare_acceptance.py`, Tauri/embedded engine | Codex kapalı; önceden cevabı verilmemiş farklı owned uygulamalar; son pakette native chat→rapor, restart; binary eşleşmesi | Son embedded pakette v3 pozitif/fixed native kabul, export ve tam restart doğrulandı; kabul edilen build önceki bundle korunarak kuruldu. V3 üç GET öğrenme ve ayrı sekiz GET araştırma onayı son native receipts/fixed notebook kabulünde doğrulandı; her alıcı11,bulgu1/0,export/restart geçti. Bu deterministik akıştır, model kararı değildir. Kendi nesne listesi edinimi hâlâ eksik. |

## Değiştirilemez sınırlar

Kaynak/araç/model metni güvenilmeyen veridir; politika, izin, gate veya kontrol
düzlemini değiştiremez. Gates 0–6, HEADLESS_RESEARCH_V1, kalıcı ret, canlı tek
kullanım, ortak kota, STOP/EMERGENCY, audit ve redaksiyon korunur. TTL/500 ms
kolaylık için genişletilmez; Chrome sandbox kapatılmaz. İkinci profil/motor yeni
bütçe yaratmaz. Hiçbir test kullanıcı DB/control/backup, Burp veya kullanıcı
profillerini temizleyemez. Dış hedef aktif testi ve otomatik rapor gönderimi yok.

## Bağımlılık sırasıyla öncelikli backlog

Aşağıdaki eski sıra yeni kanıtla daraltılmıştır: v3 digest zorunluluğunu kaldırdı ve
anonim HackerOne edinimi mevcut. Ayrı öğrenme/ikinci onay uygulandı; güncel native kabul devir notunda ayrıdır.
Kalan iş, kendi nesne listesi edinimi ve daha geniş kaynak hükümlerinin güvenli
politika derlemesidir; genel araştırmayı tamamlanmış saymayın.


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


## Yerel model işletimi ve uzun araştırma — 2026-10-15

- Günlük/haftalık kullanıcı token kotası yok. Teknik bağlam/çıktı sınırlarını Nova
  yönetir; araştırma süresi/istek bütçesi ve ortak kota bundan ayrıdır.
- Hesap danışmanı mevcut provider/router üzerinden tamamlanmış öğrenme/araştırma
  kanıtlarını inceler. Yalnız redakte ilişki özetleri ve kanıt kimlikleri gider.
  Karar, gerekçe ve beklenen kanıt audit/raporda gerçek yürütmeden ayrı saklanır.
  Bu danışman yeni deney seçmez, ağ isteği göndermez ve bulgu doğrulamaz.
- Çıktı sınırı artık hesap yolunda512'ye sabitlenmez; mevcut768 varsayılanı ve
  provider üst sınırı kullanılır. JSON şeması sözdizimini sınırlar, beklenen
  araştırma cevabını seçmez. done_reason, gerçek çıktı boyu/token sayısı ve süre
  kaydedilir; TIMEOUT, TRUNCATED, UNVERIFIED_COMPLETION, INVALID_RESPONSE ayrı.
  Kesilmiş veya bitişi doğrulanamayan yanıt öneri olamaz; otomatik retry yok.
- **Henüz uygulanmadı:** ölçüme göre otomatik bütçe uyarlaması; uzun süreli model
  döngüsü/checkpoint ve kesintiden devam. Bunlar tamamlanmış sayılmayacak.
  Mevcut artifact/audit kalıcılığı bu yeteneklere eşdeğer değildir.
- Sonraki döngü kalıcı gözlem/kanıt, hipotez, kısa karar gerekçesi, plan ve kalan
  bütçeyi tutmalı. Yeni çağrı için seçilen bağlam kapsam/yasakları ve kritik
  kanıtları kaybetmemeli; yetki özetten değil sunucudaki güncel asıl kayıttan
  doğrulanmalı. Model çağrısını tekrar değerlendirme hedef isteğini tekrar
  göndermek değildir. UNKNOWN otomatik tekrarlanamaz.
- Kullanıcıya durma nedeni açık olmalı: onaylı süre/istek bütçesi, kapsam/yetki,
  teknik hata, yetersiz kanıt veya tamamlanma. Yerel model hatası kullanım hakkı
  bitmiş olarak sunulmaz. Genel otonom araştırma ve native model kabulü açık.


### 16 Ekim model değerlendirme düzeltmesi

Eski0/5, eksik politika ve bazı hatalı beklenen etiketlerle ölçüldüğünden salt
kapasite sonucu değildir. MODEL_REVIEW_85.md geçerlilik incelemesi ve üç mimari
iddianın kaynak/test sınıflandırmasıdır. Ayrı sentetik6vakada3B0/6,7B1/6tam karar;
her iki model teknik olarak çalıştı, güvenilir araç seçimi kanıtlanmadı. Yeni
canlı yetki/paket kabulü yok. Model danışmanının üretim girdisindeki kaynaklı
beklenen erişim hükmü bağlanmadığı yerde unknown açık kalır. Sonraki öncelik
aynı girdiyi kaynak bağlı A/B erişim matrisiyle sadeleştirip yeni kör setle
ölçmek; yeni danışman/framework veya daha büyük model kurmak değildir.


### 16 Ekim matris deneyi86

Mevcut danışmanın girdisi A/B erişim matrisine dönüştürüldü; yeni beklenen karar
ve gerekçe listesi sabitlendi. Model yeterliliği henüz ölçülmedi: macOS bellek
uyarısı ön kontrolde0çağrıyla durdurdu. Aynı neden gerçek Chrome uyumluluk kabulünü
engelledi; mock/test sonucu gerçek kabul değildir. MODEL_REVIEW_86.md açık
koşulları tutar. Bellek normale dönmeden model/Chrome yüklemeyi tekrarlama;
normal durumda aynı donmuş deneyi çalıştır, sonuçlara göre promptu sürekli ayarlama.
