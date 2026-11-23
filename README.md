# Nova — insan onaylı güvenlik araştırma uygulaması

Nova, macOS üzerinde Tauri/Rust ve TypeScript arayüzü ile Python araştırma motorunu birleştirir. Ürün hedefi, yetkilendirilmiş kapsamda gözlemlerine göre planını değiştiren, bulgularını doğrulayan ve kanıta bağlı rapor hazırlayan otonom bir güvenlik araştırma aracıdır.

**Mevcut ürün, sınırlı ve insan onaylı akışları olan bir geliştirme projesidir.** Genel otonom bug bounty araştırmacısı değildir. Kullanıcının verdiği URL, model önerisi veya başarılı HTTP yanıtı tek başına araştırma yetkisi ya da doğrulanmış bulgu oluşturmaz.

> Bu README tarihli kabul kayıtlarını da içerir. Belirli bir kurulu paketin veya checkout’un hangi özellikleri taşıdığı ilgili [devir kaydı](docs/CODEX_HANDOFF.md) ve kaynak sürümüyle birlikte değerlendirilir.

## Mevcut özellikler

- **Sohbet ve kalıcı geçmiş:** projeler, konuşmalar, görevler ve sonuçlar SQLite üzerinden saklanır. Yeniden açılan eski öneriler yürütme yetkisi taşımaz.
- **Program belgesi inceleme:** sınırlı HTTP/HTML/metin/JSON edinimi, kaynak adresi/zamanı/sürümü ve metin konumu; desteklenen anonim HackerOne programları için politika ve kapsam adaptörü. Belge okuma niyeti aktif araştırma onayından ayrıdır.
- **Kapsam ve insan onayı:** kaynak kuralları, operatörün daha dar tercihleri ve desteklenmeyen hükümler ayrılır. Desteklenen literal metot, aralık, eşzamanlılık ve toplam kota kısıtları yürütme politikasına bağlanır. Önemli belirsizlik izin olarak yorumlanmaz.
- **Dar Kali görevleri:** görünür terminalde sabit IP özeti; kontrollü Browser ve Burp gönderim yolları. Kali seçimi sessizce Mac veya başka araca düşmez. Bunlar genel shell veya tüm Burp özelliklerine erişim değildir.
- **İki hesaplı yerel araştırma:** kaynakla bağlı V3/KALI sözleşmesinde üç GET ile kimlik/nesne bilgisi öğrenme; ardından ayrı öneri ve açık onayla sekiz GET hesap karşılaştırması. İki aşama aynı kalıcı kotayı kullanır. Sahiplik, kimlik ayrımı, anonim/açık kontrol, bağımsız tekrar ve bütünlük mevcut kanıt değerlendirmesine bağlıdır.
- **Rapor ve export:** aynı konuşmada kaynaklı sonuç; proje/konuşma/görev bağı kontrol edilen redakte Markdown/JSON dışa aktarımı. Export yeni araştırma başlatmaz. Bulgusuz sonuç, eksik veya durdurulmuş araştırmadan ayrılır.
- **Yürütme güvenliği:** Gates 0–6, güncel kaynak/politika/onay bağları, kapsam/metot/bütçe denetimleri, kalıcı ret, tek kullanımlık canlı gönderim kararı, STOP/EMERGENCY ve audit. Gönderilmiş istek geri alınmış sayılmaz; UNKNOWN sonuç otomatik tekrarlanmaz. Son yetki kararı ile ilk bayt arasında sıfır yarış/atomiklik garantisi yoktur.

### Görüntüleme ve ortam ayrımı

Kali hesap araştırmasında **HEADLESS_RESEARCH_V1**, onay kartında belirtilen görüntüsüz çalışma modudur. Viewer hazır bildirimi uydurulmaz; arka plandaki Chromium/Burp istekleri GUI tıklaması olarak sunulmaz. Terminal/IP yolunun görünürlük sözleşmesi ayrıdır. Genel fare/klavye sürücüsü veya her araç eylemini canlı gösterme tamamlanmış özellik değildir.

Mac localhost ile Kali localhost farklı hedeflerdir. Burp'un 127.0.0.1:8080 listener'ı araştırma hedefi değildir. Kali görevleri için VM/guest kimliği, supervisor ve yetki kanalı hazır olmalıdır; uygulamayı kurmak bu araçları otomatik hazır hale getirmez.

## Kurulum ve uygulamayı açma

### Hazır Nova.app varsa

1. Kabul edilmiş macOS paketini kullanın; Applications içindeki **Nova.app** dosyasını Finder'dan açın.
2. Paket kendi Python motorunu başlatır. Güncel Rust açılış yolu, paket içindeki motor eksikse hata verir; repository, sistem Python'u veya .venv'e geri düşmez.
3. Normal kullanıcı profili varsayılan olarak **~/.nova/nova.db** ve **~/.nova/control** konumlarını kullanır. Mevcut verileri veya emergency dosyalarını silerek kurulum/başlangıç sorununu gidermeye çalışmayın.
4. Sohbette görev önerisini, hedef ortamını, kapsamını ve bütçesini inceleyin. Araştırma için gerekli açık onayı verin; belge okuma ile araştırmayı ayrı değerlendirin.

Paketleme desteği, temiz başka bir makinede tüm araçların çalışacağı garantisi değildir. Kurulu paketin mevcut çalışma ağacıyla aynı sürüm olduğu bu README güncellemesinde doğrulanmadı.

### Kaynaktan macOS paketi üretme

Komutları bu README ve package.json dosyalarının bulunduğu **bbai_project depo kökünde** uygulayın.

Gerekli geliştirme araçları: Python (kayıtlarda 3.13 kullanılmıştır), Node.js/npm, Rust/Cargo ve Xcode Command Line Tools. Tauri 2 kullanılır; Cargo.toml rust-version alt sınırını 1.77 olarak bildirir. Tüm bağımlılık sürümleri için ayrı bir minimum ortam kabul matrisi yoktur. macOS dışı dağıtım kabulü burada iddia edilmez.

Temiz bir geliştirme ortamında:

~~~sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-build.txt
npm ci
npm run build
~~~

Mevcut .venv varsa onu yeniden oluşturmak gerekmez. requirements-build.txt PyInstaller sürümünü sabitler. npm run build önce Python motorunu, sonra Tauri paketini üretir; TypeScript derlemesi Tauri build hook'undadır. Beklenen uygulama çıktısı:

~~~text
src-tauri/target/release/bundle/macos/Nova.app
~~~

Çıktıyı Finder'dan açın; mevcut kurulu paketin yerine geçmeden önce önceki paketi koruyun. Motor kaynaklarında değişiklik yaptıktan sonra eski gömülü motoru güncelmiş gibi kullanmayın. Yalnız TypeScript derlemek Python motorunu yenilemez.

**Geliştirme komutu sınırı:** package.json içinde npm run dev bulunur; mevcut backend.rs doğrudan .app içindeki Resources/nova-engine yolunu bekler. Bu nedenle temiz checkout üzerinde npm run dev, tek başına doğrulanmış açılış yöntemi olarak sunulmaz. Buradaki önerilen yol gömülü motorlu paket üretmektir.

### İzole kabul profili

Kullanıcı profilinde otomatik kabul testi yapmayın. Mevcut tools/prepare_acceptance.py, üretilmiş Nova.app'ten ayrı **NovaAcceptance.app** ve geçici DB/control alanı oluşturur. Kalıcı bundle işaretçisi yeniden açılışta aynı izole profili seçer; eksik/geçersiz işaretçide kullanıcı profiline dönmez. Kopya ayrı yerel imzalama gerektirir. Ayrıntılar: [kabul izolasyonu](docs/ACCEPTANCE_ISOLATION.md).

### İlk kullanım ve gerekli girdiler

- Salt okunur belge örneği: **“https://hackerone.com/security programının kurallarını oku.”** Edinilen hükümler ile okunamayan/uygulanamayan bölümleri ayrı inceleyin. Bu mesaj hedeflerde test başlatma yetkisi değildir.
- Terminal örneği: **“Kali'nin IP adreslerini öğren ve terminalde göster.”** Hazır Kali bağlantısı, öneri/onay ve terminal yolunun Viewer koşulları gerekir. Bu görev ağdaki diğer cihazları keşfetmez.
- Yerel hesap araştırması için size ait program belgesi ve Kali hedefleri, iki ayrı test hesabı, üç açık URL, JSON alan eşlemeleri ve kaynakla bağlı özel hesap sözleşmesi gerekir. Girdiler dar Bearer/JSON biçimindedir; kimlik bilgilerini sohbete yapıştırmayın. Import kimlik doğrulaması değildir. Öğrenme sonucundan sonra ayrı araştırma onayı alınır. [Hesap sözleşmesi](docs/ACCOUNT_BOUNDARY.md) ve [güncel ürün sınırları](docs/PRODUCT_REQUIREMENTS.md).

Geçici kabul fixture'ları kalıcı demo servisi değildir. Formdaki bir hedef veya keşfedilen bağlantı kendiliğinden test kapsamına girmez.

## Çalıştığı kaydedilmiş özellikler ve kanıt sınırı

| Akış | Kayıtlı doğrulama | Kanıtın sınırı |
|---|---|---|
| Sohbet → öğrenme → ayrı onay → Kali hesap araştırması → rapor | 15 Ekim 2026 izole, gömülü NovaAcceptance kabulü: iki bağımsız owned yerel uygulamada pozitif ve düzeltilmiş negatif; her biri 3+8 GET, 1/0 doğrulanmış bulgu. Cookie taşıyan/kapsam dışı istek 0. | Deterministik dar plan; dış program veya genel model güdümlü araştırma kabulü değil. |
| Rapor/export ve yeniden açılış | Aynı kabulde Markdown/JSON export, tam app/backend kapat/aç ve raporların geri gelişi; eski onay düğmeleri yok. | Native GUI kabulü ile API replay testleri ayrı kanıt sınıflarıdır. |
| Browser gönderim sınırı | 16 Ekim gerçek localhost Chrome kabulünde izinli istek 1; eksik/yanlış token, geçersiz action, hedef/politika uyuşmazlığı ve kapsam dışı hedef sayaçları 0. | Gerçek host Chrome testi; Kali veya paketli GUI testi yerine geçmez. |
| IP/Viewer ve Burp gönderimi | Devir notunda önceki gerçek Kali ve paketli akış kabul kayıtları var; yürütme yolları kaynakta mevcut. | Bugünkü bağlantı/paket/Viewer sağlığı yeniden doğrulanmadı; tam GUI otomasyonu veya bütün Burp yetenekleri değil. |
| Program belgesi edinimi | İki gerçek HackerOne programında anonim politika/kapsam edinimi ve kaynak izi kaydedilmiş. | 17 maddenin alıntıda bulunması genel anlam doğruluğu değildir: sonraki semantik inceleme 3 dar yorum, 11 inceleme/desteklenmeyen koşul, 3 eksik anlam ayırıyor. |
| Güvenli rapor dosyası yazımı | 3 Kasım kaynak düzeltmesi ve hedefli çevrimdışı test kaydı: özel geçici dosya, flush/fsync ve os.replace; hatada eski dosyanın korunması, symlink reddi. | Her dosya için atomik yayım; SQLite+dosya ortak transaction veya güç kesintisine karşı tam garanti değil. Bu düzeltmenin kurulu pakete alındığı doğrulanmadı. |
| Gerçek modelle karar döngüsü | Sahipli sentetik loopback fixture’da gözlem, öneri, doğrulama, yürütme ve yeni gözleme bağlı yeniden değerlendirme kaydedildi. İki anonim GET ve iki üretimle sınırlıydı. | Fixture entegrasyonu. Bağımsız açık keşfi veya gerçek bug bounty geliri henüz kanıtlanmadı. |
| Kör private-record teşhisi | V1 ve V2’de her vaka setinin iki kararı oracle ile eşleşti. V1 otomatik kabulü 1/2, V2 orijinal kabulü 0/2. V2 arşiv revizyonu aynı sabit yanıtları 2/2 kabul etti. [Vaka ve protokol sınırları](docs/PRIVATE_RECORD_BLIND_EVALUATION_TR.md). | Arşiv sonucu, önceki istemin izin verdiği kanıt yerleşimini hesaba katan çevrimdışı yeniden puanlamadır. Yeni model çalıştırılmadı. Bu skor farkı model performansındaki değişimi ölçmez. |

## Deneysel özellikler ve bilinen eksikler

### Model danışmanlığı ve değerlendirme paketleri

Üretimde LocalAIBrain/Ollama bağlantısı bulunur. NOVA_OLLAMA_MODEL seçilmediğinde danışman varsayılan olarak kapalıdır; model adı ayarlamak çalışan veya yeterli model kanıtı değildir. Hesap danışmanı **ADVISORY_ONLY** durumundadır; kendi başına kapsam/onay veremez, araç çalıştıramaz veya CONFIRMED üretemez.

Kör değerlendirme kayıtlı, maskelenmiş yanıtları okur. Paket hazırlama, yanıtı sabitleme ve puanlama çevrimdışı çalışır. İsteğe bağlı OpenAI değerlendirmesi açık onay ister. Anahtar varsa süreç ortamındaki `OPENAI_API_KEY` kullanılır, yoksa gizli terminal girişi istenir. Anahtarı sohbet, komut argümanı, dosya veya log üzerinden paylaşmayın. Token sınırları üretim bütçesini kısıtlar. Sağlayıcı faturası ve sayım ücretleri ayrı değerlendirilir. [Tekrar üretim](docs/PRIVATE_RECORD_BLIND_EVALUATION_TR.md)

16 Ekim'deki tamamlanmış düzeltme-sonrası 3B teşhis koşusu dört geçerli yanıt üretmiş, karar+hipotez ve gerekçe değerlendirmesinde başarısız kalmıştır. Önceki bellek nedeniyle kesilmiş koşularla karıştırılmamalıdır. 7B'nin aynı dönemdeki kaynak engelli koşusu tamamlanmış karar başarısı veya başarısızlığı değildir. Sonraki yerel/uzak model, manuel referans, Gate B/C ve GPU paketleri **ayrı değerlendirme çalışmalarıdır**; üretim sohbetine teslim edilmiş otonom araştırma yeteneği değildir. Son Gate C teknik tekrarının hazırlanması veya çevrimdışı kontrollerin geçmesi, gerçek runtime kabulü sayılmaz.

Uzun süreli araştırma, kesintiden güvenli devam, genel araç seçimi ve genellenebilir doğrulama henüz doğrulanmadı. Yetkilendirilmiş otonom araştırma hedefine doğru ara aşama, operatörün seçtiği kapsam içi bir iddiayı ayrı deney ve kanıtlarla doğrulayıp izlenebilir bir bulgu raporuna bağlamak. Bağımsız keşif ve genel başarı henüz kanıtlanmadı.

### Açık sınırlar

- HackerOne edinimi desteklenen anonim biçimlerle sınırlıdır. Genel JS render, özel/giriş gerektiren program oturumu ve her bağlı belge/pagination biçimi desteklenmez. Eksik içerikten izin tahmin edilmez; anti-bot veya giriş engeli aşılmaz.
- Bütün doğal dil kuralları uygulanabilir politikaya çevrilmez. Zorunlu özel header gibi uygulanamayan önemli hükümler yürütmeyi engeller; operatör tercihi program izni değildir.
- Hesap akışı açık URL/JSON alan eşlemesi ve özel erişim/sahiplik sözleşmesi gerektirir. Genel login onboarding'i, kendi nesne listesinin otomatik öğrenilmesi ve tüm uygulama biçimleri desteklenmez.
- Ayrı profiller mevcut olsa da cookie-login, localStorage/sessionStorage, service worker, logout/süre dolması ve ikinci tarayıcı motoru için tam gerçek kabul matrisi yoktur.
- Yerel dar erişim kontrolü kabulü genel IDOR, SQLi, XSS veya gerçek program etkisinin doğrulanması değildir. HTTP 200 ya da yanıt farkı tek başına bulgu sayılmaz.
- Bazı Chromium başlangıç yarışları düzeltilmiştir; bütün aralıklı ChromeStartupError kayıtlarının kök nedeni çözüldü denemez. Temiz başka ortamda paket taşınabilirliği ve Viewer'ın tüm görsel kabulü açık kalır.
- Bağımsız deney araçlarının bellek ölçümleri üretim uygulamasının eksiksiz canlı kaynak izlemesi değildir. Masaüstü başlatıcı hâlâ bilinmeyen host metrikleriyle ihtiyatlı resource governor kurar.
- GitGuardian olayının resmî dosya/satır eşleşmesi ve kapanışı doğrulanmamıştır. Yerel secret taraması bu olayı kapatmaz.

## Testler nasıl okunmalı?

| Kanıt türü | Neyi gösterir? | Neyi göstermez? |
|---|---|---|
| Pure/mock/SQLite/dosya testleri | Sözleşme, gate, kalıcılık, redaksiyon ve kontrollü hata yolları | Gerçek model, tarayıcı, Kali veya paketli GUI başarısı |
| Gerçek localhost Browser/alıcı sayaçları | Belirtilen izinli/engellenen isteklerin alıcıya ulaşıp ulaşmaması | Dış hedef yetkisi veya native sohbet kabulü |
| Gerçek Kali/API kabulü | Guest kimliği, canlı gönderim kararı ve dar yerel araç yolu | Aynı akışın GUI'de tamamlandığı |
| Native NovaAcceptance | Belirtilen paket/profilde sohbetten sonuca ve geçmişe dönüş | Sonraki kaynak değişikliklerinin o pakete girdiği veya her makinede taşınabilirlik |
| Model değerlendirmesi | Belirli veri/sözleşme/model/runtime koşulundaki ölçüm | Genel araştırma yeterliliği, bulgu doğruluğu veya yürütme yetkisi |

Eski test sayıları toplanmaz. Atlanan, kaynak nedeniyle durdurulan veya henüz çalıştırılmamış testler başarı değildir. Geçmiş tam regresyon sonucu sonradan eklenen değişikliklerin kabulü sayılamaz; tarih, kaynak/paket kimliği ve kanıt türü birlikte okunmalıdır.

Geliştirici test bağımlılığı bugbounty_ai/requirements-dev.txt içindedir. Örneğin yalnız dosya yayımı değişikliğini inceleyen hedefli testler depo kökünden çalıştırılabilir:

~~~sh
.venv/bin/python -m pip install -r bugbounty_ai/requirements-dev.txt
.venv/bin/python -m pytest -q bugbounty_ai/tests/test_claim_evidence_v2_offline.py bugbounty_ai/tests/test_private_record_blind_eval_offline.py
~~~

Bu hedefli testler kör değerlendirme ve kanıt rollerini sınar. Canlı testlerin opt-in ve altyapı koşulları dosyalarına özgüdür. Gerçek kabul, izole DB/control ve sahip olunan hedeflerle sınırlıdır. Kullanıcı verileri, emergency kayıtları veya mevcut Burp süreçleri test temizliğine dahil edilmez.

## Kaynak haritası ve belge önceliği

- [Masaüstü tanımı](package.json), [Tauri ayarı](src-tauri/tauri.conf.json), [motor açılışı](src-tauri/src/backend.rs)
- [TaskService](bugbounty_ai/app/task_service.py), [hesap araştırması](bugbounty_ai/app/account_research.py), [rapor/export](bugbounty_ai/app/research_report.py)
- [SQLite sohbet geçmişi](bugbounty_ai/persistence/chat.py), [gönderim denetimi](bugbounty_ai/tools/network_request_guard.py), [politika derleme](bugbounty_ai/scope/rules_compiler.py)
- [Ürün gereksinimleri](docs/PRODUCT_REQUIREMENTS.md), [hesap sözleşmesi](docs/ACCOUNT_BOUNDARY.md), [izole kabul](docs/ACCEPTANCE_ISOLATION.md)
- [Devir kaydı](docs/CODEX_HANDOFF.md): en yeni kayıt üsttedir; belirli özellik için sonraki kabul/düzeltme, önceki ara kaydı daraltabilir.

CLAUDE.md'nin Phase 3e/LAB-only durum bölümleri ve bazı eski teknik belgelerin başlangıç paragrafları tarihsel sınırları anlatır. Bunlar güncel Kali yollarının yokluğu şeklinde okunmamalıdır; güvenlik ilkeleri ise korunur. Aynı şekilde bir belgenin sonraki ekindeki “uygulandı” ifadesi, ilgili native kabul veya kurulu paket güncellemesi olmadan “güncel pakette doğrulandı” anlamına gelmez. Bu README değişikliği diğer belgeleri veya uygulamayı değiştirmez.
