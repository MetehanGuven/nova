# Yerel iki hesaplı nesne erişimi

Destek: tek kullanıcıya ait HTTP `127.0.0.1:port` origin, tek açık nesne,
iki ayrı bearer test oturumu, JSON kimlik/nesne yanıtları. Genel IDOR taraması,
nesne sayımı, login otomasyonu ve dış hedef yürütmesi yoktur.

Operatör izole profilin `control/account-boundary.json` dosyasını aynı kullanıcı
sahipliğinde, normal dosya ve `0600` izinle hazırlar. Sohbete oturum bilgisi yazılmaz.
Dosya iki bölüm taşır:

- `contract`: `version` (1), `source_url`, `identity_url`, `object_url`, `public_url`,
  `identity_pointer`, `record_pointer` (JSON Pointer), `owner_subject_sha256`,
  `other_subject_sha256`, `record_sha256`, `access` (`owner_only` veya `shared`).
- `credentials`: `owner` ve `other` için farklı, geçici test oturumları. Yalnız
  bellekte kullanılır; politika, sohbet, audit, kanıt ve rapora aktarılmaz.

Digest, `account_contract.digest` ile anahtarları sıralı, kompakt UTF-8 JSON'dan
hesaplanır. Kimlik digest'leri, identity_pointer ile seçilen JSON değerlerinin;
kayıt digest'i, record_pointer ile seçilen beklenen özel verinin digest'idir.
Bu beklenen değerler hedefin iddiasından otomatik öğrenilmez; operatörün sahiplik
sözleşmesidir. Resmî owned program belgesinde `Account boundary contract SHA256:`
satırı public `contract` digest'ini vermeli; üç URL de açık kapsam içinde olmalıdır.
Belge tek başına oturum sağlamaz veya araştırma başlatmaz. Sohbette öneri ve açık
insan onayı zorunludur. Eksik/uyuşmayan sözleşmede Nova açıklama ister.

Sekiz GET: sahip kimliği, sahip nesnesi, anonim nesne, açık kontrol, diğer hesap
kimliği/nesnesi ve yeni profilde diğer kimlik/nesne tekrarı. Dört ayrı Chrome
profili kullanılır. Her gönderimde kaynak revizyonu, güncel politika/onay, kapsam,
metot, sözleşme, bütçe ve STOP/EMERGENCY kontrol edilir. Her deneyin kalıcı tek
isteklik bütçesi atomik rezervasyonda tüketilir; retry/redirect yoktur. Yetki
kararı ile ilk bayt arasındaki yarış sıfır değildir. Gönderilmiş trafik geri alınmaz.

Hedef çerezleri her bacak öncesi temizlenip doğrulanır; bu JSON yeteneğinde sayfa
scriptleri kapalıdır. Diğer kimlik doğrulanamazsa nesne isteği gönderilmez.
CONFIRMED yalnız kaynağa bağlı owner_only modeli, ayrı doğrulanmış kimlikler,
anonim ret/açık kontrol, sahip kayıt digest'i, yeni profilde tekrar, bütünlüğü
korunan sekiz gözlem/kanıt ve ayrı profil makbuzları birlikte doğrulanınca mümkündür.
Paylaşılan, değişken veya eksik kanıt INCONCLUSIVE kalır. Rapor zamanında proof
tekrar kontrol edilir. Bu sınırlı sözleşme gerçek program etkisi iddiası değildir.

Yerel kabul aracı: `python -m tools.owned_account_fixture ROOT CONTROL_DIR`
(`--variant vulnerable|fixed|shared|invalid|mixed|redirect|changing|anonymous|reflect`,
`--shape ledger|documents`). Araç rastgele test oturumlarını özel dosyaya yazar,
yalnız program/target URL'sini ve sır içermeyen alıcı sayaçlarını gösterir.
Üretilen program URL'si Nova sohbetine verilir. Araç motorun üretim yürütme
bağımlılığı değildir; görev kodu belirli yol veya sentetik içerik işaretini aramaz.

Yeniden başlatma RUNNING işi otomatik sürdürmez; eski öneri tekrar yürütülmez.
Geçmiş raporlar SQLite'dan gelir. Yeni iş için sözleşme, oturumlar, kaynak ve yeni
onay gerekir. Dosyanın kaldırılması veya değişmesi sonraki gönderimleri durdurur.

Ham kimlik/özel kayıt JSON içeriği Browser sınırından çıkmaz; yalnız seçilen
kimlik ve kayıt digest’leri, HTTP durumu, URL ve bütünlük bağlantıları saklanır.
Hedefin yansıttığı oturum değerleri ve sayfa başlığı rapora taşınmaz.

## Kali sözleşmesi ve ret semantiği (v2)

Mac v1 korunur. Kali için public sözleşme `version: 2`, `environment: KALI`
alanlarını içerir; yeni hash resmî owned kaynakta ve insan önerisinde onaylanır.
Kaynak belgesi Mac loopback'te, üç hedef URL Kali loopback'tedir. V1/KALI veya
v2/Mac uyuşmazlığında yürütme yok; Mac/Burp fallback yok.

Hesap girdisi güvenilir supervisor kanalıyla yalnız ilgili job'ın 0600 bootstrap
alanına gider, worker belleğe aldıktan sonra dosyayı siler. Guest ham JSON yerine
ortak `guest/account_evidence.py` digest sözleşmesini döndürür; aynı `assess` ve
host FindingGate yeniden kullanılır. Dört ayrı özel profil, sekiz ayrı worker/job;
her bacak bearer bağlamını yeniden uygular, cookie/cache/script/redirect kapalıdır.
Chromium incognito kullanır; eski oturumun sayfa/cookie geri yüklemesi istenmez.

Kampanya onayı compiled policy'nin insan onayı, attestation, sürüm ve kaynak
hash'ine bağlıdır. `approvals` tablosu ayrı session/experiment onaylarıdır.
`deny()` aynı anahtardaki GRANTED/CONSUMED kaydı DENIED yapar veya kayıt yoksa
ilgili deney için yeni kalıcı veto oluşturur. Bu veto başlangıçtaki
`requires_approval` değerinden bağımsızdır. Kayıt yokluğu onay gerekmeyen deneyi
engellemez; başka deneyin reddi bu deneye uygulanmaz. Tüm kampanyayı iptal etmek
mevcut politika lifecycle/STOP yoludur; bir bacağın reddi kampanya onay kaydı
olarak yorumlanmaz. Çalışan hesap döngüsü reddedilen bacakta durur.

İzin, bütçe ve kalıcı tüketim host transaction'ında birlikte karara bağlanır.
Karar tüketildikten sonra iptalin ilk baytı durdurduğu iddia edilmez. Chrome
kapanana kadar Fetch bağlantısı korunur; kapanışla geç kararın continuation'ı
aynı kilitte denetlenir. Gönderim devri başladıysa hata UNKNOWN kalır; otomatik
retry yok. Aktivasyon beklemesi send izni değildir; TTL/500 ms değiştirilmez.

## Görüntüsüz Kali araştırması

`HEADLESS_RESEARCH_V1` v2/v3 KALI hesap araştırmasının açık çalışma modudur.
Sunucu önerisi/execute isteği aynı modu taşır; eski, eksik veya farklı mod
reddedilir. Derlenmiş politika `execution_constraints` hash'ine ortam, mod ve
capability bağlanır; her gönderimde bu bağ ve kalıcı insan attestation'ı
kontrol edilir. Viewer-ready/ack üretilmez. Viewer açılması/kapanması bu modun
gönderim yetkisi değildir; IP/terminal sözleşmesi değiştirilmez.

Rapor `research-report-v1`, export `research-export-v1` sözleşmesidir.
`POST /api/task/export` task + conversation + project ilişkisini denetleyip
yalnız kayıtlı, bitmiş raporu okur; kaynak edinimi veya araştırma başlatmaz.
Markdown/JSON özel profilin exports dizinine 0600 yazılır. CONSUMED sayısı
alıcı sayısı değildir; bilinmeyen teslim, süre veya model maliyeti uydurulmaz.

## Yanıttan öğrenilen dar sahiplik sözleşmesi (v3/KALI)

V1/v2 uyumluluğu korunur. V3 özel dosyada `owner_subject_sha256`,
`other_subject_sha256`, `record_sha256` ve operatörün `access` beyanını istemez.
Bunun yerine kaynak/onay hash'ine bağlı şu JSON Pointer eşlemeleri gerekir:

- `identity_pointer`: boş olmayan skaler hesap kimliği.
- `authenticated_pointer`: kimlik yanıtında gerçek boolean `true`.
- `record_pointer`: okunacak tek nesne (JSON object).
- `record_owner_pointer`: seçilen nesnenin içinde hesap kimliğiyle eşleşen sahip.
- `record_private_pointer`: aynı nesnenin içinde gerçek boolean `true` olan
  özel erişim alanı. Paylaşılan/eksik/yanlış tipte veri doğrulanmış bulgu olmaz.

Bu anlamları sağlamayan uygulama yanıtına tahmini eşleme uygulanmaz. Alanlar
farklı, non-root ve sahiplik/özel erişim alanları nesnenin altında olmalıdır.
Üç açık URL, iki ayrı özel Bearer oturumu, KALI ortamı ve resmî owned kaynakta
public sözleşmenin hash'i hâlâ gereklidir. Import yine doğrulama değildir.

Sekiz bacağın sahibi/diğer/bağımsız tekrar kimlikleri gerçek yanıttan öğrenilir;
ikinci hesap sahibiyle aynıysa veya tekrarda değişmişse nesne bacağı başlamaz.
Sahiplik ve özel erişim ilişkisi, anonim ret, açık kontrol, aynı nesnenin farklı
hesapla okunması ve bağımsız tekrar birlikte mevcut ortak `assess`/FindingGate'den
geçer. Guest yalnız digest'ler ve iki boolean döndürür; ham kayıt/kimlik çıkmaz.
Öğrenilen hash'ler onaylanmış sözleşmeyi değiştirmez veya yeni hedef izni yaratmaz.

Dar sınır: ayrı nesne listesi keşfi ve öğrenme sonrası ikinci bir araştırma
onayı henüz yok; mevcut açık onay sekiz bacaklı kontrolün tamamını kapsar.
JSON/Bearer, kapalı script/cache, temiz owned profil sınırı devam eder. Genel
cookie-login, logout, storage/service-worker davranışı veya ikinci browser
motoru bu sürümde kanıtlanmış değildir.

## V3: ayrı öğrenme ve araştırma onayı (2026-10-13)

V3/KALI ilk önerisi yalnız owner identity/object ve other identity için üç GET
öğrenmesine izin verir. Kaynak bağlı özel nesne ilişkisi ve ayrı kimlikler
kurulamazsa araştırma açılmaz; öğrenme bulgu değildir. Aynı sohbette yeni
öneri ve ayrı onayla mevcut sekiz GET araştırması yapılır. Her iki aşama aynı
kalıcı program/origin kotasını tüketir (normal toplam 11); yeni onay kota yaratmaz.

Makbuz kaynak/sözleşme ve özel girdi dosyasının sürümüne, kalıcı audit kaydına ve
üç artifact bütünlüğüne bağlıdır. Öğrenme oturumunun durması veya kalıcı reddi
makbuzu geçersiz kılar. Araştırmada kimlik/nesne özeti öğrenilen kanıttan saparsa
durulur; eski onay genişletilmez. Ham kimlik/nesne içeriği ve oturum sırları
makbuzda yoktur. `research_session_ref` operasyonel DB bağıdır, authentication
session token değildir; genel secret redactor korunur.

Üç URL ve JSON alan eşlemeleri hâlâ açıkça sağlanır. Bu aşama nesne keşfi, genel
login onboarding'i veya otonom hipotez planlayıcısı değildir. Native kabul durumu
ve canlı sayaç kanıtları CODEX_HANDOFF başında tutulur.
