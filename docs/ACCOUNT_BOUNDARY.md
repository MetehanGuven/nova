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
