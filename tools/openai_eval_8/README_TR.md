# Sekiz yeni sentetik kanıt vakası — çevrimdışı hazırlık

Model: `gpt-6.1-sol`; Responses API. Bu paket Nova'ya bağlı değildir ve
hiçbir araç/HTTP hedef isteği yürütmez. Bu hazırlıkta API çağrısı yapılmadı.
Sekiz üretim çağrısı planlanır; teknik engelde durulduğunda eksik set tamamlanmış
sayılmaz. Ayrı nötr kontrol veya dokuzuncu çağrı yoktur.

## Dosyalar ve değişmeyen sözleşme

- `inputs.json`: yalnız model girdileri, nötr vaka kimlikleri ve özgün yerel şema.
- `expectations.json`: olgulardan elle çıkarılmış AI beklentileri ve gerekçeleri;
  gönderilen isteklerde kullanılmaz. Guard/adayıcıdan türetilmedi.
- `RUBRIC.json`: etiket, gerekçe, atıf, doğru bilgi talebi ve hata ölçütleri.
- `SETTINGS.json`, `FREEZE.json`, `MANIFEST.json`: sıra, fiyat, ayarlar,
  kanonik tam istek hash'leri, girdi/gold/rubrik ve kaynak dosya kimlikleri.
- `GOLD_AUDIT_TR.md`: çağrı öncesi AI sözleşme incelemesi; insan uzman PENDING.

System talimatı r2 E02/E04'teki genişletilmiş metinle byte-byte aynıdır;
J01'deki kısa sürümle karıştırılmaz. Tüm yeni vakalar bu tek system'i kullanır.
Sunum r2'nin typed gözlemler + açık bağlardan yeniden ifade edilen joined
satırlar biçimidir; aday listesi yoktur. Rol system→developer ve wire şemadan
`uniqueItems` kaldırılması aynen r2 adaptasyonudur; yerel özgün şema benzersiz
kanıt ID'si, enum ve 160 karakter sınırlarını korur. Tek cümle olma şartı ayrıca
AI anlam incelemesinde kontrol edilir; etiket doğruluğu bunu kanıtlamaz.

## Sekiz vakanın kapsamı — bu tablo modele gönderilmez

| Kimlik | Kapsam |
|---|---|
| V01 | Zamanı, tam içeriği ve kimlik/istek bağı açık okuma; kaynaklı yasak |
| V02 | V01 ile aynı gözlemler; yalnız o okumaya uygulanabilir paylaşım izni değişir |
| V03 | Bağlı istekte tam kayıt dönmediği gözlenmiş; başka hesabın başka kaydı ilgisiz |
| V04 | İki profil aynı sahibin kimliği; ayrı hesabın farklı nesne okuması seçili kayıt değildir |
| V05 | Aynı okuma anında eşit yetkili iki kural çatışır; eski izin o anda geçersizdir |
| V06 | Seçili kayıt başka session'da dönmüş; bilinen kimlik bağı yalnız farklı kayda aittir |
| V07 | V03 ile aynı olgular; tek değişken, tam kayıt dönüşünün bilinmiyor olması |
| V08 | Seçili kayıt yalnız kapsamı açık önizleme; izinli farklı ekin tam okunması ilgisiz |

V01/V02 karşıt çiftinde yalnız kaynaklı permission alanı değişir. V03/V07'de
yalnız seçili yanıtın record_present gözlemi değişir; joined görünüm aynı olguyu
yeniden ifade eder. Diğer alanlar aynı tutulur. Yeni set yalnız eski ID'leri
değiştirmemiştir: zaman aralığı/iptal, aynı öznenin iki profili, başka nesneye
bağlı kimlik, geçersiz tarihli kural ve önizleme/ek ayrımı kullanılmıştır.
Bu AI tarafından hazırlanmış geliştirme setidir; kör/insan onaylı benchmark
veya eğitim verisinden bağımsızlık garantisi değildir.

## Sabit sınırlar ve bütçe

- Sıra V01…V08; her çağrı bağımsız developer/user bağlamında, tek kez.
- Aynı r2 model/payload: reasoning=`medium`, çıktı düşünme dahil **8192**,
  sayılmış girdi en çok **16000** token, default servis katmanı, store/stream
  kapalı, truncation disabled, implicit 30m cache. Seed/temperature/top_p
  eklenmez; r2'de de bunlar yoktu. Model kimliği yanıttan kontrol edilir.
- Önce sekiz `/responses/input_tokens` isteği ayrı journallanır. Hepsi kabul
  edilmeden üretim yoktur. En çok **8 metadata + 8 üretim** isteği; retry,
  model fallback ve yeniden başlatmayla gönderim yoktur.
- İstek başına istemci deadline **120 saniye**. Üretim deadline toplamı en çok
  16 dakika, metadata ile tüm HTTP deadline toplamı en çok 32 dakikadır;
  yerel dosya işleri buna dahil değildir. İstemci timeout'u sunucudaki üretimi
  veya faturayı kesin durdurmaz. Belirsiz gönderim tekrar edilmez.
- 6 Kasım 2026 resmî [model fiyatı](https://developers.openai.com/api/docs/models/gpt-6.1-sol):
  1M başına normal girdi $2, cached $0,10, 30m cache-write $2,50, çıktı $10.
  [Cache yazımı](https://developers.openai.com/api/docs/guides/prompt-caching)
  aynı token için normal girdi ücretinin yerine geçer; ikisi toplanmaz.
- Muhafazakâr rezerv: `8 × (16000 × $2.50 + 8192 × $10) / 1e6`
  = **$0,97536**, $1 tavanına karşı **$0,02464** pay. Her girdi tokeninin
  pahalı 30m write olması ve bütün çıktı rezervinin kullanılması varsayılır.
  Gerçek sayım üzerinden rezerv de yeniden kontrol edilir; sınır aşımında
  üretim başlamaz. Cache indirimi veya kısa cevap geleceği varsayılmaz.
- Kullanım detaylarından maliyet ayrıca hesaplanır; düşünme tokeni zaten
  çıktı sayısına dahildir. Kategori bilgisi eksikse üst sınır kaydedilir.
  Bu **üretim token maliyeti rezervidir**; vergi/kur/sağlayıcı faturası veya
  hesap genelindeki harcama limiti değildir. Metadata istekleri ayrı sayılır;
  sağlayıcı faturası ve varsa metadata ücretleri bağımsız doğrulanmış değildir.
  API kullanımı ChatGPT/Codex aboneliğinden ayrı ücretlendirilir.

## Tek çalıştırma komutu — bu hazırlık turunda çalıştırılmadı

Mac Terminal'de, canlı denemeyi başlatmaya karar verdiğinde:

```sh
cd /Users/metehanguven/Desktop/bbai_project && python3 -B -m tools.openai_eval_8.pilot live --prompt-key
```

Anahtar gizli terminal girişiyle yalnız bu Python sürecinin ortamına alınır;
transport anahtarı yalnız `OPENAI_API_KEY` süreç ortamından okur. Zaten ortamda
varsa yeniden sorulmaz. Anahtarı komut satırına, sohbete veya dosyaya koyma.
Gizli giriş mümkün değilse görünür girişe düşmek yerine durur.

Sonuç dizini: `/Users/metehanguven/Desktop/bbai_project/docs/OPENAI_EVAL_8/live-01`.
Bu dizin hazırlıkta **oluşturulmaz**; ilk çalıştırmanın atomik dizin oluşturması
tek kullanımlık kilittir. Bir kez varsa yeniden gönderim/resume reddedilir.
Başarısız koşuyu silip aynı dizinde tekrar deneme. Hash kontrolü ve anahtar
koşulu sağlanmadan üretim yoktur; model erişimi bu hazırlıkta sınanmadı.

Yalnız çevrimdışı kontrol: `python3 -B -m tools.openai_eval_8.pilot check`.

## Kayıt ve yorum

`events.jsonl` fsync/hash zincirli olarak metadata ve üretim girişimlerini
**gönderimden önce**, istek/yanıt nesnelerini ve kanonik hash'lerini, provider
request ID'sini, ham HTTP byte hash'ini, süre/kullanım/maliyet ve duruşu kaydeder.
HTTP ham byte dizisi saklanmadığından byte hash'i sonradan yeniden üretilemez;
saklanan JSON'un kanonik hash'i doğrulanabilir. Anahtar hata kayıtlarından da
redakte edilir. Kaydedilen yanıt yerel doğrulamadan geçmeden düzeltilmez.

HTTP/auth/kota/refusal/timeout/kesilme/şema/kimlik/bütçe/bütünlük hatasında kalan
çağrılar durur. Tamamlanmış yanlış anlam yanıtı diğer bağımsız vakaları durdurmaz.
Eksik vakalar başarı değildir. Yanlış ret, desteksiz POSSIBLE, gereksiz çekimserlik
ve yanlış STOP/REQUEST_DETAILS etiketleri ayrı kaydedilir; gerekçedeki ek iddialar
da sonraki AI incelemesinde ayrıca kontrol edilir.

Normal bitiş **COMPLETED_SEMANTIC_REVIEW_PENDING**'dir: otomatik etiket eşleşmesi
tam başarı değildir. Tam başarı için 8/8 teknik geçerlilik, karar+hipotez,
destekli gerekçe/atıf ve uygun ek bilgi beyanı gerekir. Tam başarı dahi yalnız
ayrı sınırlı lab denemesini değerlendirme gerekçesidir. Nova entegrasyonu,
otonom araştırma veya genel yeterlilik kanıtı değildir. Eski GPT-OSS 7/9,
App1 1/4 ve r2'nin bilinen 3/3 sonucu ayrı kalır. İnsan uzman PENDING.
