# İlk OpenAI pilotu — HTTP 400 çevrimdışı teşhisi

6 Kasım 2026. Journal hash zinciri doğrulandı. Kaynak paketin kanonik manifest
kimliği koşudaki aa64e91a407b01bf12f380b5189521af53e072a42ff44ad8468ba600c52154ab
ile eşleşiyor. İki token-sayım isteğinin hash'i mevcut girdi ve adapterden aynı
şekilde yeniden üretildi. API veya model isteği bu incelemede gönderilmedi.

| Aşama | Journal kanıtı | Sonuç |
|---|---|---|
| Teknik kontrolün token sayımı | input_count_attempt → input_count | Başarılı, 70 token |
| J01 token sayımı | input_count_attempt → stopped HTTP_400 | Başarısız |
| Üretim | model_attempt veya model_response yok | 0 üretim girişimi |

Toplam **2 metadata girişimi**, bunların 1'i başarılı yanıtla kaydedilmiş ve
diğeri HTTP 400 ile sonlanmış. results=[] bu sayımların dayanağı değildir.
Ücret/kullanım kaydı bulunmadığından gerçek maliyet **bilinmiyor**.

Özgün HTTPError handler hata gövdesini ve hata yanıtının header'larını atıyordu.
Bu yüzden başarısız isteğin message/type/code/param ve request ID'si mevcut
dosyalarda yok. Bunlar çevrimdışı olarak kurtarılamıyor. Başarılı sayımın request
ID'si req_425122f66a4d47da9ff524f4226efd89; bu kimlik 400'ün kimliği değildir.
İlk HTTP 400'ün sağlayıcı tarafından belirtilen kesin nedeni bilinmiyor.

## Belgelenmiş uyumsuzluk ve ayrı r2 düzeltmesi

J01/E02/E04 şemalarındaki evidence_ids.uniqueItems, OpenAI'nin şema üretme
belgesinde desteklenmeyen array anahtarları arasında. Bu alanın isteklerde
bulunması somut uyum sorunudur. Hata gövdesi bulunmadığı için tarihsel 400'ü
kesin olarak açıklamaz.
[Resmî kaynak](https://developers.openai.com/api/docs/guides/prompt-generation)

tools/openai_pilot_4_r2/ ayrı kopyasında yalnız API taşıma şemasından bu alan
çıkarıldı. Özgün girdiler/şema dosyası ve gold byte-byte aynı. Yerel validator
yinelenen kanıt ID'lerini reddetmeye devam ediyor. Model, talimat metni, süre,
çıktı tokeni ve bütçe değişmedi.

HTTP hatasında sınırlı hata gövdesi okunuyor; yalnız standart error
message/type/code/param alanları, x-request-id, gövde prefix hash'i ve
truncation durumu redakte edilerek saklanıyor. JSON olmayan/eksik gövdede
alanlar uydurulmuyor. Header'lardan yalnız request ID tutuluyor.
[OpenAI request ID rehberi](https://developers.openai.com/api/reference/python)

## Kontroller ve devam bağı

7 hedefli çevrimdışı test geçti. Bunlar hata alanlarını ve secret redaksiyonunu,
eksik/bozuk/aşırı büyük hata gövdesini, ikinci metadata isteğinde duruşu,
sıfır üretimi, retry yasağını, taşıma şemasındaki tek farkı ve yerel duplicate
ID reddini kapsıyor. Canlı şema kabulü bu testlerle doğrulanmış sayılmıyor.

Özgün live/events.jsonl SHA-256
7b93f8783841720eccd7d6eec86adc2ea2f0392b7e416af5f33f30786ddc485f.
Eski paket, journal ve kilit korunuyor. r2 bu hash'e bağlıdır ve eski koşuda
üretim girişimi varsa başlamaz. Yeni çıktı dizini docs/OPENAI_PILOT_4/live-r2;
henüz yaratılmadı. r2 kendi dizini mevcutsa onu da açmaz/tekrarlamaz.

Sonraki tek adım, ayrı onaylı yeni koşuda r2'yi kullanmak ve başka bir HTTP
hatasında artık kaydedilen provider alanlarına göre durumu değerlendirmektir.
Bu tur bu koşu başlatılmadı. Eski sonuçlar puanlanmadı veya değiştirilmedi.
