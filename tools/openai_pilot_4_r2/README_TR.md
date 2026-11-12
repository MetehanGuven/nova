# Dört çağrılık OpenAI pilotu — ayrı r2 teşhis düzeltmesi

6 Kasım 2026. Özgün paket ve başarısız live dizini korunur. r2 bu tur çalıştırılmadı. Model `gpt-6.1-sol`, sabit sıra teknik kontrol → J01 → E02 → E04.
J01 seçimi ve tarihsel kaynağı `SELECTION.json` içinde. Seçim yeni model yanıtı
alınmadan yapıldı. Önceki GPT-OSS 7/9 ve App1 1/4 skorları ayrı kalır.

## Kaynak ve taşıma

`inputs.json` yalnız istek verisini içerir. Üç kanıt vakasının anlam talimatı,
user metni ve JSON şeması A100 kaynağıyla aynıdır. System, Responses developer
rolüne taşınır. `messages/response_format` yerine `input/text.format` kullanılır.
`uniqueItems` özgün şema dosyasında ve yerel doğrulamada korunur. OpenAI taşıma şemasından yalnız `properties.evidence_ids.uniqueItems` çıkarılır. Token sayımı ve üretim aynı uyarlanmış şemayı kullanır. Yinelenen kanıt ID’leri yerelde yine reddedilir. Başka şema alanı değiştirilmez. Gold ve tarihsel model yanıtları istek oluşturucuya verilmez.

Sabit ayarlar `reasoning.effort=medium`, `max_output_tokens=8192`,
`service_tier=default`, `store=false`, `stream=false`, `truncation=disabled`,
`prompt_cache_options={mode:implicit,ttl:30m}`. Her istekte yeni developer/user
bağlamı vardır. Önceki response ID veya konuşma durumu taşınmaz. GPT-6.1 Sol'un
medium reasoning kipinde temperature/top_p/seed gönderilmez. Bu yeni API deneyi,
GPT-OSS ayarlarının birebir tekrarı sayılmaz.

## Bütçe ve duruş

Üretim öncesi dört tam istek için resmî input-token sayım uç noktası kullanılır.
Bu dört metadata isteği üretim çağrısı değildir. Sayım metin, roller ve şemayı
birlikte içerir. Eksik/başarısız sayımda üretim başlamaz. Çıktı sınırı düşünme ve
nihai çıktı toplamına uygulanır. 8192 bu $1 pilotunun seçilmiş tavanıdır,
her cevabın tamamlanmasını garanti etmez.

Standart kısa-bağlam fiyatları, milyon token başına giriş $2, cache-read $0,10,
30 dakika cache-write $2,50, çıktı $10. Cache-write, normal giriş ücretine eklenen
bir ücret değildir. Ayrık token kategorileriyle hesap yapılır. Yazım kategorisi
eksikse gerçekleşmiş fatura uydurulmaz, kullanım kaynaklı üst sınır raporlanır.

Her çağrı için en çok 16000 girdi tokeni ve 8192 çıktı tokeni rezervasyonu vardır.
En pahalı izinli giriş kategorisiyle tavan
`4 × (16000 × $2,50 + 8192 × $10) / 1000000 = $0,48768`.
Bu, vergi/kur veya sağlayıcı faturasının doğrulanması değildir. $1 toplam sınırı
ve yaklaşık $0,51232 pay korunur. Gerçek token sayısı ve kullanım ücreti ancak
canlı kayıttan ölçülür. Dört isteğin rezervasyonu başta birlikte kontrol edilir.

Çağrı başına 120 saniye gerçek istemci son tarihi kullanılır. Bu süre sunucu
üretimini veya ücreti kesin olarak durdurmaz. Timeout/belirsiz gönderim için aynı
istek tekrar gönderilmez. stdlib HTTP kullanılır, SDK retry yoktur. HTTP kimlik,
kota, erişim/politika hatası, refusal, timeout, kesilme, boş/geçersiz final veya
teknik kontrol hatası kalan üretimleri durdurur. Teknik olarak geçerli yanlış
karar kalan bağımsız vakaları engellemez. Model değişikliği/fallback yok.

## Yerel doğrulama ve anahtar

Proje kökünde aşağıdaki komut yalnız çevrimdışı doğrular.

```sh
python3 -B -m tools.openai_pilot_4_r2.pilot check
python3 -B -m unittest -v tools.openai_pilot_4_r2.test_pilot
```

Mevcut credential helper yalnız `OPENAI_API_KEY` süreç ortamını kullanıyor.
Hazırlık sırasında bu değişken tanımlı değildi. Anahtarı sohbet, dosya, repo veya
komut satırı argümanına koymayın. Aşağıdaki yerel terminal komutu anahtarı
göstermeden okur, yalnız bu sürecin ortamında tutar ve izinli pilotu çalıştırır.

```sh
cd /Users/metehanguven/Desktop/bbai_project
python3 -B - <<'PY'
import getpass
import os
import runpy
import sys
os.environ['OPENAI_API_KEY'] = getpass.getpass('OpenAI API anahtarı (gizli): ')
sys.argv = ['pilot', 'live']
runpy.run_module('tools.openai_pilot_4_r2.pilot', run_name='__main__')
PY
```

Varsa mevcut `OPENAI_API_KEY` ile doğrudan
`python3 -B -m tools.openai_pilot_4_r2.pilot live` kullanılabilir. Özel API base URL
kabul edilmez. Uygulama paketlemesi veya üretim provider ayarları kullanılmaz.
Model erişimi ve API kotası henüz doğrulanmadı. ChatGPT aboneliğiyle API
faturalaması ayrı değerlendirilmelidir.

## Kayıt ve inceleme

Canlı sonuç dizini `docs/OPENAI_PILOT_4/live-r2`. İlk yaratma tek kullanımlık kilittir.
Mevcut dizin, çökme veya belirsiz gönderim sonrası açılmaz. Dizini silip yeniden
denemeyin. Her gönderim öncesi kalıcı journal kaydı fsync edilir. Hash zinciri,
istek/yanıt hash'i, provider model kimliği, süre, token kullanımı ve bitiş durumu
kaydedilir. Gerçek credential redakte edilir. Redaksiyon varsa kaydedilmiş JSON
üzerinden özgün ham yanıt hash'i yeniden üretilemez.

Şema, karakter sınırı ve kanıt ID üyeliği teknik kontroldür. Karar/hipotez
etiketleri yerelde gold ile kıyaslanır. Gerekçe ve atıfların anlam desteği ayrı
AI incelemesi gerektirir. İnsan uzman incelemesi PENDING. Başarılı teknik yanıt,
genel araştırma yeterliliği değildir. Bu pilotta araç ve hedef isteği yürütülmez.

## Resmî dayanaklar

- [Model kimliği, API ve fiyat](https://developers.openai.com/api/docs/models/gpt-6.1-sol)
- [Responses yapılandırılmış çıktı](https://developers.openai.com/api/docs/guides/structured-outputs)
- [GPT-6 parametre uyumu](https://developers.openai.com/api/docs/guides/latest-model?model=gpt-6.1-sol)
- [Tam istek token sayımı](https://developers.openai.com/api/docs/guides/token-counting)
- [Düşünme dahil çıktı sınırı](https://developers.openai.com/api/docs/guides/reasoning)
- [Cache-write ücretinin uygulanması](https://developers.openai.com/api/docs/guides/prompt-caching)

## r2 değişikliği ve geçmiş kayıt bağı

Özgün koşuda teknik kontrolün token sayımı başarılı oldu, J01 token sayımı HTTP
400 verdi. İki metadata isteği ve sıfır üretim girişimi journal’dan doğrulandı.
Özgün transport hata gövdesini ve başarısız isteğin request ID’sini attığı için
o koşunun provider message/type/code/param alanları kurtarılamıyor. Kullanım
ve fatura bilinmiyor.

OpenAI’nin şema üretme belgesi uniqueItems’ı desteklenmeyen anahtarlar arasında
listeliyor. Bu, istekteki somut bir uyum sorunudur. Kaybolan hata gövdesi
yüzünden tarihsel 400’ün kesin nedeni olarak kanıtlanamaz.
[Resmî şema belgesi](https://developers.openai.com/api/docs/guides/prompt-generation)

Yeni transport HTTPError’da en çok 65537 byte okur. Hata gövdesinin hash’i,
standart error içindeki message/type/code/param ve x-request-id redakte edilerek
journal’a yazılır. Oversize veya JSON olmayan gövdeden hata nedeni uydurulmaz.
Ham hata metninin tamamı ve yetkilendirme header’ı kaydedilmez.

Yeni canlı dizin sabit live-r2’dir. r2 eski journal hash’ini doğrular, eski
journal’da bir üretim girişimi varsa başlamaz ve kendi dizini varsa yeniden
çalışmaz. Bu mekanizma ilk başarısız koşuyu yeniden açmaz. Bu turda sonraki
çalıştırma izni kullanılmadı; yeni API isteği yapılmadı.
