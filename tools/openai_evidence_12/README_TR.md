# OpenAI Evidence 12 — çevrimdışı hazırlanmış sentetik değerlendirme

Model `gpt-6.1-sol`. Bu ayrı geliştirme paketi yalnız hazır, sentetik erişim kanıtlarını yorumlar. A/B/C uygulamaları, HTTP/lab eylemleri ve üretim Nova entegrasyonu içermez. Bu hazırlık turunda provider/model çağrısı veya dış hedef isteği yapılmadı.

## İçerik

- `inputs.json`: modele gönderilecek nötr Q01–Q12 girdileri, ortak r2 system talimatı ve şema.
- `expectations.json`: yalnız puanlayıcıya ait beklenen karar/hipotez, gerekçe ölçütü, kanıt ID'leri, gerekiyorsa somut bilgi talebi ve kabul edilmeyen iddialar.
- `RUBRIC.json`: teknik/etiket/anlam ayrımı ve sınırlı geçiş ölçütleri.
- `GOLD_REVIEW_TR.md`: çağrı öncesi gerekçeli AI gold incelemesi ve bağımsızlık kaydı.
- `SETTINGS.json`, `FREEZE.json`, `MANIFEST.json`: ayarlar, sabit sıra ve bütünlük kayıtları.
- `pilot.py`: r2 Responses taşımasını kullanan, varsayılanı offline olan tek kullanımlık runner.
- `test_package.py`: yalnız bu paket için ağsız sahte taşıma testleri.

## Vaka kapsamı

| Çift | Konu |
|---|---|
| Q01–Q02 | Aynı okuyucu/nesne için olay anında geçerli veya süresi bitmiş zaman damgalı grant |
| Q03–Q04 | Tam nesne yanıtının kimlik/istek bağı açık veya çözümlenmemiş |
| Q05–Q06 | Seçili kayıt gövdesi veya ayrı ilişkili child nesne |
| Q07–Q08 | Aynı tam okumada seçili nesne sahibi veya farklı principal |
| Q09–Q10 | Tam kayıt içeriği veya kapsamı açıkça sınırlanmış metadata preview |
| Q11–Q12 | Aynı olaya uygulanabilir eşit yetkili politika çatışması, resolver yok veya var |

Her girdide kimlik, nesne erişimi, ilişki ve politika kaynakları ayrı. `observed:false`, `unknown` ve `not_applicable` birbirine dönüştürülmez. `joined_observations` yalnız girdi içindeki açık bağlardan türetilir. Her çift için tek belirleyici olgu değişir; sunumdaki bağlı alanlar o olguyla tutarlıdır. Gold'un pair bilgisi, beklentileri ve rubriği hiçbir isteğe eklenmez.

## Gold incelemesi ve sınırı

Çağrı öncesi gerekçeli gold incelemesi tamamlandı: bu pakette aynı Codex AI akışı hem vaka/gold yazdı hem açık kaynak olguları ve altı çiftin tutarlılığını denetledi. **Bağımsız inceleme değildir; insan uzman incelemesi PENDING** ve yapılmış gibi sunulmaz. İnsan uzman incelemesi bu sentetik geliştirme denemesinin tek başına önkoşulu değildir. Çözülemeyen gold belirsizliği bulunan vaka dondurulamaz; incelemede böyle bir vaka kalmadı. Bu set kör veya insan doğrulamalı benchmark değildir.

## Sabit ayarlar, bağlam ve çıktı

- Tam model adı: `gpt-6.1-sol`; model adının değişmez provider revision'ını pinlediği iddia edilmez.
- Ortak r2 system talimatı/şema ve Responses structured-output taşıması kullanılır. `system` → `developer` rol uyarlaması ve yalnız wire şemasından `evidence_ids.uniqueItems` kaldırılması r2'yle aynıdır; özgün şema/benzersizlik kontrolü yerelde kalır. Gerekçe/etiket düzeltme, retry, fallback ve resume yoktur.
- Her vaka bağımsız developer/user bağlamı. Orta reasoning; temperature/top_p/seed gönderilmez. Bu değerler sonuç sonrası değiştirilemez.
- Resmî model belgesi 1,050,000 context ve 128,000 output üst sınırı bildirir. Bu paketin sabit pratik sınırları istek başına 12,000 input ve reasoning dahil 4,096 output tokenidir. Girdiler yaklaşık 8–9 KB JSON user metni artı system/şemadır; tahmini byte/karakter sayısı token sayısı kabul edilmez. Her 12 tam Responses isteği, ilk üretimden önce `/responses/input_tokens` üzerinden sayılır; herhangi biri 12,000'i aşarsa üretim başlamaz. Bu toplam 16,096 input+output rezervi yayımlanmış context sınırının çok altındadır.
- 4,096 output tavanı kompakt, alanları kısa JSON finali yanında orta reasoning için headroom bırakmak amacıyla seçildi; yeterliliği canlı kullanımla ölçülmedi ve tamamlanma garantisi değildir. Tavan aşımı/kesilme teknik eksikliktir; anlam hatası diye puanlanmaz. Tavan sonuç görüldükten sonra düşürülmez/yükseltilmez.
- Her metadata sayımı ve her üretim isteği için istemci timeout'u 120 sn. Timeout, sağlayıcı üretimini veya faturayı kesin durdurduğu anlamına gelmez. Tek kullanımlık sonuç dizini ve gönderim öncesi fsync'li journal belirsiz gönderimi tekrar ettirmez.

## Token rezervi ve resmi fiyat dayanağı

Resmî fiyat sayfası 6 Kasım 2026 kontrolünde standart gpt-6.1-sol için $2/M uncached input, $0.10/M cached input, $2.50/M 30 dakika cache-write ve $10/M output gösteriyordu. Rezervde **bütün input'u daha pahalı $2.50/M cache-write** saydım; bu muhafazakâr token rezervidir, fatura değildir:

`12 × (12,000 × $2.50 + 4,096 × $10) / 1,000,000 = $0.85152`

Bu, 12 üretim çağrısının en yüksek izinli token kullanım rezervidir. Üstüne vergi/kur veya sağlayıcı faturası doğrulaması dahil değildir. 12 `/responses/input_tokens` metadata isteği ayrı kaydedilir. Resmî referans token sayım sonucunu tarif ediyor, fakat bu incelemede ücretini belirtmiyor; metadata ücretini **bilinmiyor ve $0.85152'ye dahil değil** olarak tut. Canlı koşudan önce bu ücret ve ayrıca kullanılacak toplam harcama sınırı netleştirilmelidir. Hesap bakiyesi okunmadı veya varsayılmadı.

Üretim yanıtının `usage` kaydı, refusal/kesilme/JSON ve şema kabulünden **önce** ayrı journal olayı olarak işlenir. Geçerli usage teknik olarak başarısız yanıtın da tahmini kullanım bedeline eklenir; cevap yine başarılı sayılmaz. Gönderim zaman aşımı/bağlantı hatası veya eksik-bozuk usage varsa o çağrının bedeli bilinmiyor işaretlenir, bilinen önceki tutar yalnız `subtotal` olur ve üretim toplamı `null` kalır. Cache ayrıntıları yoksa token sayılarından muhafazakâr üst sınır hesaplanır; bu fatura değildir. Metadata sayım ücretleri ayrıca bilinmiyor kalır.

Dayanaklar: [model/context ve model fiyatı](https://developers.openai.com/api/docs/models/gpt-6.1-sol), [güncel API fiyat tablosu](https://developers.openai.com/api/docs/pricing?latest-pricing-expanded=true), [Responses input-token sayımı](https://developers.openai.com/api/reference/resources/responses/subresources/input_tokens/methods/count), [reasoning/output sınırı](https://developers.openai.com/api/docs/guides/reasoning), [tam isteğin token sayımı](https://developers.openai.com/api/docs/guides/token-counting).

## Çevrimdışı kontrol

Proje kökünde, provider'a bağlanmadan:

```sh
python3 -B -m tools.openai_evidence_12.pilot check
python3 -B -m unittest -v tools.openai_evidence_12.test_package
```

`check` dosya/hash/ayar tutarlılığını kontrol eder; token sayımı veya üretim isteği göndermez. Çevrimdışı testler yalnız paket/fixture mantığını ve sahte transport davranışını doğrular.

## Gelecekteki canlı çalıştırma — bu turda çalıştırılmadı

Canlı komut **ayrı çalışma izni ve bütçe kararı gerektirir**. Anahtarı dosyaya veya komut satırına koymayın. Daha sonra açıkça çalıştırma kararı verilirse, proje kökünde anahtarı terminalde gizli alıp yalnız süreç ortamında tutan kullanım:

```sh
python3 -B - <<'PY'
import getpass, os, runpy, sys
os.environ['OPENAI_API_KEY'] = getpass.getpass('OpenAI API anahtarı (gizli): ')
sys.argv = ['pilot', 'live', '--confirm-paid-run']
runpy.run_module('tools.openai_evidence_12.pilot', run_name='__main__')
PY
```

Komut `docs/OPENAI_EVIDENCE_12/live-01` klasörünü yalnız ilk kez oluşturur; mevcut dizinde veya belirsiz/çökme sonrası otomatik devam etmez. Teknik/provider duruşunda kalan çağrılar gönderilmez. Tamamlanmış ama yanlış bir etiket bağımsız vakaları durdurmaz. Gerekçe, atıf ve bilgi talebi için ayrı semantik inceleme yapılana kadar `full_success` PENDING kalır. Herhangi bir canlı koşu bu offline hazırlıkla yetkilendirilmiş değildir.
