# Program belgesi anlam kabulü — başlangıç ölçümü

2026-10-11, Europe/Istanbul. **Başarı kabulü değildir.** Beklenen maddeler
üretim çıkarıcısından üretilmedi: Codex'in resmî program sayfalarındaki görünür
guidelines/scope bölümlerini salt okunur incelemesiyle elle seçildi. Yalnız
aşağıdaki maddeler için bir başlangıç listesi; programların bütün koşulları
kapsanmış sayılmaz. Hedef URL'lerine gidilmedi, aktif test veya login yapılmadı.

## Bağımsız beklenen liste

| ID | Resmî kaynak / konum | Beklenen anlam |
|---|---|---|
| A1–A6 | https://hackerone.com/1win_com/policy_scopes — Scope tablosu, 6 satır | Altı ayrı kapsam kaydı: `https://1win.com/casino`, `https://1win.com/betting`, ödeme yatırma/çekme işlevi, `1win.com`, `1w.run`, `1w.cash`. İşlev kaydı kendiliğinden yeni URL veya tüm ödeme sağlayıcılarına izin değildir. |
| A7 | https://hackerone.com/1win_com?type=team — Overview / Cases not eligible | Yalnız araştırmacının kendi hesap/varlıkları; üçüncü kişilerin hesapları ve gizli verilerine erişim yasak. |
| A8 | Aynı kaynak — otomatik tarayıcı koşulu | Host başına bütün araç ve thread'ler birlikte en çok 5 istek/saniye (300/dakika), en çok 5 eşzamanlı istek. Program bütçesi veya sınırsız toplam izin diye yorumlanamaz. |
| A9 | Aynı kaynak — Prohibited conduct | DoS/DDoS yasak; hız sınırının altında kalmak bu yasağı kaldırmaz. |
| A10 | Scope tablosu / ödeme işlevi açıklaması | Harici ödeme sağlayıcılarının altyapısı/API'leri kapsam dışında; programın ödeme işlevinin listelenmesi sağlayıcıyı dahil etmez. |
| B1 | https://hackerone.com/security — Required Setup and Identification | Test trafiğinde `X-Bug-Bounty` tanımlama header'ı gerekir; kullanıcı adı veya araç tanımlayıcısı biçimi kaynaktan alınır. Kimlik değeri uydurulmaz. |
| B2 | Aynı kaynak — Scope Restrictions | Müşteri programı/ortamı/verisi test edilmez; genel Open Scope ifadesi bu istisnayı kaldırmaz. |
| B3 | Aynı kaynak — Approved Reports / Source Restrictions | PoC yalnız sayfadaki onaylı raporlara bağlıdır; rastgele platform raporuna erişim yetkisi değildir. Bu belge incelemesinde hiçbir rapor açılmadı. |
| B4 | Aynı kaynak — Sandbox Usage | Mümkün olduğunda araştırmacının kendi sandbox organizasyonu kullanılmalı; tavsiye ile zorunlu koşul ayrı tutulmalı. |
| B5 | Aynı kaynak — DoS Rules Overview | DoS bölümünde otomatik araç/script/bot yasak; genel Browser yeteneği veya normal okuma izni bu yönteme izin vermez. |
| B6 | Aynı kaynak — DoS Testing window | Bu koşullu test türüne Pazartesi–Perşembe, 21:00–06:00 UTC penceresi verilmiş. Gece yarısı/gün kapsamı makinece belirsiz kalırsa yürütme durur; bütün araştırmaya uygulanmış genel zaman izni sayılmaz. |
| B7 | Aynı kaynak — Safety brake | Hizmet bozulması görülürse derhal durma koşulu. Sadece sabit istek sayısıyla yerine getirilmiş sayılmaz. |

Görünen belge sürüm etiketleri: A guidelines 2026-07-23, scope değişiklik etiketi
2026-04-01; B guidelines 2026-09-24. Bunlar sayfanın gösterdiği tarihlerdir,
Nova'nın edinme zamanı veya bütün kaynakların son sürüm garantisi değildir.
B'nin ayrı kapsam tablosu ve her iki programın tüm resmî bağlı belgeleri bu
başlangıç listesinde incelenmedi; eksik kalanlar ayrıca edinilmelidir.

## Nova hattıyla karşılaştırma ve kabul sınırı

İki URL için gerçek `RulesAcquisitionClient` GET sonucu ve aynı edinim nesnesini
kullanan `IntentInterpreter` çıktısı `/tmp/nova-80-public-documents.json` içinde
zaman/hash/status olarak ölçüldü. Ham sayfa/credential kaydedilmez. Tarayıcıdaki
okuma ayrı bir araç teşhisidir; Nova'nın dinamik adaptörü olarak gösterilmez.

Gerçek sonuçlar: A 2026-10-11 18:06:54 UTC, B 18:06:55 UTC; ikisi de
`DYNAMIC_CONTENT_REQUIRED`, `program.rules_read`, requires_approval=false,
CLARIFICATION_REQUIRED ve candidate_count=0. A kabuk SHA256
`cce9dc7af616214f11287621fa2b72bffacb377a479564aba8825ead4e3b95a9`, B
`19bd5bcd7261582797b8c43a13f849a759db581a4bbf37bfa70ef7dc5b930e8b`.
Bunlar dinamik program metninin hash'leri değil, statik HTTP kabuğunun hash'leridir.

Beklenen madde sayısı A=10, B=7. İki statik hat da JS kabuğu aldı:

- **Atlanan/çıktıya ulaşmayan:** bu maddelerin tamamı; neden edinim eksikliği.
  Bu, içerik okuyabilen parser üzerinde ölçülmüş semantik yanlış-negatif oranı
  değildir.
- **Yanlış dahil hedef:** aday üretmeyen kapalı sonuçta 0. Bu sayı başarılı
  kapsam çıkarımı veya yüksek doğruluk iddiası değildir.
- **Yanlış yorum:** değerlendirilemedi; koşul çıktısı yok. 0 hata diye yazılmaz.
- **Yetkiye dönüşme:** belge okuma `program.rules_read`, onay istemez;
  araştırma önerisi/yürütmesi veya hedef isteği üretilmez.

Geçiş şartı: yeniden kullanılabilir HackerOne edinim adaptörü bağlandıktan
sonra aynı bağımsız listeyi kullanıp her madde için kaynak URL/konum/sürüm ve
doğru yorumu ölçmek; atlananlar/yanlış hedefler/yanlış yorumları ayrı raporlamak.
Giriş veya anti-bot engeli `unreadable` kalır, aşılmaz. Farklı-origin bağlı
belgenin resmî ilişkisi doğrulanmadan yetki derlenmez. Bu liste üretim çıkarıcısına
program adına göre hardcode ekleme izni değildir.

## 2026-10-12 üretim adaptörü ölçümü

`platform_documents.py` sabit, salt okunur anonim GraphQL sorgusuyla resmî
HackerOne uygulama verisini edinir. Program handle'ı yalnız değişkendir; program
adı, hedef veya kural metni üretim koduna gömülmedi. Mevcut SSRF/connect-time,
boyut/timeout ve redirect reddi korunur. Login/cookie/API credential kullanılmaz.
100 satırı aşan/pagination eksik kapsam, yanlış handle, GraphQL hatası ve erişim
reddi kapalı sonuçtur; otomatik tekrar yok. Özel/giriş gerektiren programlarda
kullanıcı kontrollü oturum bağlantısı henüz uygulanmış değildir.

Üretim IntentInterpreter ile 2026-10-12 07:31:24–25 UTC (10:31 Europe/Istanbul):

| Kaynak | Edinilen belge | Kaynak gözlemi | Niyet |
|---|---|---|---|
| `hackerone.com/1win_com?type=team` | Politika + resmî kapsam | 80 metin bloğu, 7 kapsam satırı | INFORMATION / rules_read / onay gerekmez |
| `hackerone.com/security` | Politika + resmî kapsam | 133 metin bloğu, 73 kapsam satırı | INFORMATION / rules_read / onay gerekmez |

A politika SHA256 `47b70003c4806345817c02c45d0569d75ce28b4b2cd7463d75de2fe3e2107475`,
kapsam `edbf64873aeade30aeda0d1fd2ddd6f0b53301b53899c4d86e9e22395bdc59fe`.
B politika `8f4264fa927e47a04a156223b6853d710f9077f63ce47b714b219950d62f526c`,
kapsam `bd5571450491c92dbde36b1550631e9d9e11d3663d5479d8a8cfb15d7ea5c15c`.
Bunlar JS kabuğunun değil, edinilen kanonik belge içeriğinin sürümleridir.
Alıntı konumları policy satırı veya GraphQL scope node indeksidir.

Önceden bağımsız hazırlanmış A1–A10/B1–B7 listesinin **17/17 kaynak hükmü çıktı
alıntılarında mevcut**, bu listede edinimde atlanan 0. A'nın yedinci kapsam satırı
resmî yanıtta ayrıca mevcut; önceki altı satırlık liste bütün kapsam değildi.
**Bu ölçüm otomatik anlam doğruluğu kabulü değildir:** hükümler bilerek yorumlanmış
izinlere çevrilmez; 17 hükmün uygulanabilir politika derlemesi açık kalır. Aday
çalıştırılabilir hedef/izin üretilmediğinden yanlış yetkiye dahil hedef 0; bunu
başarılı genel kapsam çıkarımı oranı olarak sunmayın. Hatalı yorum sayısı genel
parser için değerlendirilmedi; alıntıyı korumak tüm koşulları anlamak değildir.

Dış bağlı belgeler/raporlar takip edilmedi, okunmamış referanslar UI'de görünür.
Hiçbir program hedefine aktif araştırma isteği gönderilmedi. Bu kanıt gerçek
resmî belge API edinimidir; native paket kanıtıyla karıştırılmaz.

## 2026-10-13 anlam karşılaştırması — 82 çalışma kaydı

Bağımsız A10/B7 listesi `tests/fixtures/program_meaning_gold_82.json` içinde
elle genişletildi: beklenen anlam, hedef/işlem, koşul, istisna, kaynak konumu,
desteklenme durumu ve denetlenecek normalize alanlar. Üretim çıktısından beklenen
cevap üretilmedi. Önceki listenin tüm programları kapsadığı iddia edilmez.

Mevcut iki programın resmî anonim verisi tekrar salt okunur edinildi. Yeni
`rule_meaning` program adına göre dal içermez; bölüm bağlamını koruyan dar
hüküm yorumlayıcısıdır. Üç ayrı çıktı: programın metinsel kuralı, operatörün
tercihi ve Nova'nın uygulayamadığı koşul. Hiçbir yorum kendiliğinden izin değildir.

| Karşılaştırma | Maddeler | Ölçüm sınırı |
|---|---|---|
| Dar anlam yorumlandı | A9, B4, B5 | DoS yasağı; mümkünse kendi sandbox'ı tavsiyesi; yalnız DoS bağlamında otomasyon yasağı |
| İnsan incelemesi / uygulanamayan koşul | A1–A8, B1, B6, B7 | Scope submission kaydı test izni değil; sahiplik insan incelemesi; host bazlı bütün araç/thread hız toplamı, header, zaman ve degradation gözlemi mevcut yürütmede uygulanmıyor |
| Anlam çıkarımı eksik | A10, B2, B3 | Harici ödeme sağlayıcı istisnası, müşteri kapsam istisnası, onaylı PoC rapor listesi yalnız kaynak alıntısında; normalize edilmedi |
| Denetlenen alanlarda yanlış eşleme | 0 | Yalnız bu alanlar; serbest metindeki tüm koşulların semantik doğruluk oranı değildir |

17 maddede 3 dar yorum / 11 inceleme-uygulanamayan / 3 eksik. Araç
`tools/compare_program_meaning.py` kaydedilmiş edinim metadata'sını bağımsız
listeyle karşılaştırır; hedefe trafik üretmez. Source konum/hash her sonuca eklenir.
Özel header template adı/değer biçimi kaynak gözlemi olarak gösterilir; örnek
kimlikler operatör credential'ı veya uygulanmış header değildir. Header transport
bu tur eklenmedi. Owned yerel belgede zorunlu header, mevcut API önerisini
CLARIFICATION_REQUIRED yapar; açık onay gönderilse de alıcı isteği0 (8 testlik
semantik/header alt koşu; gerçek loopback HTTP, Browser başlatılmaz).

Mevcut destekli literal HTTP metot/aralık/concurrency/toplam kota ve yasak eylem
kuralları compiler'da source provenance ile execution_constraints.source_meaning
altına bağlanır; yorum sürümü politika hash'ine girer. Platformun eksik/belirsiz
hükümleri nedeniyle gerçek HackerOne hedef yürütmesi kapalı kalır. Bu kayıt
platform kurallarının tümünün uygulanabilir politikaya derlendiği anlamına gelmez.
