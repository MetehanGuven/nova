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
