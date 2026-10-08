# Araştırma hazırlığı — 2026-10-08

Bu tablo dış programlarda aktif test yetkisi veya genel zafiyet tarama iddiası değildir.
Kabul yalnız operatörün tanımladığı owned loopback kaynak/hesap/nesne sözleşmesidir.

| Gereksinim | Mevcut uygulama | Kanıt ve kalan sınır |
|---|---|---|
| Resmî kapsam ve güncellik | `rules_bundle`, `rules_extractor`, `rules_compiler`; kaynak URL/zaman/konum/hash, linked belgeler ve her gönderim öncesi revizyon kontrolü | Yerel kaynak değişince yeni bacak reddedilir. Kullanıcının linki tek başına yetki değildir. Keyfî platform sayfasındaki tüm doğal dil kuralları otomatik yorumlanmış sayılmaz. |
| Metot/hız/kapsam | `NetworkRequestGuard`, `GuestSendAuthority`, Gates 0–6; gerçek URL/metot, kaynak/politika/onay, bütçe, STOP/EMERGENCY ve kalıcı tek kullanım | Hesap yolu sekiz ayrı GET ile sınırlı. Platformların bütün hız/concurrency kurallarını genel bir yürütme planına çevirme kanıtı yok. Gönderilmiş paket geri alınamaz; son karar–ilk bayt yarışı sürer. |
| Araştırma planlayıcısı | `task_plan`, `task_service`, `account_research`; desteklenen amaç/yetenek eşlemesi ve sabit kanıt bacakları | Deterministik ve dar yerel plan. Genel keşif, saldırı zinciri veya yeni açık sınıfı planlaması yok; LLM maliyeti bu hatta ölçülmüyor. |
| Hesap/rol/etki modeli | `account_contract`, dört ayrı profil, kimlik ve sahiplik digest'leri, anonim/açık kontrol | Önceden tanımlı iki hesap ve tek nesne. Çok rol/tenant modeli, nesne keşfi, iş akışı veya dış program etki kapsamı kanıtlanmadı. |
| Genellenebilir doğrulama | Ortak `account_evidence.assess`, `account_proof`, `FindingGate`; bağımsız tekrar ve bütünlük | İki JSON yapısındaki yerel kusurlu/düzeltilmiş örnekler; paylaşılan veri CONFIRMED değil. Bu sınırlı sözleşme dışındaki SQLi/XSS/genel IDOR tespiti iddiası yok. |
| Rapor ve ürün akışı | SQLite rapor, kaynak/kanıt kimlikleri, tamamlanma ayrımı, proje/konuşmaya bağlı salt-okuma Markdown/JSON export | Güncel native/API sayaç kanıtları `CODEX_HANDOFF.md` başındadır. Export yeni araştırma başlatmaz; ölçülmeyen alıcı toplamı/maliyet bilinmiyor olarak kalır. |

Sonraki araştırma gelişimi: yeni sınıf eklemeden önce gerçek programların makineyle
uygulanabilir metot/hız/rol sözleşmelerini ve belirsizlikte durma kabulünü genişletmek.
Viewer yakalama kusuru, ilk aralıklı ChromeStartupError, temiz ortam GUI taşınabilirliği
ve resmî GitGuardian eşleşmesi ayrı açık işlerdir.
